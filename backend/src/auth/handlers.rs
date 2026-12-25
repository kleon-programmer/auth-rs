use crate::{
    AppState,
    auth::{
        client_info,
        security::{HashService, HashType, JwtService, RefreshTokenParts},
        types::{AuthResponse, LoginRequest, SignupRequest},
    },
    db_types::{RefreshToken, User},
    workers::{self, jobs::Job},
};
use axum::{Json, extract::State, http::HeaderMap};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use sqlx::{PgPool, Postgres};

// login handler
pub async fn login_handler(
    State(mut state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) -> Json<AuthResponse> {
    let email = request.email.trim().to_lowercase();
    let client_info = client_info::get_client_info(&headers).await;

    let result = sqlx::query_as::<Postgres, User>("SELECT * FROM users WHERE email = $1")
        .bind(&email)
        .fetch_optional(&state.database)
        .await;

    if result.is_err() {
        return AuthResponse::internal_server_error();
    }

    let user = result.unwrap();
    if user.is_none() {
        return AuthResponse::invalid_credentials();
    }

    let user_data = user.unwrap();
    let is_valid_password = HashService::check_hash(
        &request.password,
        &user_data.password_hash,
        HashType::ARGON2ID,
    );

    if is_valid_password {
        let new_refresh_token = HashService::generate_refresh_token();
        let refresh_token_hash = HashService::hash_raw(&new_refresh_token, HashType::SHA256);
        if refresh_token_hash.is_err() {
            return AuthResponse::internal_server_error();
        }

        // expiration date of the refresh token

        let expiration_date: DateTime<Utc>;
        let now: DateTime<Utc> = Utc::now();
        if request.remember_me.is_none() || !request.remember_me.unwrap() {
            expiration_date = now + Duration::days(7);
        } else {
            expiration_date = now + Duration::days(30);
        }

        let refresh_token_insertion = sqlx::query_as::<_, RefreshToken>(
            "
        INSERT INTO refresh_tokens 
        (token_hash, user_id, expires_at)
        VALUES ($1, $2, $3) RETURNING *",
        )
        .bind(refresh_token_hash.unwrap())
        .bind(user_data.id)
        .bind(expiration_date)
        .fetch_optional(&state.database)
        .await;

        if refresh_token_insertion.is_err() || refresh_token_insertion.as_ref().unwrap().is_none() {
            return AuthResponse::internal_server_error();
        }

        let rtoken_data = refresh_token_insertion.unwrap().unwrap();

        let formatted_refresh_token = HashService::format_refresh_token(RefreshTokenParts {
            id: rtoken_data.id.to_string(),
            token: new_refresh_token,
        });

        let new_access_token = JwtService::generate_token(&user_data.id.to_string());

        if new_access_token.is_ok() {
            let new_email_job = Job::NewLogin {
                to: email,
                to_name: user_data.name.unwrap_or_default(),
                ip_address: client_info.ip_address,
                location: client_info.location,
                device: client_info.device,
                browser: client_info.browser,
                login_time: now.to_string(),
            };
            let enqueue_result = workers::queue::enqueue(&mut state.redis, new_email_job.clone()).await;

            if enqueue_result.is_err() {
                let email_service_url = std::env::var("EMAIL_SERVICE_URL").unwrap();
                let result = reqwest::Client::new()
                    .post(email_service_url)
                    .json(&json!(new_email_job))
                    .send()
                    .await;
                if result.is_err() {
                    return AuthResponse::internal_server_error();
                }
            }

            return AuthResponse::login_ok(new_access_token.unwrap(), formatted_refresh_token);
        } else {
            let _ = sqlx::query("DELETE FROM refresh_tokens WHERE id = $1")
                .bind(rtoken_data.id)
                .execute(&state.database)
                .await;
            return AuthResponse::internal_server_error();
        }
    } else {
        return AuthResponse::invalid_credentials();
    }
}

// signup handler
pub async fn signup_handler(
    State(state): State<AppState>,
    Json(request): Json<SignupRequest>,
) -> Json<AuthResponse> {
    let email = request.email.trim().to_lowercase();

    let result: Result<bool, sqlx::Error> = sqlx::query_scalar(
        "
    SELECT EXISTS(
    SELECT 1 FROM users WHERE EMAIL = $1) as exists!
    ",
    )
    .bind(email)
    .fetch_one(&state.database)
    .await;

    if result.is_err() {
        return AuthResponse::internal_server_error();
    }

    if result.unwrap() {
        return AuthResponse::signup_user_alr_exists();
    }
    return AuthResponse::internal_server_error();
}
