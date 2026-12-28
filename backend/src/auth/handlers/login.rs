use crate::{
    AppState,
    auth::{
        helpers,
        security::{HashService, HashType, JwtService, RefreshTokenParts},
        types::{ApiResponse, AuthResponse, LoginRequest},
    },
    db_types::{RefreshToken, User},
    workers::{self, jobs::Job},
};
use axum::{Json, extract::State, http::HeaderMap};
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};
use chrono::{DateTime,Utc};
use serde_json::json;
use sqlx::Postgres;

#[axum::debug_handler]
// login handler
pub async fn login_handler(
    State(mut state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) ->ApiResponse {
    let email = request.email.trim().to_lowercase();
    let client_info = helpers::get_client_info(&headers).await;

    let result = sqlx::query_as::<Postgres, User>("SELECT * FROM users WHERE email = $1 AND is_disabled = FALSE")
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

    if !user_data.email_verified {
        return AuthResponse::unauthorized();
    }
    //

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
        let now = Utc::now();

        let expires_at: DateTime<Utc>;
        let refresh_token_age;

        // remember_me = true
        if request.remember_me.unwrap_or(false) {
            refresh_token_age = chrono::Duration::days(30);
            expires_at = now + refresh_token_age;
        } else {
            refresh_token_age = chrono::Duration::days(7);
            expires_at = now + refresh_token_age;
        }
        //

        let refresh_token_insertion = sqlx::query_as::<_, RefreshToken>(
            "
        INSERT INTO refresh_tokens 
        (token_hash, user_id, expires_at)
        VALUES ($1, $2, $3) RETURNING *",
        )
        .bind(refresh_token_hash.unwrap())
        .bind(user_data.id)
        .bind(expires_at)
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

        let new_access_token = JwtService::generate_token(&user_data.id.to_string(), false);

        if new_access_token.is_ok() {
            let login_time: String = Utc::now()
                .with_timezone(&chrono_tz::Europe::Rome)
                .format("%d %B %Y at %H:%M Europe/Rome")
                .to_string();

            let new_email_job = Job::NewLogin {
                to: email.clone(),
                to_name: user_data.name.unwrap_or_default(),
                ip_address: client_info.ip_address,
                location: client_info.location,
                device: client_info.device,
                browser: client_info.browser,
                login_time: login_time,
            };

            let enqueue_result =
                workers::queue::enqueue(&mut state.redis, new_email_job.clone()).await;

            if enqueue_result.is_err() {
                let email_service_url = std::env::var("EMAIL_SERVICE_URL").unwrap();
                let formatted_url = format!("{email_service_url}/send/new-login-detected");

                let microservice_auth_key =
                    std::env::var("MICROSERVICES_AUTHENTICATION_KEY").unwrap();

                let mut new_email_data: serde_json::Value =
                    serde_json::to_value(new_email_job.clone()).unwrap();

                new_email_data["auth_key"] = serde_json::json!(microservice_auth_key);

                let result = reqwest::Client::new()
                    .post(formatted_url)
                    .json(&json!(new_email_data))
                    .send()
                    .await;
                if !result.is_ok_and(|response| response.status().is_success()) {
                    let __ = sqlx::query("DELETE FROM refresh_tokens WHERE id = $1")
                        .bind(rtoken_data.id)
                        .execute(&state.database)
                        .await;
                    return AuthResponse::internal_server_error();
                }
            }
            let cookie = Cookie::build(("refresh_token", formatted_refresh_token))
                .http_only(true)
                .secure(true)
                .same_site(SameSite::None)
                .path("/auth/refresh")
                .max_age(time::Duration::seconds(refresh_token_age.num_seconds()))
                .build();
            
            let jar = CookieJar::new().add(cookie);
            return AuthResponse::login_ok(new_access_token.unwrap(), jar);
        } else {
            let __ = sqlx::query("DELETE FROM refresh_tokens WHERE id = $1")
                .bind(rtoken_data.id)
                .execute(&state.database)
                .await;
            return AuthResponse::internal_server_error();
        }
    } else {
        return AuthResponse::invalid_credentials();
    }
}
