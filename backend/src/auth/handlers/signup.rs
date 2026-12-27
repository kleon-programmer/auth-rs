use crate::{
    AppState, auth::{
        helpers, security::{HashService, HashType, JwtService, OtpService, RefreshTokenParts}, types::{ApiResponse, AuthResponse, SignupRequest},
    }, db_types::User, workers::{self, jobs::Job},
};
use axum::{Json, extract::State, http::HeaderMap};
use axum_extra::extract::{CookieJar, cookie::{Cookie, SameSite}};
use chrono::{DateTime,Utc};
use time::Duration;
use uuid::Uuid;

// signup handler
pub async fn signup_handler(
    State(mut state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SignupRequest>,
) -> ApiResponse {
    let email = request.email.trim().to_lowercase();
    let client_info = helpers::get_client_info(&headers).await;

    let attempt_time: String = Utc::now()
        .with_timezone(&chrono_tz::Europe::Rome)
        .format("%d %B %Y at %H:%M Europe/Rome")
        .to_string();

    let result = sqlx::query_as::<_, User>("SELECT * FROM users WHERE email= $1")
        .bind(&email)
        .fetch_optional(&state.database)
        .await;
    if result.is_err() {
        return AuthResponse::internal_server_error();
    }
    // there is an user with this email
    if result.is_ok() && result.as_ref().unwrap().is_some() {
        let new_email_job = Job::RegistrationAttempt {
            to: email.clone(),
            to_name: result.unwrap().unwrap().name.unwrap_or_default(),
            email: email,
            ip_address: client_info.ip_address,
            attempt_time: attempt_time,
        };

        let enqueue_result = workers::queue::enqueue(&mut state.redis, new_email_job.clone()).await;

        if enqueue_result.is_err() {
            let email_service_url = std::env::var("EMAIL_SERVICE_URL").unwrap();
            let formatted_url = format!("{email_service_url}/send/registration-attempt");
            let microservice_auth_key = std::env::var("MICROSERVICES_AUTHENTICATION_KEY").unwrap();

            let mut new_email_data: serde_json::Value =
                serde_json::to_value(new_email_job.clone()).unwrap();

            new_email_data["auth_key"] = serde_json::json!(microservice_auth_key);

            let result = reqwest::Client::new()
                .post(formatted_url)
                .json(&new_email_data)
                .send()
                .await
                .and_then(|response| response.error_for_status());
                

            if result.is_err() {
                return AuthResponse::internal_server_error();
            }
        }
        return AuthResponse::signup_user_alr_exists();
    }

    // there is no user with that email, continue registering
    let user_password_hash = HashService::hash_raw(&request.password, HashType::ARGON2ID);
    if user_password_hash.is_err() {
        return AuthResponse::internal_server_error();
    }

    let new_refresh_token = HashService::generate_refresh_token();
    let rtoken_hash = HashService::hash_raw(&new_refresh_token, HashType::SHA256);
    if rtoken_hash.is_err() {
        return AuthResponse::internal_server_error();
    }

    let otp = OtpService::generate_otp();
    let otp_hash = HashService::hash_raw(&otp, HashType::SHA256);
    let otp_expires_at = Utc::now() + chrono::Duration::minutes(10);
    if otp_hash.is_err() {
        return AuthResponse::internal_server_error();
    };

    // db transaction
    let mut transaction = match state.database.begin().await {
        Ok(tx) => tx,
        Err(_) => return AuthResponse::internal_server_error(),
    };

    let user_insertion: Result<Uuid, sqlx::Error> =
        sqlx::query_scalar("INSERT INTO users (email, password_hash, name, otp_hash, otp_expires_at ) VALUES ($1, $2, $3, $4, $5) RETURNING id")
            .bind(&email)
            .bind(user_password_hash.unwrap())
            .bind(&request.name)
            .bind(otp_hash.unwrap())
            .bind(otp_expires_at)
            .fetch_one(&mut *transaction)
            .await;

    if user_insertion.is_err() {
        return AuthResponse::internal_server_error();
    }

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

    // refresh token insertion
    let refresh_token_insertion: Result<Uuid, sqlx::Error> = sqlx::query_scalar(
        "INSERT INTO refresh_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3) RETURNING id ;"
    )
        .bind(rtoken_hash.unwrap())
        .bind(user_insertion.as_ref().unwrap())
        .bind(expires_at)
    .fetch_one(&mut *transaction).await;

    if refresh_token_insertion.is_err() {
        return AuthResponse::internal_server_error();
    }

    //
    let refresh_token_id = refresh_token_insertion.unwrap();
    let refresh_token_parts = RefreshTokenParts {
        id: refresh_token_id.to_string(),
        token: new_refresh_token,
    };

    let formatted_refresh_token = HashService::format_refresh_token(refresh_token_parts);
    let new_access_token = JwtService::generate_token(&user_insertion.unwrap().to_string());
    if new_access_token.is_err() {
        return AuthResponse::internal_server_error();
    }

    let commit_result = transaction.commit().await;
    if commit_result.is_err() {
        return AuthResponse::internal_server_error();
    }

    let new_email_verification_job = Job::SendOtp {
        to: email.clone(),
        to_name: request.name.unwrap_or_default(),
        otp: otp,
    };

    let cookie = Cookie::build(("refresh_token", formatted_refresh_token))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::None).path("/auth/refresh")
        .max_age(Duration::seconds(refresh_token_age.num_seconds()))
        .build();

    let enqueue_result =
        workers::queue::enqueue(&mut state.redis, new_email_verification_job.clone()).await;
    if enqueue_result.is_err() {
        let email_service_url = std::env::var("EMAIL_SERVICE_URL").unwrap();
        let formatted_url = format!("{email_service_url}/send/otp/");

        let microservice_auth_key = std::env::var("MICROSERVICES_AUTHENTICATION_KEY").unwrap();

        let mut new_email_data: serde_json::Value =
            serde_json::to_value(new_email_verification_job.clone()).unwrap();

        new_email_data["auth_key"] = serde_json::json!(microservice_auth_key);

        let result = reqwest::Client::new()
            .post(formatted_url)
            .json(&new_email_data)
            .send()
            .await
            .and_then(|response| response.error_for_status());

        // if the One-Time-Password failed, proceed to the deletion of the user, since it's already in the database.
        if result.is_err() {
            let _ = sqlx::query("DELETE FROM users WHERE email = $1;")
                .bind(&email)
                .execute(&state.database)
                .await;

            return AuthResponse::internal_server_error();
        }
    }
    let jar = CookieJar::new().add(cookie);
    
    return AuthResponse::signup_ok(new_access_token.unwrap(), jar);
}
