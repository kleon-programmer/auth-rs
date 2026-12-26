use crate::{
    AppState,
    auth::{
        security::{HashService, HashType, JwtService},
        types::{ApiResponse, AuthResponse, VerifyEmailRequest},
    },
    db_types::User,
    workers::{self, jobs::Job},
};
use axum::{Json, extract::State, http::HeaderMap};
use chrono::Utc;
use uuid::Uuid;

// login handler
pub async fn verify_email_handler(
    State(mut state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<VerifyEmailRequest>,
) -> ApiResponse {
    let email = request.email.trim().to_lowercase();
    let header = headers.get("Authorization");
    let access_token;
    if header.is_none() {
        return AuthResponse::unauthorized();
    } else {
        let header = String::from(header.unwrap().to_str().unwrap_or_default());
        access_token = JwtService::from_header(&header);
        if access_token.is_err() {
            return AuthResponse::unauthorized();
        }
    }

    let token = JwtService::validate_token(&access_token.unwrap());
    match token {
        Err(_) => {
            return AuthResponse::unauthorized();
        }
        _ => {}
    }
    let token_data = token.unwrap();
    let has_expired = JwtService::is_expired(&token_data.claims);
    if has_expired {
        return AuthResponse::unauthorized();
    }

    // token is valid
    let user_id = Uuid::parse_str(&token_data.claims.sub).unwrap();

    // check if email is of user
    let user: Result<Option<User>, sqlx::Error> =
        sqlx::query_as::<_, User>("SELECT * from users WHERE email = $1 AND id = $2")
            .bind(&email)
            .bind(&user_id)
            .fetch_optional(&state.database)
            .await;

    if user.is_err() {
        return AuthResponse::internal_server_error();
    } else if user.as_ref().unwrap().is_none() {
        return AuthResponse::unauthorized();
    }

    let user_data = user.unwrap().unwrap();

    if user_data.email_verified {
        return AuthResponse::email_alr_verified();
    }

    let db_otp_hash = user_data.otp_hash.clone();
    if db_otp_hash.is_none() || user_data.otp_expires_at.is_none() {
        return AuthResponse::otp_not_valid();
    }
    let otp_raw = request.otp;

    let otp_is_valid = HashService::check_hash(&otp_raw, &db_otp_hash.unwrap(), HashType::SHA256);

    if !otp_is_valid || user_data.otp_expires_at.unwrap() <= Utc::now() {
        return AuthResponse::otp_not_valid();
    }

    // otp is valid
    let user_update_result = sqlx::query(
        "UPDATE users SET
            otp_hash = NULL,
            otp_expires_at = NULL,
            email_verified = TRUE, 
            email_verified_at = NOW()
        WHERE id = $1
            AND otp_hash = $2
            AND otp_expires_at > NOW()
            AND email_verified = FALSE"

    )
    .bind(user_id)
    .bind(user_data.otp_hash.unwrap())
    .execute(&state.database)
    .await;

    if user_update_result.is_err() || user_update_result.unwrap().rows_affected() < 1 {
        return AuthResponse::internal_server_error();
    }

    // the user is now welcomed in the system
    let new_email_job = Job::Welcome {
        to: user_data.email,
        to_name: user_data.name.unwrap_or_default(),
    };

    let enqueue_result = workers::queue::enqueue(&mut state.redis, new_email_job.clone()).await;

    if enqueue_result.is_err() {
        let email_service_url = std::env::var("EMAIL_SERVICE_URL").unwrap();
        let formatted_url = format!("{email_service_url}/send/welcome");

        let microservice_auth_key = std::env::var("MICROSERVICES_AUTHENTICATION_KEY").unwrap();

        let mut new_email_data: serde_json::Value =
            serde_json::to_value(new_email_job.clone()).unwrap();

        new_email_data["auth_key"] = serde_json::json!(microservice_auth_key);

        let _result = reqwest::Client::new()
            .post(formatted_url)
            .json(&new_email_data)
            .send()
            .await;
    }
    return AuthResponse::email_verified_success();
}
