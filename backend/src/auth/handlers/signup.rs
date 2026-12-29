use crate::{
    AppState, auth::{
        helpers, security::{HashService, HashType, JwtService, MagicLinkService, MagicLinkType, RefreshTokenParts}, types::{ApiResponse, AuthResponse, SignupRequest},
    }, db_types::User, workers::{self, jobs::Job},
};
use axum::{Json, extract::State, http::HeaderMap};
use axum_extra::extract::{CookieJar, cookie::{Cookie, SameSite}};
use chrono::{Utc};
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

    let result = sqlx::query_as::<_, User>("SELECT * FROM users WHERE email= $1;")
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

    // db transaction
    let mut transaction = match state.database.begin().await {
        Ok(tx) => tx,
        Err(_) => return AuthResponse::internal_server_error(),
    };

    let user_insertion: Result<Uuid, sqlx::Error> =
        sqlx::query_scalar("INSERT INTO users (email, password_hash, name) VALUES ($1, $2, $3) RETURNING id")
            .bind(&email)
            .bind(user_password_hash.unwrap())
            .bind(&request.name)
            .fetch_one(&mut *transaction)
            .await;

    if user_insertion.is_err() {
        return AuthResponse::internal_server_error();
    }
    let user_id = user_insertion.unwrap();
   
    let now = Utc::now();
    let refresh_token_age = chrono::Duration::days(14);
    let expires_at = now + refresh_token_age;

    let refresh_token_insertion: Result<Uuid, sqlx::Error> = sqlx::query_scalar(
        "INSERT INTO refresh_tokens (token_hash, user_id, expires_at, for_email_verification) VALUES ($1, $2, $3, TRUE) RETURNING id ;"
    )
        .bind(rtoken_hash.unwrap())
        .bind(&user_id)
        .bind(expires_at)
    .fetch_one(&mut *transaction).await;

    if refresh_token_insertion.is_err() {
        return AuthResponse::internal_server_error();
    }

    let refresh_token_id = refresh_token_insertion.unwrap();
    let refresh_token_parts = RefreshTokenParts {
        id: refresh_token_id.to_string(),
        token: new_refresh_token,
    };

    let formatted_refresh_token = HashService::format_refresh_token(refresh_token_parts);
    let new_access_token = JwtService::generate_token(&user_id.to_string(), true);
    if new_access_token.is_err() {
        return AuthResponse::internal_server_error();
    }


    let magic_token_expires_at = Utc::now() + chrono::Duration::minutes(10);
    let new_magic_token = HashService::generate_refresh_token(); // hex
    let new_magic_token_expiry = magic_token_expires_at;
    let magic_token_hash = HashService::hash_raw(&new_magic_token, HashType::SHA256);
    if magic_token_hash.is_err(){
        return AuthResponse::internal_server_error();
    }

    let magic_token_insertion: Result<Uuid, sqlx::Error> = sqlx::query_scalar(
        
        "INSERT INTO magic_links (token_hash, user_id, expires_at)
        VALUES ($1, $2, $3)
        ON CONFLICT (user_id) DO
        UPDATE 
        SET token_hash = EXCLUDED.token_hash,
        revoked = FALSE,
        revoked_at = NULL,
        expires_at = EXCLUDED.expires_at RETURNING id;"
    )
    .bind(&magic_token_hash.unwrap())
    .bind(&user_id)
    .bind(&new_magic_token_expiry)
    .fetch_one(&mut *transaction).await;

    if magic_token_insertion.is_err() {
        return AuthResponse::internal_server_error();
    }


    let formatted_token = MagicLinkService::compose_parts(&new_magic_token, &magic_token_insertion.unwrap().to_string());
    let magic_url = MagicLinkService::to_url(&formatted_token, MagicLinkType::EmailVerification);


    let commit_result = transaction.commit().await;
    if commit_result.is_err() {
        return AuthResponse::internal_server_error();
    }

    let new_email_verification_job = Job::SendEmailVerificationMagicLink {
        to: email.clone(),
        to_name: request.name.unwrap_or_default(),
        magic_link: magic_url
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
        let formatted_url = format!("{email_service_url}/send/magic-link/");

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
