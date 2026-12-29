use crate::{
    AppState, auth::{
        security::{HashService, HashType, JwtService, MagicLinkService, MagicLinkType}, types::{ApiResponse, AuthResponse, VerifyEmailRequest},
    }, db_types::{MagicLink, MagicLinkVerificationData}, workers::{self, jobs::Job},
};
use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::Html,
};
use axum_extra::extract::CookieJar;
use chrono::Utc;
use sqlx::query_as;
use uuid::Uuid;

const EMAIL_HTML: &str = include_str!("./html/magic_link_email_verification.html");

/// ## Returns the page to verify the token.
pub async fn verify_email_page(
    State(_state): State<AppState>,
    Path(token): Path<String>,
) -> Html<String> {
    let html = EMAIL_HTML.replace("$$token$$", &token);

    return Html(html);
}

pub async fn verify_email_handler(
    State(mut state): State<AppState>,
    Json(request): Json<VerifyEmailRequest>,
) -> ApiResponse {
    let token = request.token;
    let parts = MagicLinkService::break_down_token(&token);
    if parts.is_err() {
        return AuthResponse::bad_request();
    }
    let token_data = parts.unwrap();
    let token_id = Uuid::parse_str(&token_data.id);
    if token_id.is_err() {
        return AuthResponse::bad_request();
    }

    let token_id = token_id.unwrap();

    let mut transaction = match state.database.begin().await {
        Ok(tx) => tx,
        Err(_) => return AuthResponse::internal_server_error(),
    };

    let query_result = sqlx::query_as::<_, MagicLinkVerificationData>(
        "SELECT
            users.name,
            users.email,
            magic_links.token_hash,
            magic_links.user_id,
            magic_links.id,
            magic_links.expires_at,
            magic_links.created_at
        FROM magic_links JOIN users ON users.id = magic_links.user_id
        WHERE magic_links.id = $1
        AND users.is_disabled = FALSE
        AND users.email_verified = FALSE
        AND magic_links.revoked = FALSE
        AND magic_links.expires_at > NOW()
        FOR UPDATE of magic_links, users
        ",
    )
    .bind(token_id)
    .fetch_optional(&mut *transaction)
    .await;

    if query_result.is_err() {
        return AuthResponse::internal_server_error();
    }

    if query_result.as_ref().unwrap().is_none() {
        return AuthResponse::bad_request();
    }
    let magic_link_data = query_result.unwrap().unwrap();

    let is_valid = HashService::check_hash(
        &token_data.token,
        &magic_link_data.token_hash,
        HashType::SHA256,
    );
    if !is_valid {
        return AuthResponse::bad_request();
    }

    // is valid.

    let user_update_result = sqlx::query(
        "UPDATE users SET email_verified = TRUE, email_verified_at = NOW() WHERE id = $1;",
    )
    .bind(magic_link_data.user_id)
    .execute(&mut *transaction)
    .await;

    if user_update_result.is_err() || user_update_result.unwrap().rows_affected() != 1 {
        return AuthResponse::internal_server_error();
    }

    let magic_link_update = sqlx::query(
        "
        UPDATE magic_links SET revoked = TRUE, revoked_at = NOW() WHERE id = $1;
    ",
    )
    .bind(magic_link_data.id)
    .execute(&mut *transaction)
    .await;

    if magic_link_update.is_err() || magic_link_update.unwrap().rows_affected() != 1 {
        return AuthResponse::internal_server_error();
    }

    let refresh_token_update = sqlx::query("
    UPDATE refresh_tokens SET for_email_verification = FALSE WHERE user_id = $1 AND revoked = FALSE AND for_email_verification = TRUE;
    ")
    .bind(magic_link_data.user_id)
    .execute(&mut *transaction).await;

    if refresh_token_update.is_err() || refresh_token_update.unwrap().rows_affected() < 1 {
        return AuthResponse::internal_server_error();
    }

    let commit_result = transaction.commit().await;

    if commit_result.is_err() {
        return AuthResponse::internal_server_error();
    }

    let new_email_job = Job::Welcome {
        to: magic_link_data.email,
        to_name: magic_link_data.name.unwrap_or_default(),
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

    let user_connections = {
        let connections = state.ws_connections.lock().await;

        connections
            .get(&magic_link_data.user_id)
            .cloned()
            .unwrap_or_default()
    };

    for tx in user_connections {
        let _ = tx.send("email_verified".to_string()).await;
    }

    return AuthResponse::email_verified_success();
}

pub async fn magic_link_resend_handler(
    State(mut state): State<AppState>,
    headers: HeaderMap,
    _jar: CookieJar,
) -> ApiResponse {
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
    if has_expired || !token_data.claims.for_email_verification {
        return AuthResponse::unauthorized();
    }

    let user_id = Uuid::parse_str(&token_data.claims.sub);
    if user_id.is_err() {
        return AuthResponse::internal_server_error();
    }

    let mut transaction = match state.database.begin().await {
        Ok(tx) => tx,
        Err(_) => return AuthResponse::internal_server_error(),
    };

    let can_insert_other = query_as::<_, MagicLinkVerificationData>(
        "SELECT
            users.name,
            users.email,
            magic_links.token_hash,
            magic_links.user_id,
            magic_links.id,
            magic_links.expires_at,
            magic_links.created_at
        FROM magic_links
        JOIN users ON users.id = magic_links.user_id
        WHERE magic_links.user_id = $1
        AND magic_links.expires_at > NOW()
        AND magic_links.expires_at < NOW() + INTERVAL '8 minutes'
        AND users.email_verified = FALSE
        AND users.is_disabled = FALSE
        AND magic_links.is_revoked = FALSE
        FOR UPDATE
        ",
    )
    .bind(&user_id.clone().unwrap())
    .fetch_optional(&mut *transaction)
    .await;

    if can_insert_other.is_err() {
        return AuthResponse::internal_server_error();
    }

    if can_insert_other.as_ref().unwrap().is_none() {
        return AuthResponse::bad_request();
    }

    let first_magic_link_data = can_insert_other.unwrap().unwrap();
    let first_magic_link_backup = MagicLink {
        created_at: first_magic_link_data.created_at,
        expires_at: first_magic_link_data.expires_at,
        id: first_magic_link_data.id,
        revoked: false,
        revoked_at: None,
        token_hash: first_magic_link_data.token_hash,
        user_id: first_magic_link_data.user_id,
    };


    // user can request other magic links
    let magic_token_expires_at = Utc::now() + chrono::Duration::minutes(10);
    let new_magic_token = HashService::generate_refresh_token(); // hex
    let magic_token_hash = HashService::hash_raw(&new_magic_token, HashType::SHA256);
    if magic_token_hash.is_err() {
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
        created_at = NOW(),
        expires_at = EXCLUDED.expires_at RETURNING id;",
    )
    .bind(&magic_token_hash.as_ref().unwrap())
    .bind(&user_id.unwrap())
    .bind(&magic_token_expires_at)
    .fetch_one(&mut *transaction)
    .await;

    if magic_token_insertion.is_err() {
        return AuthResponse::internal_server_error();
    }

    let formatted_token = MagicLinkService::compose_parts(
        &new_magic_token,
        &magic_token_insertion.as_ref().unwrap().to_string(),
    );
    let magic_url = MagicLinkService::to_url(&formatted_token, MagicLinkType::EmailVerification);

    let commit_result = transaction.commit().await;
    if commit_result.is_err() {
        return AuthResponse::internal_server_error();
    }

    let new_email_verification_job = Job::SendEmailVerificationMagicLink {
        to: first_magic_link_data.email,
        to_name: first_magic_link_data.name.unwrap_or_default(),
        magic_link: magic_url,
    };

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

            // backup of the old magic link if the creation fails
            let _ = sqlx::query(
                "UPDATE magic_links
                    SET
                    token_hash = $1,
                    expires_at = $2,
                    created_at = $3,
                    revoked = $4,
                    revoked_at = $5
                    WHERE id = $6
                    AND user_id = $7
                    AND token_hash = $8;
                    ;",
            )
            .bind(first_magic_link_backup.token_hash)
            .bind(first_magic_link_backup.expires_at)
            .bind(first_magic_link_backup.created_at)
            .bind(first_magic_link_backup.revoked)
            .bind(first_magic_link_backup.revoked_at)
            .bind(magic_token_insertion.as_ref().unwrap())
            .bind(first_magic_link_backup.user_id)
            .bind(&magic_token_hash.unwrap())
            .execute(&state.database)
            .await;
            return AuthResponse::internal_server_error();
        }
    }

    return AuthResponse::new_mg_link_ok();
}
