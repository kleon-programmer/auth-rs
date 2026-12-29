use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::Html,
};
use chrono::{Duration, Utc};
use serde_json::json;
use uuid::Uuid;

use crate::{
    AppState,
    auth::{
        helpers::{get_client_info, is_valid_password},
        security::{HashService, HashType, MagicLinkService, MagicLinkType},
        types::{
            ApiResponse, AuthResponse, ResetPasswordRequest,
            ResetPasswordTokenRequest,
        },
    },
    db_types::{MagicLinkPassReset, MagicLinkVerificationData, User},
    workers::{self, jobs::Job},
};

const PASSWORD_RESET_HTML: &str = include_str!("./html/password_reset.html");

/// ## Returns the page to change the password
pub async fn reset_password_page(
    State(_state): State<AppState>,
    Path(token): Path<String>,
) -> Html<String> {
    let html = PASSWORD_RESET_HTML.replace("$$token$$", &token);

    return Html(html);
}

pub async fn request_reset_password(
    State(mut state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ResetPasswordRequest>,
) -> ApiResponse {
    let email = request.email.trim().to_lowercase();
    let client_info = get_client_info(&headers).await;
    let attempt_time: String = Utc::now()
        .with_timezone(&chrono_tz::Europe::Rome)
        .format("%d %B %Y at %H:%M Europe/Rome")
        .to_string();

    let mut transaction = match state.database.begin().await {
        Ok(tx) => tx,
        Err(_) => return AuthResponse::internal_server_error(),
    };

    let user_result =
        sqlx::query_as::<_, User>("SELECT * FROM users WHERE email = $1 AND is_disabled = FALSE AND email_verified = TRUE;")
            .bind(&email)
            .fetch_optional(&mut *transaction)
            .await;

    if user_result.is_err() {
        return AuthResponse::internal_server_error();
    }

    if user_result.as_ref().unwrap().is_none() {
        return AuthResponse::ok_check_email();
    };
    let user_data = user_result.unwrap().unwrap();
    let user_id = user_data.id;

    let current_magic_link = sqlx::query_as::<_, MagicLinkPassReset>(
        "SELECT * FROM password_reset_tokens
        WHERE user_id = $1  FOR UPDATE
        ",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await;
    if current_magic_link.is_err() {
        return AuthResponse::internal_server_error();
    }

    let magic_token_existed = current_magic_link.as_ref().unwrap().is_some();
    let magic_token_backup: Option<MagicLinkPassReset>;
    if magic_token_existed {
        let data = current_magic_link.unwrap().unwrap();
        if data.created_at > (Utc::now() - Duration::minutes(2)) {
            // cooldown
            return AuthResponse::ok_check_email();
        }
        magic_token_backup = Some(data);
    } else {
        magic_token_backup = None;
    }

    let magic_token_expires_at = Utc::now() + chrono::Duration::minutes(10);
    let new_magic_token = MagicLinkService::generate_magic_token();
    let new_magic_token_hash = HashService::hash_raw(&new_magic_token, HashType::SHA256);
    if new_magic_token_hash.is_err() {
        return AuthResponse::internal_server_error();
    }
    let new_magic_token_hash = new_magic_token_hash.unwrap();

    let magic_token_insertion: Result<Uuid, sqlx::Error> = sqlx::query_scalar(
        "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at)
        VALUES ($1, $2, $3)
        ON CONFLICT (user_id) DO
        UPDATE
        SET token_hash = EXCLUDED.token_hash,
        created_at = NOW(),
        revoked = FALSE,
        revoked_at = NULL,
        expires_at = EXCLUDED.expires_at RETURNING id;",
    )
    .bind(&new_magic_token_hash)
    .bind(&user_id)
    .bind(&magic_token_expires_at)
    .fetch_one(&mut *transaction)
    .await;

    if magic_token_insertion.is_err() {
        return AuthResponse::internal_server_error();
    }
    let new_magic_token_id = magic_token_insertion.as_ref().unwrap();
    let formatted_magic_token =
        MagicLinkService::compose_parts(&new_magic_token, &new_magic_token_id.to_string());
    let magic_url = MagicLinkService::to_url(&formatted_magic_token, MagicLinkType::PasswordReset);

    let commit_result = transaction.commit().await;
    if commit_result.is_err() {
        return AuthResponse::internal_server_error();
    }

    let new_reset_pass_job = Job::SendPasswordResetMagicLink {
        to: email,
        to_name: user_data.name.unwrap_or_default(),
        magic_link: magic_url,
        ip_address: client_info.ip_address,
        location: client_info.location,
        device: client_info.device,
        browser: client_info.browser,
        attempt_time: attempt_time,
    };

    let enqueue_result =
        workers::queue::enqueue(&mut state.redis, new_reset_pass_job.clone()).await;

    if enqueue_result.is_err() {
        let email_service_url = std::env::var("EMAIL_SERVICE_URL").unwrap();
        let formatted_url = format!("{email_service_url}/send/password-reset/");

        let microservice_auth_key = std::env::var("MICROSERVICES_AUTHENTICATION_KEY").unwrap();

        let mut new_email_data: serde_json::Value =
            serde_json::to_value(new_reset_pass_job).unwrap();

        new_email_data["auth_key"] = serde_json::json!(microservice_auth_key);

        let result = reqwest::Client::new()
            .post(formatted_url)
            .json(&new_email_data)
            .send()
            .await
            .and_then(|response| response.error_for_status());

        // token existed, backup
        if result.is_err() && magic_token_existed {
            let backup_data = magic_token_backup.unwrap();
            let _ = sqlx::query(
                "UPDATE password_reset_tokens
                    SET
                    token_hash = $1,
                    expires_at = $2,
                    created_at = $3,
                    revoked = $4,
                    revoked_at = $5
                    WHERE id = $6
                    AND user_id = $7 AND token_hash = $8 ;",
            )
            .bind(backup_data.token_hash)
            .bind(backup_data.expires_at)
            .bind(backup_data.created_at)
            .bind(backup_data.revoked)
            .bind(backup_data.revoked_at)
            .bind(backup_data.id)
            .bind(backup_data.user_id)
            .bind(&new_magic_token_hash)
            .execute(&state.database)
            .await;
            return AuthResponse::internal_server_error();
        } else if result.is_err() {
            let _ = sqlx::query(
                "DELETE FROM password_reset_tokens
                WHERE id = $1 AND user_id = $2",
            )
            .bind(new_magic_token_id)
            .bind(user_id)
            .execute(&state.database)
            .await;
        }
        return AuthResponse::ok_check_email();
    }

    return AuthResponse::ok_check_email();
}

pub async fn reset_password_handler(
    State(mut state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ResetPasswordTokenRequest>,
) -> ApiResponse {
    let client_info = get_client_info(&headers).await;
    let attempt_time: String = Utc::now()
        .with_timezone(&chrono_tz::Europe::Rome)
        .format("%d %B %Y at %H:%M Europe/Rome")
        .to_string();

    let password = request.new_password;
    if is_valid_password(&password, true).is_err() {
        return AuthResponse::bad_request_weak_password();
    };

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
            password_reset_tokens.token_hash,
            password_reset_tokens.user_id,
            password_reset_tokens.id,
            password_reset_tokens.expires_at,
            password_reset_tokens.created_at
        FROM password_reset_tokens JOIN users ON users.id = password_reset_tokens.user_id
        WHERE password_reset_tokens.id = $1
        AND users.is_disabled = FALSE
        AND users.email_verified = TRUE
        AND password_reset_tokens.expires_at > NOW()
        AND password_reset_tokens.revoked = FALSE
        FOR UPDATE of password_reset_tokens, users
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
    let new_password_hash = HashService::hash_raw(&password, HashType::ARGON2ID);
    if new_password_hash.is_err() {
        return AuthResponse::internal_server_error();
    }
    let new_password_hash = new_password_hash.unwrap();

    let user_update_result = sqlx::query(
        "UPDATE users
        SET password_hash = $1,
        last_password_change = NOW()
        WHERE id = $2;",
    )
    .bind(&new_password_hash)
    .bind(magic_link_data.user_id)
    .execute(&mut *transaction)
    .await;

    if user_update_result.is_err() || user_update_result.unwrap().rows_affected() != 1 {
        return AuthResponse::internal_server_error();
    }

    let magic_token_update = sqlx::query(
        "UPDATE password_reset_tokens SET revoked = TRUE, revoked_at = NOW() WHERE id = $1;",
    )
    .bind(magic_link_data.id)
    .execute(&mut *transaction)
    .await;
    if magic_token_update.is_err() || magic_token_update.unwrap().rows_affected() != 1 {
        return AuthResponse::internal_server_error();
    }

    let refresh_token_update = sqlx::query(
        "UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW() WHERE user_id = $1 AND revoked = FALSE"
    ).bind(magic_link_data.user_id).execute(&mut *transaction).await;

    if refresh_token_update.is_err() {
        return AuthResponse::internal_server_error();
    }

    let commit_result = transaction.commit().await;

    if commit_result.is_err() {
        return AuthResponse::internal_server_error();
    }

    let new_warn_job = Job::SendResetPasswordWarn {
        to: magic_link_data.email,
        to_name: magic_link_data.name.unwrap_or_default(),
        attempt_time: attempt_time,
        browser: client_info.browser,
        device: client_info.device,
        ip_address: client_info.ip_address,
        location: client_info.location,
    };

    let enqueue_result = workers::queue::enqueue(&mut state.redis, new_warn_job.clone()).await;

    if enqueue_result.is_err() {
        let email_service_url = std::env::var("EMAIL_SERVICE_URL").unwrap();
        let formatted_url = format!("{email_service_url}/send/new-password-reset");

        let microservice_auth_key = std::env::var("MICROSERVICES_AUTHENTICATION_KEY").unwrap();

        let mut new_email_data: serde_json::Value =
            serde_json::to_value(new_warn_job.clone()).unwrap();

        new_email_data["auth_key"] = serde_json::json!(microservice_auth_key);

        let _ = reqwest::Client::new()
            .post(formatted_url)
            .json(&json!(new_email_data))
            .send()
            .await;
    }

    return AuthResponse::password_reset_ok();
}
