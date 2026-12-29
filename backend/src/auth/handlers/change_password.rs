use axum::{Extension, Json, extract::State};
use axum_extra::extract::CookieJar;
use uuid::Uuid;

use crate::{
    AppState, auth::{
        helpers::{is_valid_password, roll_dice}, security::{HashService, HashType}, types::{ApiResponse, AuthResponse, ChangePasswordRequest},
    }, db_types::{RefreshToken, User}, workers::{self, jobs::Job},
};

pub async fn change_password_handler(
    State(mut state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    jar: CookieJar,
    Json(request): Json<ChangePasswordRequest>,
) -> ApiResponse {
    let old_password = request.current_password;

    let new_password = request.new_password;

    let old_password_is_valid = is_valid_password(&old_password, false);
    let new_password_is_valid = is_valid_password(&new_password, true);

    // Returns unauthorized because the password could have been rejected in the signup proccess
    if old_password_is_valid.is_err() {
        return AuthResponse::unauthorized();
    }

    if new_password_is_valid.is_err() {
        return AuthResponse::bad_request_weak_password();
    }

    let refresh_token = jar
        .get("refresh_token")
        .map(|cookie| cookie.value().to_string());
    if refresh_token.is_none() {
        return AuthResponse::unauthorized();
    }

    let refresh_token_parts = HashService::break_down_token(&refresh_token.as_ref().unwrap());
    if refresh_token_parts.is_err() {
        return AuthResponse::unauthorized();
    }

    let refresh_token_data = refresh_token_parts.unwrap();
    let rtoken_id = Uuid::parse_str(refresh_token_data.id.as_str());
    if rtoken_id.is_err() {
        return AuthResponse::unauthorized();
    }
    let rtoken_id = rtoken_id.unwrap();

    let mut transaction = match state.database.begin().await {
        Ok(tx) => tx,
        Err(_) => return AuthResponse::internal_server_error(),
    };

    let user_result = sqlx::query_as::<_, User>(
        "SELECT * FROM users
        WHERE id = $1 AND is_disabled = FALSE
        FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await;

     if user_result.is_err() {
        return AuthResponse::internal_server_error();
    }

    if user_result.as_ref().unwrap().is_none() {
        return AuthResponse::unauthorized();
    };


    // block refresh tokens:

    let _refresh_block = sqlx::query(
        "SELECT 1 FROM refresh_tokens
        WHERE user_id = $1 AND revoked = FALSE
        FOR UPDATE",
    )
    .bind(user_id)
    .fetch_all(&mut *transaction)
    .await;

    if _refresh_block.is_err() {
        return AuthResponse::internal_server_error();
    }

    let refresh_token_select = sqlx::query_as::<_, RefreshToken>(
        "SELECT * FROM refresh_tokens
        WHERE user_id = $1 AND revoked = FALSE AND id = $2 AND expires_at > NOW()",
    )
    .bind(user_id)
    .bind(&rtoken_id)
    .fetch_optional(&mut *transaction)
    .await;

    if refresh_token_select.is_err() {
        return AuthResponse::internal_server_error();
    }
    if refresh_token_select.as_ref().unwrap().is_none() {
        return AuthResponse::unauthorized();
    }

    let refresh_token_select = refresh_token_select.unwrap().unwrap();

    let is_valid_token = HashService::check_hash(&refresh_token_data.token, &refresh_token_select.token_hash, HashType::SHA256);
    if !is_valid_token {
        return AuthResponse::unauthorized();
    }


    let user_data = user_result.unwrap().unwrap();
    let old_password_is_match =
        HashService::check_hash(&old_password, &user_data.password_hash, HashType::ARGON2ID);

    if !old_password_is_match {
        return AuthResponse::unauthorized();
    }

    // current password matches
    // set new password:
    let new_password_hash = HashService::hash_raw(&new_password, HashType::ARGON2ID);

    if new_password_hash.is_err() {
        return AuthResponse::internal_server_error();
    }
    let new_password_hash = new_password_hash.unwrap();

    let update_result = sqlx::query(
        "UPDATE users
        SET password_hash = $1,
        last_password_change = NOW()
        WHERE id = $2",
    )
    .bind(new_password_hash)
    .bind(user_id)
    .execute(&mut *transaction)
    .await;

    if update_result.is_err() || update_result.unwrap().rows_affected() != 1 {
        return AuthResponse::internal_server_error();
    }

    // revoke all tokens
    let revocation_result = sqlx::query(
        "UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW()
        WHERE user_id = $1 AND id != $2 AND revoked = FALSE",
    )
    .bind(user_id)
    .bind(rtoken_id)
    .execute(&mut *transaction)
    .await;

    if revocation_result.is_err() {
        return AuthResponse::internal_server_error();
    }
    let commit_result = transaction.commit().await;
    if commit_result.is_err(){
        return AuthResponse::internal_server_error();
    }

    if roll_dice () {
        let job = Job::DeleteRevokedRefreshTokens;
        let _ = workers::queue::enqueue(&mut state.redis, job).await;
    }
    return AuthResponse::password_change_ok();
}
