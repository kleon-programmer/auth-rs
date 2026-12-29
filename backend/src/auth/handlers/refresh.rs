use axum::{Json, extract::State};
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};
use chrono::Utc;
use sqlx::postgres::PgQueryResult;
use time::Duration;
use uuid::Uuid;

use crate::{
    AppState, auth::{
        helpers::roll_dice, security::{HashService, HashType, JwtService, RefreshTokenParts}, types::{ApiResponse, AuthResponse, RefreshAccessTokenRequest},
    }, db_types::RefreshToken, workers::{self, jobs::Job},
};

// /// ## Refresh endpoint handler
// /// The Access Token is not neccessary and will be ignored.
// ///
// /// # Warning: the client should send the request with `Credentials: Include`
// /// ### Responses
// /// - `500 Internal Server Error`: An unexpected server-side error occurs.
// /// - `401 Unauthorized`: Authentication fails and the client should re-login.
// /// - `200 Ok` with the new access token: If authentication is ok.

// pub async fn refresh_handler(
//     State(mut state): State<AppState>,
//     jar: CookieJar,
//     Json(request): Json<RefreshAccessTokenRequest>,
// ) -> ApiResponse {
//     let refresh_token = jar
//         .get("refresh_token")
//         .map(|cookie| cookie.value().to_string());
//     if refresh_token.is_none() {
//         return AuthResponse::unauthorized();
//     }

//     let refresh_token_parts = HashService::break_down_token(&refresh_token.unwrap());
//     if refresh_token_parts.is_err() {
//         return AuthResponse::unauthorized();
//     }

//     let refresh_token_data = refresh_token_parts.unwrap();
//     let rtoken_id = refresh_token_data.id;

//     let mut transaction = match state.database.begin().await {
//         Ok(tx) => tx,
//         Err(_) => return AuthResponse::internal_server_error(),
//     };

//     let result: Result<RefreshToken, sqlx::Error> = sqlx::query_as::<_, RefreshToken>(
//         "
//     SELECT refresh_tokens.* FROM refresh_tokens
//     JOIN users ON users.id = refresh_tokens.user_id
//     WHERE refresh_tokens.id = $1
//         AND users.is_disabled = FALSE
//         AND refresh_tokens.revoked = FALSE
//         FOR UPDATE of users, refresh_tokens;
//     ",
//     )
//     .bind(&rtoken_id)
//     .fetch_one(&mut *transaction)
//     .await;

//     if result.is_err() {
//         return AuthResponse::unauthorized();
//     }
//     let result_data = result.unwrap();
//     // token verification

//     let is_match = HashService::check_hash(
//         &refresh_token_data.token,
//         &result_data.token_hash,
//         HashType::SHA256,
//     );
//     let now = Utc::now();
//     let is_not_expired = now < result_data.expires_at;

//     if !is_match || !is_not_expired {
//         return AuthResponse::unauthorized();
//     }

//     let refresh_token_user_id = result_data.user_id;

//     let new_refresh_token = HashService::generate_refresh_token();
//     let new_refresh_token_hash = HashService::hash_raw(&new_refresh_token, HashType::SHA256);
//     if new_refresh_token_hash.is_err() {
//         return AuthResponse::internal_server_error();
//     }

//     let refresh_token_age;
//     let expires_at;
//     if request.remember_me.unwrap_or(false) {
//         refresh_token_age = chrono::Duration::days(30);
//         expires_at = now + refresh_token_age;
//     } else {
//         refresh_token_age = chrono::Duration::days(7);
//         expires_at = now + refresh_token_age;
//     }

//     let new_rtoken_insertion: Result<Uuid, sqlx::Error> = sqlx::query_scalar(
//         "INSERT INTO refresh_tokens
//         (token_hash, user_id, expires_at)
//         VALUES ($1, $2, $3) RETURNING id",
//     )
//     .bind(new_refresh_token_hash.unwrap())
//     .bind(refresh_token_user_id)
//     .bind(expires_at)
//     .fetch_one(&mut *transaction)
//     .await;

//     let Ok(new_token_id) = new_rtoken_insertion else {
//         return AuthResponse::internal_server_error();
//     };

//     let old_rtoken_update: Result<PgQueryResult, sqlx::Error> = sqlx::query(
//         "
//     UPDATE refresh_tokens SET revoked = $1, revoked_at = NOW() WHERE id=$2 AND revoked = FALSE;
//     ",
//     )
//     .bind(rtoken_id)
//     .execute(&mut *transaction)
//     .await;

//     if old_rtoken_update.is_err() || old_rtoken_update.unwrap().rows_affected() != 1 {
//         return AuthResponse::internal_server_error();
//     }

//     let new_access_token = JwtService::generate_token(&refresh_token_user_id.to_string());
//     if new_access_token.is_err() {
//         return AuthResponse::internal_server_error();
//     }

//     let tx_commit = transaction.commit().await;
//     if tx_commit.is_err() {
//         return AuthResponse::internal_server_error();
//     }
//     let new_refresh_token_parts = RefreshTokenParts {
//         id: new_token_id.to_string(),
//         token: new_refresh_token,
//     };
//     let formatted_refresh_token = HashService::format_refresh_token(new_refresh_token_parts);

//     let cookie = Cookie::build(("refresh_token", formatted_refresh_token))
//         .http_only(true)
//         .secure(true)
//         .same_site(SameSite::None)
//         .path("/auth/refresh")
//         .max_age(Duration::seconds(refresh_token_age.num_seconds()))
//         .build();

//     if rand::rng().random_range(1..=6) == 6 {
//         let job = Job::DeleteRevokedRefreshTokens;
//         let _ = workers::queue::enqueue(&mut state.redis, job);
//     }
//     return AuthResponse::refresh_ok(new_access_token.unwrap(), cookie_jar);
// }

pub async fn refresh_handler(
    State(mut state): State<AppState>,
    jar: CookieJar,
    Json(request): Json<RefreshAccessTokenRequest>,
) -> ApiResponse {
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
    if rtoken_id.is_err() {return AuthResponse::unauthorized()}
    let rtoken_id = rtoken_id.unwrap();
    let mut transaction = match state.database.begin().await {
        Ok(tx) => tx,
        Err(_) => return AuthResponse::internal_server_error(),
    };


    let result: Result<RefreshToken, sqlx::Error> = sqlx::query_as::<_, RefreshToken>(
        "
    SELECT refresh_tokens.* FROM refresh_tokens
    JOIN users ON users.id = refresh_tokens.user_id
    WHERE refresh_tokens.id = $1
        AND users.is_disabled = FALSE
        AND refresh_tokens.revoked = FALSE
        FOR UPDATE of refresh_tokens ;
    ",
    )
    .bind(&rtoken_id)
    .fetch_one(&mut *transaction)
    .await;

    if result.is_err() {
        return AuthResponse::unauthorized();
    }
    let result_data = result.unwrap();

    let is_match = HashService::check_hash(
        &refresh_token_data.token,
        &result_data.token_hash,
        HashType::SHA256,
    );
    let now = Utc::now();
    let is_not_expired = now < result_data.expires_at;

    if !is_match {
        return AuthResponse::unauthorized();
    }

    //////////////////////////////////////
    if result_data.for_email_verification {
        if !is_not_expired {
            //
            // the refresh token of the 14 days is expired, mark the user as disabled
            let _ = sqlx::query("UPDATE users SET is_disabled = TRUE where id = $1;")
                .bind(result_data.user_id)
                .execute(&state.database)
                .await;

            let job = Job::DeleteDisabledUsers;

            let __enqueue = workers::queue::enqueue(&mut state.redis, job).await;
            if __enqueue.is_err() {
                let _ = sqlx::query("DELETE FROM users WHERE id = $1;")
                    .bind(result_data.user_id)
                    .execute(&state.database)
                    .await;
            }

            let cookie = Cookie::build(("refresh_token", ""))
                .http_only(true)
                .secure(true)
                .same_site(SameSite::None)
                .path("/auth/refresh")
                .max_age(Duration::seconds(0))
                .build();

            let cookie_deletion_jar = CookieJar::new().add(cookie);
            return AuthResponse::email_verification_expired(cookie_deletion_jar);

        }
        ////////////////////////////////////////////////////////
        // create another access token
        let new_access_token = JwtService::generate_token(&result_data.user_id.to_string(), true);
        if new_access_token.is_err() {
            return AuthResponse::internal_server_error();
        }

        return AuthResponse::refresh_for_email_ok(new_access_token.unwrap(), jar);
    }



    // the user has verified email.
    if !is_not_expired {
        return AuthResponse::unauthorized();
    }

    let new_refresh_token = HashService::generate_refresh_token();
    let new_refresh_token_hash = HashService::hash_raw(&new_refresh_token, HashType::SHA256);
    if new_refresh_token_hash.is_err() {
        return AuthResponse::internal_server_error();
    }

    let refresh_token_age;
    let expires_at;
    if request.remember_me.unwrap_or(false) {
        refresh_token_age = chrono::Duration::days(30);
        expires_at = now + refresh_token_age;
    } else {
        refresh_token_age = chrono::Duration::days(7);
        expires_at = now + refresh_token_age;
    }

    let new_rtoken_insertion: Result<Uuid, sqlx::Error> = sqlx::query_scalar(
        "INSERT INTO refresh_tokens
        (token_hash, user_id, expires_at)
        VALUES ($1, $2, $3) RETURNING id;",
    )
    .bind(new_refresh_token_hash.unwrap())
    .bind(result_data.user_id)
    .bind(expires_at)
    .fetch_one(&mut *transaction)
    .await;

    let Ok(new_token_id) = new_rtoken_insertion else {
        return AuthResponse::internal_server_error();
    };

    let old_rtoken_update: Result<PgQueryResult, sqlx::Error> = sqlx::query(
        "
    UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW() WHERE id=$1;
    ",
    )
    .bind(rtoken_id)
    .execute(&mut *transaction)
    .await;

    if old_rtoken_update.is_err() || old_rtoken_update.unwrap().rows_affected() != 1 {
        return AuthResponse::internal_server_error();
    }

    let new_access_token = JwtService::generate_token(&result_data.user_id.to_string(), false);
    if new_access_token.is_err() {
        return AuthResponse::internal_server_error();
    }

    let tx_commit = transaction.commit().await;
    if tx_commit.is_err() {
        return AuthResponse::internal_server_error();
    }
    let new_refresh_token_parts = RefreshTokenParts {
        id: new_token_id.to_string(),
        token: new_refresh_token,
    };
    let formatted_refresh_token = HashService::format_refresh_token(new_refresh_token_parts);

    let cookie = Cookie::build(("refresh_token", formatted_refresh_token))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::None)
        .path("/auth/refresh")
        .max_age(Duration::seconds(refresh_token_age.num_seconds()))
        .build();

    let cookie_jar = CookieJar::new().add(cookie);

    if roll_dice() {
        let job = Job::DeleteRevokedRefreshTokens;
        let _ = workers::queue::enqueue(&mut state.redis, job).await;
    }

    return AuthResponse::refresh_ok(new_access_token.unwrap().to_string(), cookie_jar);
}
