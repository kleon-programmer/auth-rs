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
use axum::{Json, extract::State, http::HeaderMap, response::IntoResponse};
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use sqlx::Postgres;
use tower_http::classify::GrpcCode::Ok;
use uuid::Uuid;

// login handler
pub async fn verify_email_handler(
    State(mut state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) -> ApiResponse {
    let email = request.email.trim().to_lowercase();
    let header = headers.get("Authorization");
    let access_token;
    if header.is_none() {
        return AuthResponse::unauthorized();
    } else {
        let header = String::from(header.unwrap().to_str().unwrap());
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
    
    let otp_hash = user_data.otp_hash;

    // the user 


    return AuthResponse::internal_server_error();
}
