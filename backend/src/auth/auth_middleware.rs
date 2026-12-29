use axum::{extract::Request, middleware::Next, response::{IntoResponse, Response}};
use uuid::Uuid;

use crate::auth::{security::JwtService, types::{AuthResponse}};

pub async fn auth_middleware (
    mut request: Request,
    next: Next
) -> Response
{   let headers = request.headers();
    let header = headers.get("Authorization");
    let access_token;
    if header.is_none() {
        return AuthResponse::unauthorized().into_response();
    } else {
        let header = String::from(header.unwrap().to_str().unwrap_or_default());
        access_token = JwtService::from_header(&header);
        if access_token.is_err() {
            return AuthResponse::unauthorized().into_response();
        }
    }

    let token = JwtService::validate_token(&access_token.unwrap());
    match token {
        Err(_) => {
            return AuthResponse::unauthorized().into_response();
        }
        _ => {}
    }

    let token_data = token.unwrap();
    let has_expired = JwtService::is_expired(&token_data.claims);
    if has_expired || token_data.claims.for_email_verification {
        return AuthResponse::unauthorized().into_response();
    }

    let user_id = Uuid::parse_str(&token_data.claims.sub);
    if user_id.is_err() {
        return AuthResponse::internal_server_error().into_response();
    }
    let user_id = user_id.unwrap();
    request.extensions_mut().insert(user_id);
    next.run(request).await
}