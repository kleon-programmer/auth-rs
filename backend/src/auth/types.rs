use axum::{Json};
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};


#[derive(Serialize, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    pub remember_me: Option<bool>
}

#[derive(Serialize, Deserialize)]
pub struct SignupRequest {
    pub email: String,
    pub name: Option<String>,
    pub password: String
}


#[derive(Serialize, Deserialize)]
pub struct RefreshAccessTokenRequest {
    pub remember_me: Option<bool>
}


#[derive(Serialize)]
pub struct AuthResponse {
    pub code: u16,
    pub message: Option<String>,
    pub access_token: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct RefreshRequest {
    pub access_token: String,
    pub refresh_token: String
}


#[derive(Serialize, Deserialize)]
pub struct VerifyEmailRequest {
    pub token: String
}


#[derive(Deserialize)]
pub struct ResetPasswordTokenRequest {
    pub token: String,
    pub new_password: String,
}

pub struct ClientInfo {
    pub ip_address: String,
    pub user_agent: String,
    pub location: String,
    pub browser: String,
    pub device: String,
}

#[derive(serde::Deserialize)]
pub struct GeoResponse {
    pub city: Option<String>,
    pub country_code: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(serde::Deserialize)]
pub struct ResetPasswordRequest {
    pub email: String
}
pub type ApiResponse = (axum::http::StatusCode, (CookieJar, Json<AuthResponse>));