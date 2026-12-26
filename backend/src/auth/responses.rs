use axum::{Json, http::StatusCode};

use crate::auth::types::{ApiResponse, AuthResponse};

impl AuthResponse {
    pub fn internal_server_error() -> ApiResponse {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(AuthResponse {
                code: 500,
                message: Some(String::from("Internal Server Error")),
                access_token: None,
                refresh_token: None,
            }),
        )
    }

    pub fn invalid_credentials() -> ApiResponse {
        (
            StatusCode::UNAUTHORIZED,
            Json(AuthResponse {
                code: 401,
                message: Some(String::from("Invalid Credentials")),
                access_token: None,
                refresh_token: None,
            }),
        )
    }

    pub fn login_ok(access_token: String, refresh_token: String) -> ApiResponse {
        (
            StatusCode::OK,
            Json(AuthResponse {
                code: 200,
                message: Some(String::from("Ok")),
                access_token: Some(access_token),
                refresh_token: Some(refresh_token),
            }),
        )
    }

    pub fn signup_user_alr_exists() -> ApiResponse {
        (
            StatusCode::CONFLICT,
            Json(AuthResponse {
                code: 409,
                message: Some(String::from("Conflict")),
                access_token: None,
                refresh_token: None,
            }),
        )
    }

    pub fn signup_ok(access_token: String, refresh_token: String) -> ApiResponse {
        (
            StatusCode::OK,
            Json(AuthResponse {
                code: 200,
                message: Some(String::from("Ok")),
                access_token: Some(access_token),
                refresh_token: Some(refresh_token),
            }),
        )
    }

    pub fn unauthorized() -> ApiResponse {
        (
            StatusCode::UNAUTHORIZED,
            Json(AuthResponse {
                code: 401,
                message: Some(String::from("Unauthorized")),
                access_token: None,
                refresh_token: None,
            }),
        )
    }

    pub fn email_alr_verified() -> ApiResponse {
        (
            StatusCode::BAD_REQUEST,
            Json(AuthResponse {
                code: 400,
                message: Some(String::from("Email Already Verified")),
                access_token: None,
                refresh_token: None,
            }),
        )
    }

    pub fn otp_not_valid() -> ApiResponse {
        (
            StatusCode::BAD_REQUEST,
            Json(AuthResponse {
                code: 400,
                message: Some(String::from("OTP Not Valid")),
                access_token: None,
                refresh_token: None,
            }),
        )
    }
    pub fn email_verified_success() -> ApiResponse {
        (
            StatusCode::OK,
            Json(AuthResponse {
                code: 200,
                message: Some(String::from("Email Verified Successfully")),
                access_token: None,
                refresh_token: None,
            }),
        )
    }
}
