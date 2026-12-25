use axum::Json;

use crate::auth::types::AuthResponse;

impl AuthResponse {
    pub fn internal_server_error() -> Json<AuthResponse> {
        return Json(AuthResponse {
            code: 500,
            message: Some(String::from("Internal Server Error")),
            access_token: None,
            refresh_token: None,
        });
    }
    pub fn invalid_credentials() -> Json<AuthResponse> {
        return Json(AuthResponse {
            code: 401,
            message: Some(String::from("Invalid Credentials")),
            access_token: None,
            refresh_token: None,
        });
    }
    pub fn login_ok(access_token: String, refresh_token: String) -> Json<AuthResponse> {
        return Json(AuthResponse {
            code: 200,
            message: Some(String::from("Ok")),
            access_token: Some(access_token),
            refresh_token: Some(refresh_token),
        });
    }

    pub fn signup_user_alr_exists () -> Json<AuthResponse>{
        return Json(AuthResponse {
            code: 409,
            message: Some(String::from("Conflict")),
            access_token: None,
            refresh_token: None
        });
    }
}
