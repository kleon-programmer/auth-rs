
use axum::{Json, http::StatusCode};
use axum_extra::extract::{CookieJar};

use crate::auth::types::{ApiResponse, AuthResponse};

impl AuthResponse {
    pub fn internal_server_error() -> ApiResponse {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 500,
                    message: Some(String::from("Internal Server Error")),
                    access_token: None,
                }),
            ),
        )
    }

    pub fn invalid_credentials() -> ApiResponse {
        (
            StatusCode::UNAUTHORIZED,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 401,
                    message: Some(String::from("Invalid Credentials")),
                    access_token: None,
                }),
            ),
        )
    }

    pub fn login_ok(
        access_token: String,
        jar: CookieJar,
    ) -> ApiResponse {
        (
            StatusCode::OK,
            (
                jar,
                Json(AuthResponse {
                    code: 200,
                    message: Some(String::from("Ok")),
                    access_token: Some(access_token),
                }),
            ),
        )
    }

    pub fn ok()-> ApiResponse {
        (
            StatusCode::OK,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 200,
                    message: Some(String::from("Ok")),
                    access_token: None,
                }),
            ),
        )
    }

    pub fn signup_user_alr_exists() -> ApiResponse {
        (
            StatusCode::CONFLICT,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 409,
                    message: Some(String::from("Conflict")),
                    access_token: None,
                }),
            ),
        )
    }

    pub fn signup_ok(
        access_token: String,
        jar: CookieJar,
    ) -> ApiResponse {
        (
            StatusCode::OK,
            (
                jar,
                Json(AuthResponse {
                    code: 200,
                    message: Some(String::from("Ok")),
                    access_token: Some(access_token),
                }),
            ),
        )
    }

    pub fn unauthorized() -> ApiResponse {
        (
            StatusCode::UNAUTHORIZED,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 401,
                    message: Some(String::from("Unauthorized")),
                    access_token: None,
                }),
            ),
        )
    }

    pub fn login_email_not_verified() -> ApiResponse {
        (
            StatusCode::UNAUTHORIZED,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 401,
                    message: Some(String::from("This email has not been verified.")),
                    access_token: None,
                }),
            ),
        )
    }

    pub fn email_alr_verified() -> ApiResponse {
        (
            StatusCode::BAD_REQUEST,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 400,
                    message: Some(String::from("Email Already Verified")),
                    access_token: None,
                }),
            ),
        )
    }


    pub fn email_verified_success() -> ApiResponse {
        (
            StatusCode::OK,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 200,
                    message: Some(String::from("Email verified successfully")),
                    access_token: None,
                }),
            ),
        )
    }

    pub fn bad_request() -> ApiResponse {
        (
            StatusCode::BAD_REQUEST,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 400,
                    message: Some(String::from("Bad Request")),
                    access_token: None,
                }),
            ),
        )
    }

    pub fn invalid_token() -> ApiResponse {
        (
            StatusCode::BAD_REQUEST,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 400,
                    message: Some(String::from("INVALID_TOKEN")),
                    access_token: None,
                }),
            ),
        )
    }
    pub fn refresh_ok(
        access_token: String,
        jar: CookieJar,
    ) -> ApiResponse {
        (
            StatusCode::OK,
            (
                jar,
                Json(AuthResponse {
                    code: 200,
                    message: Some(String::from("Ok")),
                    access_token: Some(access_token),
                }),
            ),
        )
    }
    
    pub fn new_mg_link_ok(
    ) -> ApiResponse {
        (
            StatusCode::OK,
            (
               CookieJar::new(),
                Json(AuthResponse {
                    code: 200,
                    message: Some(String::from("New magic link sent successfully.")),
                    access_token: None,
                }),
            ),
        )
    }
    pub fn refresh_for_email_ok(
        access_token: String,
        jar: CookieJar,
    ) -> ApiResponse {
        (
            StatusCode::OK,
            (
               jar,
                Json(AuthResponse {
                    code: 200,
                    message: Some(String::from("Ok")),
                    access_token: Some(access_token),
                }),
            ),
        )
    }
    pub fn email_verification_expired(jar: CookieJar) -> ApiResponse {
    (
        StatusCode::UNAUTHORIZED,
        (
            jar,
            Json(AuthResponse {
                code: 401,
                message: Some(String::from(
                    "Email verification period has expired, this account has been deleted."
                )),
                access_token: None,
            }),
        ),
    )
}
    pub fn bad_request_weak_password () -> ApiResponse {
        (
            StatusCode::UNAUTHORIZED,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 401,
                    message: Some(String::from(
                        "Weak Password"
                    )),
                    access_token: None,
                }),
            ),
        )
    }
    pub fn password_change_ok () -> ApiResponse {
        (
            StatusCode::OK,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 200,
                    message: Some(String::from(
                        "Password changed successfully"
                    )),
                    access_token: None,
                }),
            ),
        )
    }

    pub fn password_reset_ok () -> ApiResponse {
        (
            StatusCode::OK,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 200,
                    message: Some(String::from(
                        "Password resetted successfully"
                    )),
                    access_token: None,
                }),
            ),
        )
    }

    pub fn ok_check_email () -> ApiResponse {
        (
            StatusCode::OK,
            (
                CookieJar::new(),
                Json(AuthResponse {
                    code: 200,
                    message: Some(String::from(
                        "Check email for further instructions."
                    )),
                    access_token: None,
                }),
            ),
        )
    }
    
}
