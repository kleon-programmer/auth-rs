use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone)]
pub enum Job {
    SendEmailVerificationMagicLink {
        to: String,
        to_name: String,
        magic_link: String
    },
    SendPasswordResetMagicLink {
        to: String,
        to_name: String,
        magic_link: String,
        ip_address: String,
        location: String,
        device: String,
        browser: String,
        attempt_time: String,
    },
    SendResetPasswordWarn {
        to: String,
        to_name: String,
        ip_address: String,
        location: String,
        device: String,
        browser: String,
        attempt_time: String,
    },
    Welcome {
        to: String,
        to_name: String,
    },

    NewLogin {
        to: String,
        to_name: String,
        ip_address: String,
        location: String,
        device: String,
        browser: String,
        login_time: String,
    },

    RegistrationAttempt {
        to: String,
        to_name: String,
        email: String,
        ip_address: String,
        attempt_time: String,
    },
    TestEmailService,
    DeleteRevokedRefreshTokens,
    DeleteDisabledUsers
}