use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone)]
pub enum Job {
    SendMagicLink {
        to: String,
        to_name: String,
        magic_link: String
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