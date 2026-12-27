use chrono::{DateTime, Utc};
use sqlx::prelude::FromRow;
use uuid::Uuid;


#[derive(FromRow)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub name: Option<String>,
    pub password_hash: String,
    pub otp_hash: Option<String>,
    pub email_verified: bool,
    pub email_verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub otp_expires_at: Option<DateTime<Utc>>,
    pub is_disabled: bool
}


#[derive(FromRow)]
pub struct RefreshToken {
    pub id: Uuid,
    pub token_hash: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub user_id: Uuid,
    pub revoked: bool,
    pub revoked_at: Option<bool>
}
