use chrono::{DateTime, Utc};
use sqlx::prelude::FromRow;
use uuid::Uuid;


#[derive(FromRow)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub name: Option<String>,
    pub password_hash: String,
    pub email_verified: bool,
    pub email_verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub is_disabled: bool,
    pub last_password_change: Option<DateTime<Utc>>
}


#[derive(FromRow)]
pub struct RefreshToken {
    pub id: Uuid,
    pub token_hash: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub user_id: Uuid,
    pub revoked: bool,
    pub revoked_at: Option<bool>,
    pub for_email_verification: bool
}

#[derive(FromRow)]
pub struct MagicLink {
    pub id: Uuid,
    pub token_hash: String,
    pub created_at: DateTime<Utc>,
    pub user_id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]

pub struct MagicLinkPassReset {
    pub id: Uuid,
    pub token_hash: String,
    pub created_at: DateTime<Utc>,
    pub user_id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub revoked_at: Option<DateTime<Utc>>
}


#[derive(FromRow)]
pub struct MagicLinkVerificationData {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_hash: String,
    pub email: String,
    pub name: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>
}