use serde_json::json;

use crate::workers::jobs::Job::{self};
use crate::workers::worker::WorkerError;

pub async fn process_job(
    job: Job,
    db: &sqlx::PgPool,
    http: &reqwest::Client,
    email_url: &str,
    auth_key: &str,
) -> Result<(), WorkerError> {
    match job {
        Job::DeleteRevokedRefreshTokens => {
            sqlx::query("DELETE FROM refresh_tokens WHERE revoked = TRUE")
                .execute(db)
                .await?;
        }

        Job::NewLogin {
            to,
            to_name,
            ip_address,
            location,
            device,
            browser,
            login_time,
        } => {
            http.post(format!("{email_url}/send/new-login-detected"))
                .json(&json!({
                    "to": to,
                    "to_name": to_name,
                    "ip_address": ip_address,
                    "location": location,
                    "device": device,
                    "browser": browser,
                    "login_time": login_time,
                    "auth_key": auth_key
                }))
                .send()
                .await?
                .error_for_status()?;
        }

        Job::RegistrationAttempt {
            to,
            to_name,
            email,
            ip_address,
            attempt_time,
        } => {
            http.post(format!("{email_url}/send/registration-attempt"))
                .json(&json!({
                    "to": to,
                    "to_name": to_name,
                    "email": email,
                    "ip_address": ip_address,
                    "attempt_time": attempt_time,
                    "auth_key": auth_key
                }))
                .send()
                .await?
                .error_for_status()?;
        }

        Job::SendEmailVerificationMagicLink { to, to_name, magic_link } => {
            http.post(format!("{email_url}/send/magic-link/"))
                .json(&json!({
                    "to": to,
                    "to_name": to_name,
                    "magic_link": magic_link,
                    "auth_key": auth_key
                }))
                .send()
                .await?
                .error_for_status()?;
        }
        Job::SendPasswordResetMagicLink { to, to_name, magic_link, ip_address, location, device, browser, attempt_time } => {
            http.post(format!("{email_url}/send/password-reset/"))
                .json(&json!({
                    "to": to,
                    "to_name": to_name,
                    "magic_link": magic_link,
                    "auth_key": auth_key,
                    "ip_address": ip_address,
                    "attempt_time": attempt_time,
                    "location": location,
                    "device": device,
                    "browser": browser
                }))
                .send()
                .await?
                .error_for_status()?;
        }
        Job::SendResetPasswordWarn {
            to,
            to_name,
            ip_address,
            location,
            device,
            browser,
            attempt_time
        } => {
            http.post(format!("{email_url}/send/password-reset/"))
                .json(&json!({
                    "to": to,
                    "to_name": to_name,
                    "auth_key": auth_key,
                    "ip_address": ip_address,
                    "attempt_time": attempt_time,
                    "location": location,
                    "device": device,
                    "browser": browser
                }))
                .send()
                .await?
                .error_for_status()?;
        }

        Job::Welcome { to, to_name } => {
            http.post(format!("{email_url}/send/welcome"))
                .json(&json!({
                    "to": to,
                    "to_name": to_name,
                    "auth_key": auth_key
                }))
                .send()
                .await?
                .error_for_status()?;
        }
        Job::TestEmailService => {
            http.post(format!("{email_url}/test/"))
                .json(&json!(
                    {"auth_key": auth_key}
                ))
                .send()
                .await?
                .error_for_status()?;
        }
        Job::DeleteDisabledUsers => {
            sqlx::query("DELETE FROM users WHERE is_disabled = TRUE").execute(db).await?;
        }
    }

    Ok(())
}
