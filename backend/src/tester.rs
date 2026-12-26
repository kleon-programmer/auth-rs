
use std::env;

use crate::{
    AppState,
    workers::{self, jobs::Job},
};

fn log(message: &str, success: bool) {
    let (color, status) = if success {
        ("\x1b[32m", "SUCCESS")
    } else {
        ("\x1b[31m", "ERROR")
    };

    println!("{color}[{status}]\x1b[0m {message}");
}

pub async fn test_(state: &mut AppState) {
    let _database_url =
        env::var("DATABASE_URL").expect("(env) DATABASE_URL missing");

    let _postgres_user =
        env::var("POSTGRES_USER").expect("(env) POSTGRES_USER missing");

    let _postgres_password =
        env::var("POSTGRES_PASSWORD").expect("(env) POSTGRES_PASSWORD missing");

    let _postgres_db =
        env::var("POSTGRES_DB").expect("(env) POSTGRES_DB missing");

    let _jwt_encoding_key =
        env::var("JWT_ENCODING_KEY").expect("(env) JWT_ENCODING_KEY missing");

    let auth_key =
        env::var("MICROSERVICES_AUTHENTICATION_KEY")
            .expect("(env) MICROSERVICES_AUTHENTICATION_KEY missing");

    let _email_service_port =
        env::var("EMAIL_SERVICE_PORT").expect("(env) EMAIL_SERVICE_PORT missing");

    let _smtp_host =
        env::var("SMTP_HOST").expect("(env) SMTP_HOST missing");

    let _smtp_port =
        env::var("SMTP_PORT").expect("(env) SMTP_PORT missing");

    let _smtp_user =
        env::var("SMTP_USER").expect("(env) SMTP_USER missing");

    let _smtp_password =
        env::var("SMTP_PASS").expect("(env) SMTP_PASS missing");

    let email_service_url =
        env::var("EMAIL_SERVICE_URL").expect("(env) EMAIL_SERVICE_URL missing");

    let _test_email =
        env::var("TEST_EMAIL").expect("(env) TEST_EMAIL missing");

    let _redis_url =
        env::var("REDIS_URL").expect("(env) REDIS_URL missing");

    log("(env) Environment variables checked", true);

    let redis = &mut state.redis;
    let database = &state.database;

    let redis_test = async {
        let response: String = redis::cmd("PING")
            .query_async(&mut *redis)
            .await
            .map_err(|e| format!("(redis) PING failed: {e}"))?;

        if response != "PONG" {
            return Err(format!(
                "(redis) unexpected PING response: {response}"
            ));
        }

        workers::queue::enqueue(
            &mut *redis,
            Job::TestEmailService,
        )
        .await
        .map_err(|e| format!("(worker) enqueue failed: {e}"))?;

        Ok::<(), String>(())
    };

    let postgres_test = async {
        let mut tx = database
            .begin()
            .await
            .map_err(|e| format!("(postgres) transaction failed: {e}"))?;

        sqlx::query(
            "CREATE TEMPORARY TABLE test_connection (
                id SERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL
            )",
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("(postgres) create table failed: {e}"))?;

        let inserted_id: i32 = sqlx::query_scalar(
            "INSERT INTO test_connection (name, email)
             VALUES ($1, $2)
             RETURNING id",
        )
        .bind("Kleon")
        .bind("test@example.com")
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("(postgres) insert failed: {e}"))?;

        let selected_name: String =
            sqlx::query_scalar(
                "SELECT name FROM test_connection WHERE id = $1",
            )
            .bind(inserted_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| format!("(postgres) select failed: {e}"))?;

        if selected_name != "Kleon" {
            return Err(format!(
                "(postgres) select data mismatch: {selected_name}"
            ));
        }

        let affected_rows = sqlx::query(
            "UPDATE test_connection SET name = $1 WHERE id = $2",
        )
        .bind("Updated")
        .bind(inserted_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("(postgres) update failed: {e}"))?
        .rows_affected();

        if affected_rows != 1 {
            return Err("(postgres) update failed".to_string());
        }

        let updated_name: String =
            sqlx::query_scalar(
                "SELECT name FROM test_connection WHERE id = $1",
            )
            .bind(inserted_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| format!("(postgres) select after update failed: {e}"))?;

        if updated_name != "Updated" {
            return Err(format!(
                "(postgres) update data mismatch: {updated_name}"
            ));
        }

        let affected_rows = sqlx::query(
            "DELETE FROM test_connection WHERE id = $1",
        )
        .bind(inserted_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("(postgres) delete failed: {e}"))?
        .rows_affected();

        if affected_rows != 1 {
            return Err("(postgres) delete failed".to_string());
        }

        tx.rollback()
            .await
            .map_err(|e| format!("(postgres) rollback failed: {e}"))?;

        Ok::<(), String>(())
    };

    let email_test = async {
        reqwest::Client::new()
            .post(format!("{email_service_url}/test/"))
            .json(&serde_json::json!({
                "auth_key": auth_key
            }))
            .send()
            .await
            .map_err(|e| format!("(email-service) request failed: {e}"))?
            .error_for_status()
            .map_err(|e| format!("(email-service) HTTP error: {e}"))?;

        Ok::<(), String>(())
    };

    let (redis_result, postgres_result, email_result) =
        tokio::join!(
            redis_test,
            postgres_test,
            email_test
        );

    let mut all_successful = true;

    match redis_result {
        Ok(()) => log("(redis) Tests completed successfully", true),
        Err(error) => {
            log(&error, false);
            all_successful = false;
        }
    }

    match postgres_result {
        Ok(()) => log("(postgres) Tests completed successfully", true),
        Err(error) => {
            log(&error, false);
            all_successful = false;
        }
    }

    match email_result {
        Ok(()) => log("(email-service) Tests completed successfully", true),
        Err(error) => {
            log(&error, false);
            all_successful = false;
        }
    }

    println!("----------------------------------------");

    if all_successful {
        log("All service tests completed successfully!", true);
    } else {
        log("One or more service tests failed!", false);
        panic!("Service tests failed");
    }

    println!("----------------------------------------");
}
