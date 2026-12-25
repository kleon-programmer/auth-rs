use std::{error::Error, time::Duration};
use redis::AsyncCommands;
use redis::{
    aio::{ConnectionManager, ConnectionManagerConfig},
    streams::StreamReadReply,
    Client
};
use sqlx::PgPool;

use crate::workers::job_processor::process_job;
use crate::workers::jobs::Job;

const STREAM: &str = "auth_jobs";
const GROUP: &str = "auth_workers";
const CONSUMER: &str = "worker_1";
pub type WorkerError = Box<dyn Error + Send + Sync>;

pub async fn run_worker(client: Client, database: PgPool) -> redis::RedisResult<()> {

    let config = ConnectionManagerConfig::new()
        .set_response_timeout(None);


    let mut redis = ConnectionManager::new_with_config(client, config).await?;


    create_group(&mut redis).await?;

    let http = reqwest::Client::new();

    let email_url = std::env::var("EMAIL_SERVICE_URL")
        .expect("EMAIL_SERVICE_URL missing");

    let auth_key = std::env::var("MICROSERVICES_AUTHENTICATION_KEY")
        .expect("MICROSERVICES_AUTHENTICATION_KEY missing");

    loop {

        let pending = read_messages(&mut redis, "0", None).await?;

        if process_messages(&mut redis, pending, &database,&http, &email_url, &auth_key).await? {
            continue;
        }
        let messages = read_messages(&mut redis, ">", Some(5000)).await?;

        process_messages(&mut redis, messages, &database,&http, &email_url, &auth_key).await?;
    }
}



async fn create_group(redis: &mut ConnectionManager) -> redis::RedisResult<()> {
    let result: redis::RedisResult<String> = redis::cmd("XGROUP")
        .arg("CREATE")
        .arg(STREAM)
        .arg(GROUP)
        .arg("0")
        .arg("MKSTREAM")
        .query_async(redis)
        .await;

    match result {
        Ok(_) => Ok(()),
        Err(error) if error.code() == Some("BUSYGROUP") => Ok(()),
        Err(error) => Err(error),
    }
}

async fn read_messages(
    redis: &mut ConnectionManager,
    id: &str,
    block: Option<usize>,
) -> redis::RedisResult<Option<StreamReadReply>> {
    let mut command = redis::cmd("XREADGROUP");

    command
        .arg("GROUP")
        .arg(GROUP)
        .arg(CONSUMER)
        .arg("COUNT")
        .arg(1);

    if let Some(milliseconds) = block {
        command.arg("BLOCK").arg(milliseconds);
    }

    command
        .arg("STREAMS")
        .arg(STREAM)
        .arg(id);

    command.query_async(redis).await
}

async fn process_messages(
    redis: &mut ConnectionManager,
    reply: Option<StreamReadReply>,
    database: &PgPool,
    http: &reqwest::Client,
    email_url: &str,
    auth_key: &str,
) -> redis::RedisResult<bool> {

    let Some(reply) = reply else {
        return Ok(false);
    };

    let mut processed = false;

    for stream in reply.keys {

        for message in stream.ids {

            let payload = message.map.get("payload").ok_or_else(|| {
                redis::RedisError::from((
                    redis::ErrorKind::Parse,
                    "Missing payload field",
                ))
            })?;


            let payload: String = redis::from_redis_value(payload.clone())?;


            let job: Job = match serde_json::from_str(&payload) {
                Ok(job) => job,
                Err(error) => {
                    panic!("invalid job payload, {} {}", error, payload)
                }
            };


            match process_job(job, &database, http,email_url, auth_key, ).await {
                Ok(()) => {

                    let _: usize = redis
                        .xack(STREAM, GROUP, &[message.id.as_str()])
                        .await?;

                    println!("Job {} completed", message.id);
                    processed = true;
                }
                Err(error) => {


                    eprintln!("Job {} failed: {error}", message.id);

                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    Ok(processed)
}