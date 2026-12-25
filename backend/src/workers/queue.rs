use redis::aio::ConnectionManager;
use redis::AsyncCommands;

use crate::workers::jobs::Job;

const STREAM: &str = "auth_jobs";

pub async fn enqueue(
    connection: &mut ConnectionManager,
    job: Job,
) -> redis::RedisResult<()> {
    let payload = serde_json::to_string(&job)
        .expect("Job serialization failed");

    let _: String = connection
        .xadd(STREAM, "*", &[("payload", payload)])
        .await?;

    Ok(())
}