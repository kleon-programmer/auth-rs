use redis::Client;
use redis::aio::ConnectionManager;

pub async fn create_connection() -> redis::RedisResult<(Client, ConnectionManager)> {
    let client = Client::open(
        std::env::var("REDIS_URL").expect("REDIS_URL missing")
    )?;

    let connection = ConnectionManager::new(client.clone()).await?;

    Ok((client, connection))
}