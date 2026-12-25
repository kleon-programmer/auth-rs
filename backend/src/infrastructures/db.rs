use sqlx::{PgPool, postgres::PgPoolOptions};


pub async fn connect_to_db()->PgPool{
    let database_url = std::env::var("DATABASE_URL").unwrap();

    let connection = PgPoolOptions::new()
        .max_connections(100)
        .connect(&database_url).await.unwrap();
    
    return connection;
} 