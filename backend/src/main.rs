use axum::Router;
use reqwest::{Method, header};
use sqlx::PgPool;
use tower_http::cors::{Any, CorsLayer};

use crate::router::get_router;

pub mod db_types;

pub mod auth;
pub mod infrastructures;
pub mod router;
pub mod workers;
pub mod tester;
use redis::aio::ConnectionManager;

#[derive(Clone)]
pub struct AppState {
    pub database: PgPool,
    pub redis: ConnectionManager,
}
#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    let database = infrastructures::db::connect_to_db().await;

    // bg worker
    let (redis_client, redis_connection) =
        infrastructures::redis::create_connection().await.unwrap();

    let worker_db = database.clone();

    tokio::spawn(async move {
        let res = workers::worker::run_worker(redis_client, worker_db).await;
        if res.is_err() {
            panic!("Error, worker couldn't start");
        }
    });

    // whole app state
    let mut state = AppState {
        database: database,
        redis: redis_connection,
    };

    //test:
    tester::test_(&mut state).await;
    
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION]);


    let router: Router = get_router(state, cors);
    let server = tokio::net::TcpListener::bind("0.0.0.0:5000").await.unwrap();

    axum::serve(server, router).await.unwrap();
}
