use std::{collections::HashMap, sync::Arc};

use axum::Router;
use sqlx::PgPool;
use tokio::sync::Mutex;

use crate::{router::get_router, ws::WsConnections};

pub mod db_types;

pub mod auth;
pub mod infrastructures;
pub mod router;
pub mod workers;
pub mod tester;
pub mod ws;
use redis::aio::ConnectionManager;

#[derive(Clone)]
pub struct AppState {
    pub database: PgPool,
    pub ws_connections: WsConnections, 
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
    

    let ws_connections: WsConnections = Arc::new(Mutex::new(HashMap::new()));
    // whole app state
    let mut state = AppState {
        database: database,
        ws_connections: ws_connections,
        redis: redis_connection,
    };

    //test:
    tester::test_(&mut state).await;
    
    let router: Router = get_router(state);
    let server = tokio::net::TcpListener::bind("0.0.0.0:5000").await.unwrap();

    axum::serve(server, router).await.unwrap();
}
