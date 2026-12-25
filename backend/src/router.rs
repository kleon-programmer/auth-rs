use axum::{Router, routing::get};
use sqlx::PgPool;

use crate::{AppState, auth};





pub fn get_router(state: AppState)-> Router{
    Router::new()
    .route("/auth/login", get(auth::handlers::login_handler))
    // .route("/send_otp", get(auth::handlers::send_otp_debug))
    .with_state(state)
}