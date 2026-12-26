use axum::{Router, routing::{post}};
use tower_http::cors::CorsLayer;

use crate::{AppState, auth};



pub fn get_router(state: AppState, cors: CorsLayer)-> Router{
    Router::new()
    .route("/auth/login", post(auth::handlers::login::login_handler))
    // .route("/send_otp", get(auth::handlers::send_otp_debug))
    .route("/auth/signup", post(auth::handlers::signup::signup_handler))
    .layer(cors)
    .with_state(state)
}

// sistema job processor new login, 
// sistema login per unwrap, 
// sistema client info legato anche a python. 
// rimuovi questi commenti.