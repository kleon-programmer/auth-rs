use axum::{Router, http::HeaderValue, routing::post};
use governor::{clock::QuantaInstant, middleware::NoOpMiddleware};

use tower_governor::{
    GovernorLayer, governor::{GovernorConfig, GovernorConfigBuilder}, key_extractor::PeerIpKeyExtractor,
};
use tower_http::cors::{Any, CorsLayer};

use crate::{
    AppState, auth::handlers::{login, refresh, signup, verify_email},
};

type GovConf = GovernorConfig<PeerIpKeyExtractor, NoOpMiddleware<QuantaInstant>>;

// pub fn get_router(state: AppState, cors: CorsLayer)-> Router{
//     Router::new()
//     .route("/auth/login", post(auth::handlers::login::login_handler))
//     // .route("/send_otp", get(auth::handlers::send_otp_debug))
//     .route("/auth/signup", post(auth::handlers::signup::signup_handler))
//     .layer(cors)
//     .with_state(state)
// }

/// Struct used to set up the rate limiters configs
struct RateLimit {}
impl RateLimit {
    fn login_() -> GovConf {
        return GovernorConfigBuilder::default()
            .per_second(12)
            .burst_size(5)
            .finish()
            .unwrap();
    }
    fn signup_() -> GovConf {
        return GovernorConfigBuilder::default()
            .per_second(15)
            .burst_size(5)
            .finish()
            .unwrap();
    }
    fn refresh_() -> GovConf {
        return GovernorConfigBuilder::default()
            .per_second(60)
            .burst_size(2)
            .finish()
            .unwrap();
    }

    fn verify_email_() -> GovConf {
        return GovernorConfigBuilder::default()
            .per_second(30)
            .burst_size(5)
            .finish()
            .unwrap();
    }

    fn otp_resend_() -> GovConf {
        return GovernorConfigBuilder::default()
            .per_second(60)
            .burst_size(3)
            .finish()
            .unwrap();
    }
}

/// ## The App Router, with the different endpoints and rate limiting
pub fn get_router(state: AppState) -> Router {

    let login_router = Router::new()
    .route("/login", post(login::login_handler))
    .layer(GovernorLayer::new( RateLimit::login_()));

    let signup_router =Router::new()
    .route("/signup", post(signup::signup_handler))
    .layer(GovernorLayer::new( RateLimit::signup_()));

    let refresh_router =Router::new()
    .route("/refresh", post(refresh::refresh_handler))
    .layer(GovernorLayer::new( RateLimit::refresh_()));

    let verify_mail_router =Router::new()
    .route("/verify-mail", post(verify_email::verify_email_handler))
    .layer(GovernorLayer::new( RateLimit::verify_email_()));

    let otp_resend_router =Router::new()
    .route("/otp-resend", post(verify_email::otp_resend_handler))
    .layer(GovernorLayer::new( RateLimit::otp_resend_()));

    let combinated_router = login_router
    .merge(signup_router)
    .merge(refresh_router)
    .merge(verify_mail_router)
    .merge(otp_resend_router);

    let cors = CorsLayer::new()
    .allow_origin("http://localhost:8000".parse::<HeaderValue>().unwrap())
    .allow_methods(Any)
    .allow_headers(Any)
    .allow_credentials(true);


    let router = Router::new()
    .nest("/auth", combinated_router)
    .layer(cors)
    .with_state(state);
    return router;

}
