use axum::{
    Router,
    http::{HeaderValue, Method, header},
    routing::{get, post},
};
use governor::{clock::QuantaInstant, middleware::NoOpMiddleware};

use tower_governor::{
    GovernorLayer,
    governor::{GovernorConfig, GovernorConfigBuilder},
    key_extractor::SmartIpKeyExtractor,
};
use tower_http::cors::CorsLayer;

use crate::{
    AppState,
    auth::handlers::{login, refresh, signup, verify_email, ws_endpoint::ws_endpoint},
};

type GovConf = GovernorConfig<SmartIpKeyExtractor, NoOpMiddleware<QuantaInstant>>;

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
            .key_extractor(SmartIpKeyExtractor)
            .per_second(12)
            .burst_size(5)
            .finish()
            .unwrap();
    }
    fn signup_() -> GovConf {
        return GovernorConfigBuilder::default()
            .key_extractor(SmartIpKeyExtractor)
            .per_second(15)
            .burst_size(5)
            .finish()
            .unwrap();
    }
    fn refresh_() -> GovConf {
        return GovernorConfigBuilder::default()
            .key_extractor(SmartIpKeyExtractor)
            .per_second(60)
            .burst_size(2)
            .finish()
            .unwrap();
    }

    fn verify_email_page_() -> GovConf {
        return GovernorConfigBuilder::default()
            .key_extractor(SmartIpKeyExtractor)
            .per_second(2)
            .burst_size(30)
            .finish()
            .unwrap();
    }
    fn verify_email_() -> GovConf {
        return GovernorConfigBuilder::default()
            .key_extractor(SmartIpKeyExtractor)
            .per_second(30)
            .burst_size(5)
            .finish()
            .unwrap();
    }

    fn magic_link_resend_() -> GovConf {
        return GovernorConfigBuilder::default()
            .key_extractor(SmartIpKeyExtractor)
            .per_second(60)
            .burst_size(3)
            .finish()
            .unwrap();
    }

    fn ws_() -> GovConf {
        return GovernorConfigBuilder::default()
            .key_extractor(SmartIpKeyExtractor)
            .per_second(2)
            .burst_size(2)
            .finish()
            .unwrap();
    }
}

/// ## The App Router, with the different endpoints and rate limiting
pub fn get_router(state: AppState) -> Router {
    let login_router = Router::new()
        .route("/login", post(login::login_handler))
        .layer(GovernorLayer::new(RateLimit::login_()));

    let signup_router = Router::new()
        .route("/signup", post(signup::signup_handler))
        .layer(GovernorLayer::new(RateLimit::signup_()));

    let refresh_router = Router::new()
        .route("/refresh", post(refresh::refresh_handler))
        .layer(GovernorLayer::new(RateLimit::refresh_()));

    // verify email
    let verify_mail_page = Router::new()
        .route("/verify-email/{token}", get(verify_email::verify_email_endpoint))
        .layer(GovernorLayer::new(RateLimit::verify_email_page_()));

    let verify_email_router = Router::new()
        .route("/magic/verify", post(verify_email::verify_email_handler))
        .layer(GovernorLayer::new(RateLimit::verify_email_()));

    let magic_link_resend_router = Router::new()
        .route(
            "/magic/resend",
            post(verify_email::magic_link_resend_handler),
        )
        .layer(GovernorLayer::new(RateLimit::magic_link_resend_()));

    let combinated_router = login_router
        .merge(signup_router)
        .merge(refresh_router)
        .merge(magic_link_resend_router)
        .merge(verify_mail_page)
        .merge(verify_email_router);

    let cors = CorsLayer::new()
        .allow_origin("http://localhost:8000".parse::<HeaderValue>().unwrap())
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
        .allow_credentials(true);

    let ws_router = Router::new()
        .route("/ws-email-verify", get(ws_endpoint))
        .layer(GovernorLayer::new(RateLimit::ws_()));

    let router = Router::new()
        .nest("/auth", combinated_router)
        .merge(ws_router)
        .layer(cors)
        .with_state(state);
    return router;
}
