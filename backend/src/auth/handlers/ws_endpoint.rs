use std::time::Duration;

use axum::{
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    response::IntoResponse,
};
use tokio::{sync::mpsc, time::timeout};
use uuid::Uuid;

use crate::{
    AppState,
    auth::{security::JwtService},
};

pub async fn ws_endpoint(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(mut socket: WebSocket, state: AppState) {
    // the client should send their jwt
    let received = timeout(Duration::from_secs(2), socket.recv()).await;

    let token = match received {
        Ok(Some(Ok(Message::Text(token)))) => token.to_string(),
        _ => {
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
    };

    let token_data = JwtService::validate_token(&token);
    match token_data {
        Err(_) => {
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
        _ => {}
    }

    let token_data = token_data.unwrap();
    let has_expired = JwtService::is_expired(&token_data.claims);
    if has_expired || !token_data.claims.for_email_verification {
        let _ = socket.send(Message::Close(None)).await;
        return;
    }

    let user_id = Uuid::parse_str(&token_data.claims.sub);
    if user_id.is_err() {
        let _ = socket.send(Message::Close(None)).await;
        return;
    }
    let user_id = user_id.unwrap();

    let (tx, mut rx) = mpsc::channel::<String>(32);
    state
        .ws_connections
        .lock()
        .await
        .entry(user_id)
        .or_default()
        .push(tx);

    ///////////////////////////////////////////////////
    ////////////// SEND MESSAGES TO CLIENT ////////////
    ///////////////////////////////////////////////////
    while let Some(message) = rx.recv().await {
        let _ = socket.send(Message::Text(message.clone().into())).await;
        if message == "email_verified" {
            let __ = socket.send(Message::Close(None)).await;
            return;
        }
    }
    //////////////////////////////////////////////////
}
