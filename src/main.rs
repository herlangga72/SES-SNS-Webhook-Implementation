mod clickhouse;
mod db;
mod ses;
mod verify;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use db::TraceDb;
use ses::{SesEvent, SnsMessage};
use std::env;
use tracing::{error, info, warn};
use verify::SnsVerifier;

#[derive(Clone)]
struct AppState {
    db: TraceDb,
    writer: tokio::sync::mpsc::Sender<(String, ses::TraceRecord)>,
    http: reqwest::Client,
    verifier: SnsVerifier,
    skip_verify: bool,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            env::var("RUST_LOG").unwrap_or_else(|_| "ses_handler=info,tower_http=info".into()),
        )
        .init();

    std::panic::set_hook(Box::new(|info| {
        error!(panic = %info, "caught panic; continuing execution");
    }));

    let db_path = env::var("DATABASE_PATH").unwrap_or_else(|_| "ses_traces.db".into());
    let bind_addr: std::net::SocketAddr = env::var("BIND_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:3000".into())
        .parse()
        .expect("invalid BIND_ADDR");
    let skip_verify = env::var("SKIP_SNS_VERIFY").map(|v| v == "1").unwrap_or(false);

    let db = TraceDb::open(&db_path)
        .await
        .expect("failed to open libsql database");
    let http = reqwest::Client::new();
    let verifier = SnsVerifier::new(http.clone());

    let ch_cfg = clickhouse::ClickHouseConfig::load();
    clickhouse::spawn_drainer(db.clone(), http.clone(), ch_cfg);

    let writer = db.spawn_writer();
    let state = AppState {
        db,
        writer,
        http,
        verifier,
        skip_verify,
    };

    let app = Router::new()
        .route("/", post(handle_sns_webhook))
        .route("/health", get(health))
        .route("/sns/ses", post(handle_sns_webhook))
        .route("/traces/:message_id", get(get_traces))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("failed to bind address");
    info!(%bind_addr, %db_path, skip_verify, "SES SNS webhook server listening");

    axum::serve(listener, app).await.expect("server error");
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn get_traces(
    State(state): State<AppState>,
    Path(message_id): Path<String>,
) -> impl IntoResponse {
    match state.db.get_traces_by_message_id(&message_id).await {
        Ok(traces) => (StatusCode::OK, Json(serde_json::json!({ "traces": traces }))).into_response(),
        Err(e) => {
            error!(error = %e, "database query failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "database error").into_response()
        }
    }
}

async fn handle_sns_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let msg: SnsMessage = match serde_json::from_slice(&body) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "invalid SNS JSON payload");
            return (StatusCode::BAD_REQUEST, "invalid SNS JSON").into_response();
        }
    };

    if !state.skip_verify {
        if let Err(e) = state.verifier.verify(&msg).await {
            warn!(error = %e, message_id = %msg.message_id, "SNS signature verification failed");
            return (StatusCode::FORBIDDEN, "invalid signature").into_response();
        }
    }

    let header_type = headers
        .get("x-amz-sns-message-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(&msg.msg_type);

    match header_type {
        "SubscriptionConfirmation" => {
            if let Some(url) = &msg.subscribe_url {
                info!(topic = %msg.topic_arn, "confirming SNS subscription");
                if let Err(e) = state.http.get(url).send().await {
                    error!(error = %e, "failed to confirm SNS subscription");
                    return (StatusCode::BAD_GATEWAY, "subscription confirmation failed")
                        .into_response();
                }
            }
            (StatusCode::OK, "subscription confirmed").into_response()
        }
        "UnsubscribeConfirmation" => {
            info!(topic = %msg.topic_arn, "received SNS UnsubscribeConfirmation");
            (StatusCode::OK, "ok").into_response()
        }
        "Notification" => {
            let ses_event: SesEvent = match serde_json::from_str(&msg.message) {
                Ok(ev) => ev,
                Err(e) => {
                    warn!(error = %e, sns_message_id = %msg.message_id, "failed to parse SES event");
                    return (StatusCode::BAD_REQUEST, "invalid SES event JSON").into_response();
                }
            };

            let record = ses_event.into_trace_record(msg.message);
            info!(
                event_type = %record.event_type,
                message_id = %record.message_id,
                should_suppress = record.should_suppress,
                "processed SES trace event"
            );

            if let Err(e) = state.writer.send((msg.message_id, record)).await {
                error!(error = %e, "trace writer channel closed");
                return (StatusCode::INTERNAL_SERVER_ERROR, "writer error").into_response();
            }
            (StatusCode::OK, "ok").into_response()
        }
        other => {
            warn!(msg_type = %other, "unhandled SNS message type");
            (StatusCode::OK, "ignored").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_health_endpoint() {
        let resp = health().await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
