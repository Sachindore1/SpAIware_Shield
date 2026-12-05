use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
use serde_json::json;
use spaiware_sensor::{inspect_memory_write, MemoryWriteEnvelope};
use std::{env, sync::Arc};

struct AppState {
    siem_endpoint: String,
    http_client: reqwest::Client,
    quarantine_threshold: u8,
}

async fn intercept_handler(
    State(state): State<Arc<AppState>>,
    Json(envelope): Json<MemoryWriteEnvelope>,
) -> (StatusCode, Json<serde_json::Value>) {
    let local = inspect_memory_write(&envelope, state.quarantine_threshold);

    // Forward telemetry asynchronously to SpAIware Shield SIEM for L2/L3 correlation
    let siem_url = format!("{}/api/v1/shield/intercept", state.siem_endpoint);
    let forward_payload = json!({
        "payload": envelope.payload,
        "sessionId": envelope.session_id,
        "originSource": envelope.origin_source,
        "originTrust": envelope.origin_trust,
        "modelProvider": envelope.model_provider,
        "memoryKey": envelope.memory_key,
        "agentRuntime": "rust-sensor-v1",
        "enableSemanticAI": true
    });

    let siem_response = state
        .http_client
        .post(&siem_url)
        .json(&forward_payload)
        .send()
        .await;

    match siem_response {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(body) = resp.json::<serde_json::Value>().await {
                return (
                    StatusCode::OK,
                    Json(json!({
                        "rust_prefilter": local,
                        "siem_verdict": body
                    })),
                );
            }
        }
        Err(err) => {
            tracing::warn!("SIEM upstream unreachable, enforcing fail-closed Rust local verdict: {}", err);
        }
        _ => {}
    }

    (
        StatusCode::OK,
        Json(json!({
            "decision": if local.requires_quarantine { "QUARANTINE" } else { "ALLOW" },
            "rust_prefilter": local
        })),
    )
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let siem_endpoint = env::var("SPAIWARE_SIEM_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:3000".to_string());
    let state = Arc::new(AppState {
        siem_endpoint,
        http_client: reqwest::Client::new(),
        quarantine_threshold: 60,
    });

    let app = Router::new()
        .route("/v1/intercept", post(intercept_handler))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8088")
        .await
        .expect("Failed to bind Rust sidecar listener");

    tracing::info!("SpAIware Rust Sidecar Sensor listening on 127.0.0.1:8088");
    axum::serve(listener, app).await.unwrap();
}
