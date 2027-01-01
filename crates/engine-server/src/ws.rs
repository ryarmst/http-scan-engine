//! Bidirectional WebSocket control & telemetry endpoint (`GET /ws`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use engine_core::{RatePolicy, SessionSlotUpdate};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::Mutex;

use crate::rpc::check_bearer_auth;
use crate::state::{BusMessage, ServerState};

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsClientMsg {
    Subscribe {
        #[serde(default, rename = "jobIds")]
        job_ids: Vec<String>,
        #[serde(default)]
        channels: Vec<String>,
        #[serde(default, rename = "exchangeMode")]
        exchange_mode: Option<String>,
    },
    Command {
        #[serde(default, rename = "requestId")]
        request_id: String,
        action: String,
        #[serde(rename = "jobId")]
        job_id: String,
        #[serde(default)]
        payload: Value,
    },
}

struct SubscriptionFilter {
    all_jobs: bool,
    job_ids: HashSet<String>,
    channels: HashSet<String>,
    full_exchanges: bool,
}

impl Default for SubscriptionFilter {
    fn default() -> Self {
        let mut channels = HashSet::new();
        channels.insert("telemetry".into());
        channels.insert("lifecycle".into());
        channels.insert("safety".into());
        channels.insert("exchanges".into());
        Self {
            all_jobs: true,
            job_ids: HashSet::new(),
            channels,
            full_exchanges: false,
        }
    }
}

impl SubscriptionFilter {
    fn matches(&self, job_id: &str, channel: &str) -> bool {
        let job_ok = self.all_jobs || self.job_ids.contains(job_id);
        let chan_ok = self.channels.is_empty() || self.channels.contains(channel);
        job_ok && chan_ok
    }
}

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let token_ok = check_bearer_auth(&headers, &state.config.auth_token)
        || query
            .get("token")
            .map(|t| t == &state.config.auth_token)
            .unwrap_or(false);

    if !token_ok {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: Arc<ServerState>) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let filter = Arc::new(Mutex::new(SubscriptionFilter::default()));
    let mut bus_rx = state.bus_tx.subscribe();

    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<String>(256);

    // Task 1: Forward outbound JSON text frames onto the WebSocket sink.
    let writer = tokio::spawn(async move {
        while let Some(txt) = out_rx.recv().await {
            if ws_tx.send(Message::Text(txt.into())).await.is_err() {
                break;
            }
        }
    });

    // Task 2: Forward filtered engine bus messages to this subscriber.
    let out_tx_bus = out_tx.clone();
    let filter_bus = filter.clone();
    let bus_forwarder = tokio::spawn(async move {
        loop {
            let msg = match bus_rx.recv().await {
                Ok(msg) => msg,
                // The client read too slowly and messages were dropped. It is told how many, and goes on getting
                // the later ones. The results themselves are all in the database.
                Err(RecvError::Lagged(missed)) => {
                    let notice = json!({ "type": "lagged", "missed": missed }).to_string();
                    if out_tx_bus.send(notice).await.is_err() {
                        break;
                    }
                    continue;
                }
                Err(RecvError::Closed) => break,
            };
            let payload_str = {
                let f = filter_bus.lock().await;
                match msg {
                    BusMessage::Event {
                        job_id,
                        channel,
                        event,
                    } => {
                        if !f.matches(&job_id, channel) {
                            None
                        } else {
                            serde_json::to_string(&event).ok()
                        }
                    }
                    BusMessage::Exchange {
                        job_id,
                        summary,
                        full,
                    } => {
                        if !f.matches(&job_id, "exchanges") {
                            None
                        } else if f.full_exchanges {
                            serde_json::to_string(&json!({
                                "type": "exchange",
                                "jobId": job_id,
                                "record": *full
                            }))
                            .ok()
                        } else {
                            serde_json::to_string(&json!({
                                "type": "exchange_summary",
                                "jobId": job_id,
                                "item": summary
                            }))
                            .ok()
                        }
                    }
                }
            };

            if let Some(txt) = payload_str {
                if out_tx_bus.send(txt).await.is_err() {
                    break;
                }
            }
        }
    });

    // Main loop: Process inbound client subscriptions and real-time control commands.
    while let Some(Ok(frame)) = ws_rx.next().await {
        match frame {
            Message::Text(txt) => {
                match serde_json::from_str::<WsClientMsg>(&txt) {
                    Ok(WsClientMsg::Subscribe {
                        job_ids,
                        channels,
                        exchange_mode,
                    }) => {
                        let mut f = filter.lock().await;
                        f.all_jobs = job_ids.is_empty() || job_ids.iter().any(|j| j == "*");
                        f.job_ids = job_ids.into_iter().collect();
                        if !channels.is_empty() {
                            f.channels = channels.into_iter().collect();
                        }
                        f.full_exchanges = exchange_mode.as_deref() == Some("full");
                        let _ = out_tx
                            .send(json!({ "type": "subscribed", "ok": true }).to_string())
                            .await;
                    }
                    Ok(WsClientMsg::Command {
                        request_id,
                        action,
                        job_id,
                        payload,
                    }) => {
                        let res = execute_ws_command(&state, &action, &job_id, payload).await;
                        let ack = match res {
                            Ok(()) => json!({
                                "type": "command_ack",
                                "requestId": request_id,
                                "ok": true
                            }),
                            Err(msg) => json!({
                                "type": "command_ack",
                                "requestId": request_id,
                                "ok": false,
                                "error": msg
                            }),
                        };
                        let _ = out_tx.send(ack.to_string()).await;
                    }
                    Err(e) => {
                        let _ = out_tx
                            .send(
                                json!({ "type": "error", "message": format!("bad ws frame: {e}") })
                                    .to_string(),
                            )
                            .await;
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    bus_forwarder.abort();
    drop(out_tx);
    let _ = writer.await;
}

async fn execute_ws_command(
    state: &Arc<ServerState>,
    action: &str,
    job_id: &str,
    payload: Value,
) -> Result<(), String> {
    match action {
        "pause" => {
            let reason = payload
                .get("reason")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            state
                .pause_job(job_id, reason)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        "resume" => state
            .resume_job(job_id)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string()),
        "update_rate" => {
            let rate: RatePolicy = serde_json::from_value(payload).map_err(|e| e.to_string())?;
            state
                .update_job_rate(job_id, rate)
                .await
                .map_err(|e| e.to_string())
        }
        "update_session_slot" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                slot_id: String,
                update: SessionSlotUpdate,
                #[serde(default = "default_true")]
                auto_resume_slot: bool,
            }
            let p: P = serde_json::from_value(payload).map_err(|e| e.to_string())?;
            state
                .update_job_session_slot(job_id, &p.slot_id, p.update, p.auto_resume_slot)
                .await
                .map_err(|e| e.to_string())
        }
        "cancel" => state
            .cancel_job(job_id)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string()),
        other => Err(format!("unknown ws command action: {other}")),
    }
}

fn default_true() -> bool {
    true
}
