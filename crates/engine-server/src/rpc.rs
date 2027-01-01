//! JSON-RPC 2.0 handler (`POST /rpc`) and liveness/capabilities endpoint (`GET /health`).

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use engine_client::{exchange_to_wasms_har, BucketOrder, ExchangeQueryFilter, GroupField, HttpEngine, WasmsRedactionRules};
use engine_core::{
    ConnectOptions, RateBudget, RatePolicy, RequestPlan, SafetyPolicy, ScanJobSpec,
    SessionSlotUpdate, SyncStrategy, Target, SCAN_IR_VERSION,
};
use engine_ws::{WsConnectOptions, WsFrame};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::state::{blocking, ServerState};

#[derive(Debug, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct RpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

#[derive(Debug, Serialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    /// `{ "kind": ... }` for an error of the engine, with the name that `error_kind` has in results.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

pub fn check_bearer_auth(headers: &HeaderMap, expected_token: &str) -> bool {
    let Some(raw) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    raw.strip_prefix("Bearer ")
        .map(|tok| tok == expected_token)
        .unwrap_or(false)
}

pub async fn health_handler() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "scanIrVersion": SCAN_IR_VERSION,
        "protocols": {
            "http1": true,
            "http2": true,
            "http3": true,
            "websocket": true
        },
        "tlsBackend": "rustls",
        "scriptLanguages": ["luau"]
    }))
}

pub async fn rpc_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: Body,
) -> impl IntoResponse {
    // Every answer is a JSON-RPC one, also to a request that can't be read, because clients parse what they get.
    // Such a request has no ID that could be trusted, so the answer has none.
    let refused = |status, code, message: String| (status, Json(RpcResponse::err(Value::Null, code, message)));
    // Before the body is read, so that nobody without the token can make the daemon hold a large one.
    if !check_bearer_auth(&headers, &state.config.auth_token) {
        return refused(StatusCode::UNAUTHORIZED, -32001, "unauthorized: invalid bearer token".into());
    }
    let max = state.config.max_request_bytes;
    let too_large = || refused(StatusCode::PAYLOAD_TOO_LARGE, -32600, format!("the request is larger than {max} bytes (HTTP_ENGINE_MAX_REQUEST_BYTES)"));
    let announced = headers.get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if announced.is_some_and(|length| length > max as u64) {
        return too_large();
    }
    let body = match axum::body::to_bytes(body, max).await {
        Ok(body) => body,
        Err(e) => match e.into_inner().downcast_ref::<http_body_util::LengthLimitError>() {
            Some(_) => return too_large(),
            None => return refused(StatusCode::BAD_REQUEST, -32600, "the request body could not be read".into()),
        },
    };
    let json: Value = match serde_json::from_slice(&body) {
        Ok(json) => json,
        Err(e) => return refused(StatusCode::BAD_REQUEST, -32700, format!("parse error: {e}")),
    };
    let req: RpcRequest = match serde_json::from_value(json) {
        Ok(req) => req,
        Err(e) => return refused(StatusCode::BAD_REQUEST, -32600, format!("invalid request: {e}")),
    };

    if req.jsonrpc != "2.0" {
        return (
            StatusCode::OK,
            Json(RpcResponse::err(req.id, -32600, "invalid jsonrpc version")),
        );
    }

    let id = req.id.clone();
    let resp = match dispatch_rpc(&state, &req.method, req.params).await {
        Ok(val) => RpcResponse::ok(id, val),
        Err((code, msg)) => {
            let mut resp = RpcResponse::err(id, code, msg.message);
            if let (Some(error), Some(kind)) = (resp.error.as_mut(), msg.kind) {
                error.data = Some(json!({ "kind": kind }));
            }
            resp
        }
    };
    (StatusCode::OK, Json(resp))
}

/// What went wrong, and for an error of the engine, its kind.
struct Failure {
    message: String,
    kind: Option<&'static str>,
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self { message, kind: None }
    }
}

type Failed = (i32, Failure);

async fn dispatch_rpc(
    state: &Arc<ServerState>,
    method: &str,
    params: Value,
) -> Result<Value, Failed> {
    match method {
        "engine.capabilities" => Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "scanIrVersion": SCAN_IR_VERSION,
            "protocols": ["http/1.0", "http/1.1", "http/2", "http/3", "websocket"],
            "tlsBackends": ["rustls"],
            "http2Profiles": ["default", "chrome", "firefox", "safari"],
            "http3Profiles": ["default", "chrome", "firefox", "safari"],
            "scriptLanguages": ["luau"],
            "criteriaSupport": ["simple", "regex", "jsonpath", "xpath"]
        })),

        "engine.send" => {
            #[derive(Deserialize)]
            struct P {
                plan: RequestPlan,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let rec = state.engine.send(p.plan).await.map_err(engine_err)?;
            serde_json::to_value(rec).map_err(ser_err)
        }

        "engine.sendBatch" => {
            #[derive(Deserialize)]
            struct P {
                strategy: SyncStrategy,
                items: Vec<RequestPlan>,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let mut gate = state.engine.batch(p.strategy);
            for item in p.items {
                gate.queue(item);
            }
            let res = gate.release().await.map_err(engine_err)?;
            serde_json::to_value(res).map_err(ser_err)
        }

        "engine.setRateBudgets" => {
            #[derive(Deserialize)]
            struct P {
                budgets: Vec<RateBudget>,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            state.engine.set_rate_budgets(p.budgets).await;
            Ok(json!({ "ok": true }))
        }

        "payloads.put" => {
            #[derive(Deserialize)]
            struct P {
                items: Vec<String>,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let (sha256, count) = state.engine.payload_store().put(p.items).await;
            Ok(json!({ "sha256": sha256, "count": count }))
        }

        "payloads.has" => {
            #[derive(Deserialize)]
            struct P {
                sha256: String,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let count = state.engine.payload_store().has(&p.sha256).await;
            Ok(json!({ "exists": count.is_some(), "count": count }))
        }

        "jobs.create" => {
            #[derive(Deserialize)]
            struct P {
                spec: ScanJobSpec,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let (job_id, status) = state.create_job(p.spec).await.map_err(engine_err)?;
            Ok(json!({ "jobId": job_id, "status": status }))
        }

        "jobs.expand" => {
            #[derive(Deserialize)]
            struct P {
                spec: ScanJobSpec,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let built = state.engine.expand_job(&p.spec).await.map_err(engine_err)?;
            Ok(json!(built))
        }

        "jobs.list" => {
            let jobs = state.list_jobs().await.map_err(engine_err)?;
            Ok(json!({ "jobs": jobs }))
        }

        "jobs.get" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                job_id: String,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let snap = state
                .job_status(&p.job_id)
                .await
                .map_err(engine_err)?
                .ok_or_else(|| not_found(format!("job not found: {}", p.job_id)))?;
            serde_json::to_value(snap).map_err(ser_err)
        }

        "jobs.delete" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct P {
                job_id: String,
                #[serde(default)]
                keep_exchange_ids: Vec<String>,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let (done, left) = state.delete_job(&p.job_id, p.keep_exchange_ids).await.map_err(engine_err)?;
            Ok(json!({ "deleted": done.deleted, "kept": done.kept, "purged": left.purged, "bytes": left.bytes }))
        }

        "storage.purge" => {
            let left = state.purge().await.map_err(engine_err)?;
            serde_json::to_value(left).map_err(ser_err)
        }

        "jobs.pause" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                job_id: String,
                reason: Option<String>,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let status = state.pause_job(&p.job_id, p.reason).await.map_err(engine_err)?;
            Ok(json!({ "ok": true, "status": status }))
        }

        "jobs.resume" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                job_id: String,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let status = state.resume_job(&p.job_id).await.map_err(engine_err)?;
            Ok(json!({ "ok": true, "status": status }))
        }

        "jobs.updateRate" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                job_id: String,
                rate: RatePolicy,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            state
                .update_job_rate(&p.job_id, p.rate)
                .await
                .map_err(engine_err)?;
            Ok(json!({ "ok": true }))
        }

        "jobs.updateSessionSlot" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                job_id: String,
                slot_id: String,
                update: SessionSlotUpdate,
                #[serde(default = "default_true")]
                auto_resume_slot: bool,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            state
                .update_job_session_slot(&p.job_id, &p.slot_id, p.update, p.auto_resume_slot)
                .await
                .map_err(engine_err)?;
            Ok(json!({ "ok": true }))
        }

        "jobs.getSessionSlot" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                job_id: String,
                slot_id: String,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let slot = state.job_session_slot(&p.job_id, &p.slot_id).await.map_err(engine_err)?;
            Ok(json!(slot))
        }

        "jobs.cancel" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                job_id: String,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let status = state.cancel_job(&p.job_id).await.map_err(engine_err)?;
            Ok(json!({ "ok": true, "status": status }))
        }

        // --- Interactive Managed Sessions ---
        "sessions.open" => {
            #[derive(Deserialize)]
            struct P {
                name: String,
                #[serde(default)]
                safety: SafetyPolicy,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let (session_id, job_id) = state
                .open_session(p.name, p.safety)
                .await
                .map_err(engine_err)?;
            Ok(json!({ "sessionId": session_id, "jobId": job_id }))
        }

        "sessions.send" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                session_id: String,
                plan: RequestPlan,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let rec = state
                .session_send(&p.session_id, p.plan)
                .await
                .map_err(engine_err)?;
            serde_json::to_value(rec).map_err(ser_err)
        }

        "sessions.batch" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                session_id: String,
                strategy: SyncStrategy,
                items: Vec<RequestPlan>,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let res = state
                .session_batch(&p.session_id, p.strategy, p.items)
                .await
                .map_err(engine_err)?;
            serde_json::to_value(res).map_err(ser_err)
        }

        "sessions.close" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                session_id: String,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let completed = state.close_session(&p.session_id).await.map_err(engine_err)?;
            Ok(json!({ "ok": true, "completed": completed }))
        }

        // --- SQLite Result Querying & WASMS HAR 1.2 Export ---
        "results.query" => {
            let mut filter: ExchangeQueryFilter =
                serde_json::from_value(params).map_err(bad_params)?;
            if let Some(id) = &filter.job_id {
                filter.job_id = Some(state.stored_job_id(id).await.map_err(engine_err)?);
            }
            let sqlite = state.sqlite.clone();
            let rows = blocking(move || sqlite.query_summaries(&filter)).await.map_err(engine_err)?;
            Ok(json!({ "rows": rows }))
        }

        "results.getExchange" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                exchange_id: String,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let (sqlite, id) = (state.sqlite.clone(), p.exchange_id.clone());
            let rec = blocking(move || sqlite.get_exchange(&id))
                .await
                .map_err(engine_err)?
                .ok_or_else(|| not_found(format!("exchange not found: {}", p.exchange_id)))?;
            serde_json::to_value(rec).map_err(ser_err)
        }

        // Takes the filter of `results.query` as well.
        "results.summary" => {
            let mut params = params;
            let mut take = |names: &[&str]| {
                let p = params.as_object_mut()?;
                names.iter().find_map(|n| p.remove(*n))
            };
            let group_by: Vec<GroupField> = take(&["groupBy", "group_by"])
                .map_or(Ok(Vec::new()), serde_json::from_value)
                .map_err(bad_params)?;
            let order: BucketOrder = take(&["order"])
                .map_or(Ok(BucketOrder::default()), serde_json::from_value)
                .map_err(bad_params)?;
            let mut filter: ExchangeQueryFilter =
                serde_json::from_value(params).map_err(bad_params)?;
            let job_id = filter
                .job_id
                .ok_or_else(|| (-32602, "jobId is missing".to_string().into()))?;
            filter.job_id = Some(state.stored_job_id(&job_id).await.map_err(engine_err)?);
            let sqlite = state.sqlite.clone();
            let summary = blocking(move || sqlite.summarize(&filter, &group_by, order)).await.map_err(engine_err)?;
            serde_json::to_value(summary).map_err(ser_err)
        }

        "results.exportHar" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                job_id: String,
                exchange_ids: Option<Vec<String>>,
                redaction: Option<WasmsRedactionRules>,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let job_id = state.stored_job_id(&p.job_id).await.map_err(engine_err)?;
            // Reading and converting thousands of exchanges takes a while, so it doesn't run on a thread that
            // serves requests.
            let sqlite = state.sqlite.clone();
            let (entries, hashes) = blocking(move || {
                let ids: Vec<String> = match p.exchange_ids {
                    Some(list) => list,
                    None => sqlite
                        .query_summaries(&ExchangeQueryFilter { job_id: Some(job_id), ..Default::default() })?
                        .into_iter()
                        .map(|r| r.exchange_id)
                        .collect(),
                };
                let mut entries = Vec::with_capacity(ids.len());
                let mut hashes = Vec::with_capacity(ids.len());
                for rec in sqlite.get_exchanges(&ids)? {
                    let har = exchange_to_wasms_har(&rec, p.redaction.as_ref(), "http-engine");
                    hashes.push(har.hash.clone());
                    entries.push(har);
                }
                Ok((entries, hashes))
            })
            .await
            .map_err(engine_err)?;
            Ok(json!({ "entries": entries, "hashes": hashes }))
        }

        "ws.connect" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                target: Target,
                path: String,
                #[serde(default)]
                ws_options: WsConnectOptions,
                #[serde(default)]
                connect_options: ConnectOptions,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let (ws_id, handshake) = state
                .open_ws(&p.target, &p.path, p.ws_options, p.connect_options)
                .await
                .map_err(engine_err)?;
            Ok(json!({
                "wsId": ws_id,
                "handshake": handshake,
            }))
        }

        "ws.send" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                ws_id: String,
                frame: WsFrame,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let ws = state
                .get_ws(&p.ws_id)
                .await
                .ok_or_else(|| not_found(format!("WebSocket session '{}' not found", p.ws_id)))?;
            let rec = ws
                .lock()
                .await
                .send_frame(p.frame)
                .await
                .map_err(engine_err)?;
            serde_json::to_value(rec).map_err(ser_err)
        }

        "ws.sendBurst" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                ws_id: String,
                frames: Vec<WsFrame>,
                #[serde(default)]
                use_tcp_cork: bool,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let ws = state
                .get_ws(&p.ws_id)
                .await
                .ok_or_else(|| not_found(format!("WebSocket session '{}' not found", p.ws_id)))?;
            let recs = ws
                .lock()
                .await
                .send_burst(&p.frames, p.use_tcp_cork)
                .await
                .map_err(engine_err)?;
            serde_json::to_value(recs).map_err(ser_err)
        }

        "ws.recv" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                ws_id: String,
                #[serde(default = "default_ws_timeout_ms")]
                timeout_ms: u64,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let ws = state
                .get_ws(&p.ws_id)
                .await
                .ok_or_else(|| not_found(format!("WebSocket session '{}' not found", p.ws_id)))?;
            let rec = ws
                .lock()
                .await
                .recv_frame(std::time::Duration::from_millis(p.timeout_ms))
                .await
                .map_err(engine_err)?;
            serde_json::to_value(rec).map_err(ser_err)
        }

        "ws.close" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                ws_id: String,
                #[serde(default = "default_ws_close_code")]
                code: u16,
                #[serde(default)]
                reason: String,
            }
            let p: P = serde_json::from_value(params).map_err(bad_params)?;
            let closed = state
                .close_ws(&p.ws_id, p.code, &p.reason)
                .await
                .map_err(engine_err)?;
            Ok(json!({ "closed": closed }))
        }

        other => Err((-32601, format!("method not found: {other}").into())),
    }
}

fn default_ws_timeout_ms() -> u64 {
    5_000
}

fn default_ws_close_code() -> u16 {
    1000
}

fn default_true() -> bool {
    true
}

fn bad_params(e: serde_json::Error) -> Failed {
    (-32602, format!("invalid params: {e}").into())
}

/// `-32004` for what isn't there, whichever method was asked, and `-32000` for the rest.
fn engine_err(e: engine_core::EngineError) -> Failed {
    let code = match e {
        engine_core::EngineError::NotFound(_) => NOT_FOUND,
        _ => -32000,
    };
    (code, Failure { message: e.to_string(), kind: Some(e.kind()) })
}

fn not_found(message: String) -> Failed {
    (NOT_FOUND, Failure { message, kind: Some("not_found") })
}

const NOT_FOUND: i32 = -32004;

fn ser_err(e: serde_json::Error) -> Failed {
    (-32603, format!("serialization error: {e}").into())
}
