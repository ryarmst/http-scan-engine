use std::collections::BTreeMap;
use std::time::Duration;

use engine_client::{HttpEngine, HttpEngineBuilder};
use engine_core::{
    RatePolicy, RequestPlan, SafetyPolicy, ScanJobSpec, ScriptLanguage, ScriptLimits, ScriptSpec,
    Target, WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use engine_server::{build_app, ServerConfig};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMsg;

async fn spawn_target_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let path = raw
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                let body = format!(r#"{{"echo":"{path}"}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    addr
}

async fn rpc_call(
    client: &engine_client::DefaultHttpEngine,
    port: u16,
    token: &str,
    method: &str,
    params: Value,
) -> Value {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    });
    let req = WireRequest::post("/rpc")
        .with_header("Authorization", format!("Bearer {token}"))
        .with_header("Content-Type", "application/json")
        .with_body(serde_json::to_vec(&payload).unwrap());
    let rec = client
        .send(RequestPlan::new(Target::http("127.0.0.1", port), req))
        .await
        .unwrap();
    assert_eq!(rec.metrics.status_code, Some(200));
    serde_json::from_slice(&rec.response.unwrap().body).unwrap()
}

#[tokio::test]
async fn daemon_auth_health_rpc_ws_luau_job_and_har_export() {
    let target_addr = spawn_target_server().await;
    let token = "test-daemon-token-123";

    let (app, _state) = build_app(ServerConfig {
        auth_token: token.into(),
        allowed_origins: vec![],
        sqlite_path: None,
        ..ServerConfig::default()
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = HttpEngineBuilder::new().build().unwrap();

    // 1. /health reports capabilities cleanly.
    let health = client
        .get(&format!("http://127.0.0.1:{}/health", daemon_addr.port()))
        .await
        .unwrap();
    assert_eq!(health.metrics.status_code, Some(200));
    let health_json: Value = serde_json::from_slice(&health.response.unwrap().body).unwrap();
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["protocols"]["http2"], true);

    // 2. Unauthorized /rpc is rejected with 401.
    let unauth = client
        .send(RequestPlan::new(
            Target::http("127.0.0.1", daemon_addr.port()),
            WireRequest::post("/rpc")
                .with_header("Content-Type", "application/json")
                .with_body(r#"{"jsonrpc":"2.0","id":1,"method":"engine.capabilities","params":{}}"#),
        ))
        .await
        .unwrap();
    assert_eq!(unauth.metrics.status_code, Some(401));

    // 3. Connect WebSocket subscriber before starting a Luau job!
    let ws_url = format!(
        "ws://127.0.0.1:{}/ws?token={token}",
        daemon_addr.port()
    );
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws_stream
        .send(WsMsg::Text(
            json!({
                "type": "subscribe",
                "jobIds": ["*"],
                "channels": ["lifecycle", "exchanges", "safety"],
                "exchangeMode": "metrics_only"
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

    // Expect subscribed ack.
    let ack = ws_stream.next().await.unwrap().unwrap();
    let ack_json: Value = serde_json::from_str(ack.to_text().unwrap()).unwrap();
    assert_eq!(ack_json["type"], "subscribed");

    // 4. Upload a content-addressed payload set via `payloads.put`.
    let put_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "payloads.put",
        json!({ "items": ["a", "b", "c"] }),
    )
    .await;
    assert_eq!(put_res["result"]["count"], 3);
    let sha = put_res["result"]["sha256"].as_str().unwrap();
    let has_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "payloads.has",
        json!({ "sha256": sha }),
    )
    .await;
    assert_eq!(has_res["result"]["exists"], true);

    // 5. Submit a Luau scripted job via `jobs.create` over JSON-RPC!
    let target_base = format!("http://127.0.0.1:{}", target_addr.port());
    let job_spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "ws-luau-job".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Script(ScriptSpec {
            language: ScriptLanguage::Luau,
            source: r#"
function run(ctx, args)
    for i = 1, 3 do
        local r = ctx:send(http.get(args.base .. "/item/" .. tostring(i)):with_header("Authorization", "Bearer topsecret"))
        assert(r.status_code == 200)
    end
end
"#
            .into(),
            args: json!({ "base": target_base }),
            limits: ScriptLimits::default(),
        }),
        execution: Default::default(),
        rate: RatePolicy::default(),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let create_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "jobs.create",
        json!({ "spec": job_spec }),
    )
    .await;
    assert!(create_res["error"].is_null(), "unexpected error: {create_res}");
    let job_id = create_res["result"]["jobId"].as_str().unwrap().to_string();

    // 6. Read live WebSocket frames until we see all 3 `exchange_summary` frames + `completed`.
    let mut ws_exchanges = 0usize;
    let mut saw_completed = false;
    let deadline = tokio::time::sleep(Duration::from_secs(5));
    tokio::pin!(deadline);
    while !saw_completed || ws_exchanges < 3 {
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for WS frames (exchanges={ws_exchanges}, completed={saw_completed})"),
            msg = ws_stream.next() => {
                let txt = msg.unwrap().unwrap().into_text().unwrap();
                let v: Value = serde_json::from_str(&txt).unwrap();
                if v["type"] == "exchange_summary" {
                    ws_exchanges += 1;
                } else if v["type"] == "job_lifecycle" && v["state"] == "completed" {
                    saw_completed = true;
                }
            }
        }
    }
    assert_eq!(ws_exchanges, 3);
    assert!(saw_completed);

    // 7. Query SQLite results + summary + canonical WASMS HAR 1.2 export with redaction.
    let query_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "results.query",
        json!({ "job_id": job_id }),
    )
    .await;
    assert_eq!(query_res["result"]["rows"].as_array().unwrap().len(), 3);

    // Every call gives and takes the ID in the same form. Without the prefix it works too.
    let job = rpc_call(&client, daemon_addr.port(), token, "jobs.get", json!({ "jobId": job_id })).await;
    assert_eq!(job["result"]["job_id"], json!(job_id));
    let bare = job_id.strip_prefix("job_").unwrap();
    let same = rpc_call(&client, daemon_addr.port(), token, "results.query", json!({ "job_id": bare })).await;
    assert_eq!(same["result"], query_res["result"]);
    for (method, params) in [
        ("results.query", json!({ "job_id": "job_01ARZ3NDEKTSV4RRFFQ69G5FAV" })),
        ("results.summary", json!({ "jobId": "job_01ARZ3NDEKTSV4RRFFQ69G5FAV" })),
        ("results.exportHar", json!({ "jobId": "not-an-id" })),
    ] {
        let unknown = rpc_call(&client, daemon_addr.port(), token, method, params).await;
        assert!(unknown["error"]["message"].is_string(), "{method}: {unknown}");
    }

    let sum_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "results.summary",
        json!({ "jobId": job_id }),
    )
    .await;
    assert_eq!(sum_res["result"]["total"], 3);
    assert_eq!(sum_res["result"]["byStatus"]["200"], 3);

    let grouped = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "results.summary",
        json!({ "jobId": job_id, "statusCode": 200, "groupBy": ["status", "error"] }),
    )
    .await;
    let buckets = grouped["result"]["buckets"].as_array().unwrap();
    assert_eq!(buckets.len(), 1, "{grouped}");
    assert_eq!(buckets[0]["key"], json!({ "status": 200, "error": null }));
    assert_eq!(buckets[0]["count"], 3);
    let snake = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "results.summary",
        json!({ "job_id": job_id, "status_code": 200, "group_by": ["status", "error"], "order": "asc" }),
    )
    .await;
    assert_eq!(snake["result"], grouped["result"]);
    // A condition that isn't known must not be left out in silence.
    for (method, params) in [
        ("results.summary", json!({ "jobId": job_id, "groupBy": ["color"] })),
        ("results.summary", json!({ "groupBy": ["status"] })),
        ("results.summary", json!({ "jobId": job_id, "groupBy": ["status"], "order": "up" })),
        ("results.query", json!({ "jobId": job_id, "status": 200 })),
    ] {
        let wrong = rpc_call(&client, daemon_addr.port(), token, method, params).await;
        assert!(wrong["error"]["message"].is_string(), "{method}: {wrong}");
    }

    let har_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "results.exportHar",
        json!({
            "jobId": job_id,
            "redaction": { "headers": ["Authorization"], "all_cookies": true }
        }),
    )
    .await;
    let entries = har_res["result"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["redactions"][0]["name"], "Authorization");
}

#[tokio::test]
async fn daemon_interactive_managed_session_enforces_scope_and_persists() {
    let target_addr = spawn_target_server().await;
    let token = "sess-token";

    let (app, _state) = build_app(ServerConfig {
        auth_token: token.into(),
        allowed_origins: vec![],
        sqlite_path: None,
        ..ServerConfig::default()
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = HttpEngineBuilder::new().build().unwrap();

    let mut safety = SafetyPolicy::disabled();
    safety.scope_allowlist = vec![format!(r"^http://127\.0\.0\.1:{}/", target_addr.port())];

    let open_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "sessions.open",
        json!({ "name": "agent-driver", "safety": safety }),
    )
    .await;
    let session_id = open_res["result"]["sessionId"].as_str().unwrap().to_string();
    let job_id = open_res["result"]["jobId"].as_str().unwrap().to_string();

    // In-scope step succeeds and persists to SQLite under `job_id`.
    let plan = RequestPlan::new(
        Target::http("127.0.0.1", target_addr.port()),
        WireRequest::get("/step1"),
    );
    let send_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "sessions.send",
        json!({ "sessionId": session_id, "plan": plan }),
    )
    .await;
    assert_eq!(send_res["result"]["metrics"]["status_code"], 200);

    // Out-of-scope step is blocked by session's ScopeGuardrail.
    let bad_plan = RequestPlan::new(Target::http("evil.external.test", 80), WireRequest::get("/x"));
    let bad_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "sessions.send",
        json!({ "sessionId": session_id, "plan": bad_plan }),
    )
    .await;
    assert!(bad_res["error"]["message"]
        .as_str()
        .unwrap()
        .contains("scope guardrail"));

    let close_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "sessions.close",
        json!({ "sessionId": session_id }),
    )
    .await;
    assert_eq!(close_res["result"]["completed"], 1);

    let q_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "results.query",
        json!({ "job_id": job_id }),
    )
    .await;
    assert_eq!(q_res["result"]["rows"].as_array().unwrap().len(), 1);
}

/// Verifies our JobId propagation fix for scripted jobs (subscribing to the exact `jobId`
/// rather than `"*"` receives live frames) AND tests bidirectional WS `command` pause/resume.
#[tokio::test]
async fn daemon_ws_exact_job_filter_and_live_pause_resume_commands() {
    let target_addr = spawn_target_server().await;
    let token = "ws-cmd-token";

    let (app, _state) = build_app(ServerConfig {
        auth_token: token.into(),
        allowed_origins: vec![],
        sqlite_path: None,
        ..ServerConfig::default()
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = HttpEngineBuilder::new().build().unwrap();
    let target_base = format!("http://127.0.0.1:{}", target_addr.port());

    let job_spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "ws-pause-resume".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Script(ScriptSpec {
            language: ScriptLanguage::Luau,
            source: r#"
function run(ctx, args)
    for i = 1, 6 do
        ctx:send(http.get(args.base .. "/tick/" .. tostring(i)))
        ctx:sleep_ms(25)
    end
end
"#
            .into(),
            args: json!({ "base": target_base }),
            limits: ScriptLimits::default(),
        }),
        execution: Default::default(),
        rate: RatePolicy::default(),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let create_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "jobs.create",
        json!({ "spec": job_spec }),
    )
    .await;
    let job_id = create_res["result"]["jobId"].as_str().unwrap().to_string();

    // Subscribe to ONLY this exact `job_id` (not "*")!
    let ws_url = format!("ws://127.0.0.1:{}/ws?token={token}", daemon_addr.port());
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws_stream
        .send(WsMsg::Text(
            json!({
                "type": "subscribe",
                "jobIds": [job_id],
                "channels": ["lifecycle", "exchanges"],
                "exchangeMode": "metrics_only"
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let _ = ws_stream.next().await; // subscribed ack

    // Send live WS `pause` command!
    ws_stream
        .send(WsMsg::Text(
            json!({
                "type": "command",
                "requestId": "cmd-pause",
                "action": "pause",
                "jobId": job_id,
                "payload": { "reason": "operator_check" }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

    // Send live WS `resume` command right after seeing pause ack!
    let mut saw_pause_ack = false;
    let mut saw_resume_ack = false;
    let mut saw_completed = false;
    let mut seen_exchanges = 0usize;

    let deadline = tokio::time::sleep(Duration::from_secs(5));
    tokio::pin!(deadline);
    while !saw_completed || !saw_pause_ack || !saw_resume_ack {
        tokio::select! {
            _ = &mut deadline => panic!(
                "timed out (pause_ack={saw_pause_ack}, resume_ack={saw_resume_ack}, completed={saw_completed}, ex={seen_exchanges})"
            ),
            msg = ws_stream.next() => {
                let txt = msg.unwrap().unwrap().into_text().unwrap();
                let v: Value = serde_json::from_str(&txt).unwrap();
                if v["type"] == "command_ack" && v["requestId"] == "cmd-pause" {
                    assert_eq!(v["ok"], true);
                    saw_pause_ack = true;
                    ws_stream
                        .send(WsMsg::Text(
                            json!({
                                "type": "command",
                                "requestId": "cmd-resume",
                                "action": "resume",
                                "jobId": job_id
                            })
                            .to_string()
                            .into(),
                        ))
                        .await
                        .unwrap();
                } else if v["type"] == "command_ack" && v["requestId"] == "cmd-resume" {
                    assert_eq!(v["ok"], true);
                    saw_resume_ack = true;
                } else if v["type"] == "exchange_summary" {
                    assert_eq!(v["jobId"], job_id);
                    seen_exchanges += 1;
                } else if v["type"] == "job_lifecycle" && v["state"] == "completed" {
                    saw_completed = true;
                }
            }
        }
    }

    assert!(saw_pause_ack && saw_resume_ack && saw_completed);
    assert!(seen_exchanges >= 1);
}

/// Verifies `engine-server` Milestone 6 WebSocket RPCs (`ws.connect`, `ws.send`, `ws.sendBurst`,
/// `ws.recv`, `ws.close`) and updated `/health` capabilities against a `tokio-tungstenite` server.
#[tokio::test]
async fn daemon_ws_rpc_connect_send_burst_recv_and_close() {
    // Spawn a real RFC 6455 WebSocket echo server using tokio-tungstenite.
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_target_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((sock, _)) = ws_listener.accept().await {
            let mut srv = tokio_tungstenite::accept_async(sock).await.unwrap();
            while let Some(Ok(msg)) = srv.next().await {
                match msg {
                    WsMsg::Text(t) => {
                        let _ = srv.send(WsMsg::Text(format!("echo:{t}").into())).await;
                    }
                    WsMsg::Close(_) => break,
                    _ => {}
                }
            }
        }
    });

    let token = "ws-rpc-token";
    let (app, _state) = build_app(ServerConfig {
        auth_token: token.into(),
        allowed_origins: vec![],
        sqlite_path: None,
        ..ServerConfig::default()
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = HttpEngineBuilder::new().build().unwrap();

    // 1) /health advertises http3 + websocket enabled.
    let health = client
        .get(&format!("http://127.0.0.1:{}/health", daemon_addr.port()))
        .await
        .unwrap();
    let health_json: Value =
        serde_json::from_slice(&health.response.unwrap().body).unwrap();
    assert_eq!(health_json["protocols"]["http3"], true);
    assert_eq!(health_json["protocols"]["websocket"], true);

    // 2) ws.connect
    let conn_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "ws.connect",
        json!({
            "target": Target::http("127.0.0.1", ws_target_addr.port()),
            "path": "/ws/test"
        }),
    )
    .await;
    let ws_id = conn_res["result"]["wsId"].as_str().unwrap().to_string();
    assert_eq!(conn_res["result"]["handshake"]["status_code"], 101);

    // 3) ws.send + ws.recv
    let send_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "ws.send",
        json!({
            "wsId": ws_id,
            "frame": { "opcode": 1, "payload": "hello-daemon-ws" }
        }),
    )
    .await;
    assert_eq!(send_res["result"]["direction"], "send");

    let recv_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "ws.recv",
        json!({ "wsId": ws_id, "timeoutMs": 2000 }),
    )
    .await;
    assert_eq!(recv_res["result"]["frame"]["payload"], "echo:hello-daemon-ws");

    // 4) ws.sendBurst (2 frames) + recv both
    let burst_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "ws.sendBurst",
        json!({
            "wsId": ws_id,
            "frames": [
                { "opcode": 1, "payload": "b1" },
                { "opcode": 1, "payload": "b2" }
            ],
            "useTcpCork": true
        }),
    )
    .await;
    assert_eq!(burst_res["result"].as_array().unwrap().len(), 2);

    let r1 = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "ws.recv",
        json!({ "wsId": ws_id, "timeoutMs": 2000 }),
    )
    .await;
    let r2 = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "ws.recv",
        json!({ "wsId": ws_id, "timeoutMs": 2000 }),
    )
    .await;
    assert_eq!(r1["result"]["frame"]["payload"], "echo:b1");
    assert_eq!(r2["result"]["frame"]["payload"], "echo:b2");

    // 5) ws.close
    let close_res = rpc_call(
        &client,
        daemon_addr.port(),
        token,
        "ws.close",
        json!({ "wsId": ws_id, "code": 1000, "reason": "done" }),
    )
    .await;
    assert_eq!(close_res["result"]["closed"], true);
}

/// What a job holds at first and at the end can be asked for, and no credential gets into the
/// table of jobs.
#[tokio::test]
async fn sessions_can_be_read_back_and_are_not_saved_with_the_job() {
    let target = Target::http("127.0.0.1", spawn_target_server().await.port());
    let token = "slot-token";
    let folder = std::env::temp_dir().join(engine_core::JobId::new().prefixed());
    std::fs::create_dir(&folder).unwrap();
    let database = folder.join("engine.sqlite");
    let (app, state) = build_app(ServerConfig {
        auth_token: token.into(),
        sqlite_path: Some(database.display().to_string()),
        ..ServerConfig::default()
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = HttpEngineBuilder::new().build().unwrap();

    let mut plan = RequestPlan::new(target, WireRequest::get("/a").with_header("Authorization", "Bearer SECRET1"));
    plan.options.session_slot = Some("alice".into());
    let spec = json!({
        "schema_version": SCAN_IR_VERSION,
        "name": "slots",
        "session_slots": [{
            "slot_id": "alice",
            "placements": [{
                "target": { "id": "t", "path": [{ "kind": "header_value", "name": "X-Key" }] },
                "value": "SECRET2",
            }],
            "vars": { "v": "SECRET3" },
            "cookies": [{ "name": "s", "value": "SECRET4", "domain": "127.0.0.1", "httpOnly": true, "sameSite": "Lax" }],
        }],
        "workload": { "type": "requests", "items": [plan] },
    });
    let built = rpc_call(&client, port, token, "jobs.expand", json!({ "spec": spec })).await;
    assert_eq!(built["result"]["requests"].as_array().map(Vec::len), Some(1), "{built}");
    let created = rpc_call(&client, port, token, "jobs.create", json!({ "spec": spec })).await;
    let id = created["result"]["jobId"].as_str().unwrap_or_else(|| panic!("{created}")).to_string();
    for _ in 0..200 {
        let now = rpc_call(&client, port, token, "jobs.get", json!({ "jobId": id })).await;
        if now["result"]["state"] == "completed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let slot = rpc_call(&client, port, token, "jobs.getSessionSlot", json!({ "jobId": id, "slotId": "alice" })).await;
    let cookie = &slot["result"]["cookies"][0];
    assert_eq!((&cookie["value"], &cookie["httpOnly"], &cookie["sameSite"]), (&json!("SECRET4"), &json!(true), &json!("Lax")), "{slot}");
    let none = rpc_call(&client, port, token, "jobs.getSessionSlot", json!({ "jobId": id, "slotId": "bob" })).await;
    assert!(none["error"]["message"].as_str().unwrap().contains("bob"), "{none}");

    let (_, _, saved) = state.sqlite.load_checkpoint(&id).unwrap().unwrap();
    assert!(saved.contains("slots") && !saved.contains("SECRET"), "{saved}");
    std::fs::remove_dir_all(folder).unwrap();
}

async fn post_rpc(port: u16, token: Option<&str>, body: Vec<u8>) -> (Option<u16>, Value) {
    let client = HttpEngineBuilder::new().build().unwrap();
    let mut req = WireRequest::post("/rpc").with_header("Content-Type", "application/json").with_body(body);
    if let Some(token) = token {
        req = req.with_header("Authorization", format!("Bearer {token}"));
    }
    let rec = client.send(RequestPlan::new(Target::http("127.0.0.1", port), req)).await.unwrap();
    let body = rec.response.unwrap().body;
    let json = serde_json::from_slice(&body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&body)));
    (rec.metrics.status_code, json)
}

#[tokio::test]
async fn large_requests_are_accepted_and_every_refusal_is_json_rpc() {
    let serve = |max_request_bytes: Option<usize>| async move {
        let mut config = ServerConfig { auth_token: "t".into(), ..ServerConfig::default() };
        if let Some(max) = max_request_bytes {
            config.max_request_bytes = max;
        }
        let (app, _state) = build_app(config).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        port
    };
    let items: Vec<String> = (0..300_000).map(|i| format!("payload-{i:06}")).collect();
    let put = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 7, "method": "payloads.put", "params": { "items": items }})).unwrap();
    assert!(put.len() > 4_000_000);

    let port = serve(None).await;
    let (status, answer) = post_rpc(port, Some("t"), put.clone()).await;
    assert_eq!((status, &answer["result"]["count"], &answer["id"]), (Some(200), &json!(300_000), &json!(7)));

    let (status, answer) = post_rpc(port, Some("t"), b"{not json".to_vec()).await;
    assert_eq!((status, &answer["error"]["code"], &answer["id"]), (Some(400), &json!(-32700), &Value::Null));
    let (status, answer) = post_rpc(port, Some("t"), b"[1, 2]".to_vec()).await;
    assert_eq!((status, &answer["error"]["code"]), (Some(400), &json!(-32600)));
    // Without the token, nothing is said about the request itself.
    let (status, answer) = post_rpc(port, None, b"{not json".to_vec()).await;
    assert_eq!((status, &answer["error"]["code"]), (Some(401), &json!(-32001)));

    // A little over the limit, so that it is all written before the answer comes.
    let port = serve(Some(100_000)).await;
    let put = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 7, "method": "payloads.put", "params": { "items": &items[..8000] }})).unwrap();
    assert!(put.len() > 100_000 && put.len() < 200_000);
    let (status, answer) = post_rpc(port, Some("t"), put).await;
    assert_eq!((status, &answer["error"]["code"]), (Some(413), &json!(-32600)));
    assert!(answer["error"]["message"].as_str().unwrap().contains("HTTP_ENGINE_MAX_REQUEST_BYTES"), "{answer}");
}

#[tokio::test]
async fn a_subscriber_that_falls_behind_is_told_and_still_gets_later_messages() {
    use engine_core::{EngineEvent, JobId, JobState};
    use engine_server::BusMessage;

    let (app, state) = build_app(ServerConfig { auth_token: "t".into(), ..ServerConfig::default() }).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}/ws?token=t")).await.unwrap();
    ws.send(WsMsg::Text(json!({"type": "subscribe"}).to_string().into())).await.unwrap();
    let subscribed: Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(subscribed["type"], "subscribed");

    let job_id = JobId::new();
    let event = |reason: &str| BusMessage::Event {
        job_id: job_id.prefixed(),
        channel: "lifecycle",
        event: EngineEvent::JobLifecycle { job_id, state: JobState::Running, reason: Some(reason.into()), ts: chrono::Utc::now() },
    };
    // More than the bus holds, and sent without a pause, so the subscriber can't have read them in between.
    for i in 0..5000 {
        state.bus_tx.send(event(&format!("n{i}"))).unwrap();
    }
    macro_rules! next {
        () => {{
            let frame = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("a message").unwrap().unwrap();
            serde_json::from_str::<Value>(frame.to_text().unwrap()).unwrap()
        }};
    }
    let first = next!();
    assert_eq!(first["type"], "lagged", "{first}");
    assert!(first["missed"].as_u64().unwrap() >= 3000, "{first}");

    state.bus_tx.send(event("after")).unwrap();
    loop {
        let message = next!();
        if message["reason"] == "after" {
            break;
        }
    }
}

#[tokio::test]
async fn what_is_not_there_has_one_error_code_and_every_engine_error_its_kind() {
    let (app, _state) = build_app(ServerConfig { auth_token: "t".into(), ..ServerConfig::default() }).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let call = |method: &'static str, params: Value| async move {
        let body = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})).unwrap();
        post_rpc(port, Some("t"), body).await.1["error"].clone()
    };
    let unknown = "job_01ARZ3NDEKTSV4RRFFQ69G5FAV";
    for (method, params) in [
        ("jobs.get", json!({ "jobId": unknown })),
        ("jobs.pause", json!({ "jobId": unknown })),
        ("jobs.resume", json!({ "jobId": unknown })),
        ("jobs.cancel", json!({ "jobId": unknown })),
        ("jobs.delete", json!({ "jobId": unknown })),
        ("results.query", json!({ "jobId": unknown })),
        ("results.getExchange", json!({ "exchangeId": "ex_none" })),
        ("sessions.close", json!({ "sessionId": "sess_none" })),
    ] {
        let error = call(method, params).await;
        assert_eq!((&error["code"], &error["data"]["kind"]), (&json!(-32004), &json!("not_found")), "{method}: {error}");
    }
    // The text that clients matched before there was a code is still there.
    assert!(call("jobs.cancel", json!({ "jobId": unknown })).await["message"].as_str().unwrap().contains("job not found"));

    let safety = SafetyPolicy { scope_allowlist: vec!["(".into()], ..SafetyPolicy::disabled() };
    let blocked = call("sessions.open", json!({ "name": "s", "safety": safety })).await;
    assert_eq!((&blocked["code"], &blocked["data"]["kind"]), (&json!(-32000), &json!("invalid_target")), "{blocked}");
    let wrong = call("jobs.get", json!({})).await;
    assert_eq!((&wrong["code"], wrong.get("data")), (&json!(-32602), None), "{wrong}");
}
