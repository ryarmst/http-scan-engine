use std::collections::BTreeMap;
use std::sync::Arc;

use engine_client::{HttpEngine, HttpEngineBuilder, MemorySink, ProgramJobConfig};
use engine_core::{Criterion, JobState, PayloadSource, SafetyPolicy, ScriptLanguage, ScriptLimits, ScriptSpec, TriggerAction, TriggerRule};
use engine_script::{LuauRuntime, ScriptRuntime};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_echo_server() -> std::net::SocketAddr {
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
                let body = if path == "/init" {
                    r#"<input name="_csrf" value="nonce_99">"#.to_string()
                } else {
                    let has_sig = raw.contains("X-Sig:");
                    format!(r#"{{"path":"{path}","signed":{has_sig}}}"#)
                };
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

#[tokio::test]
async fn luau_multi_step_extract_hmac_and_gate_release() {
    let addr = spawn_echo_server().await;
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    let source = r#"
function run(ctx, args)
    local init = ctx:send(http.get(args.base_url .. "/init"))
    local csrf = extract.regex(init.body, 'value="([^"]+)"', 1)
    assert(csrf == "nonce_99", "expected extracted csrf")

    local sig = crypto.hmac_sha256_hex(args.key, csrf)
    assert(#sig == 64, "expected 64-char hex HMAC")

    for i = 1, 5 do
        local req = http.post(args.base_url .. "/redeem/" .. tostring(i))
            :with_header("X-Sig", sig)
            :with_json({ attempt = i, csrf = csrf })
        ctx:queue(req, "race")
    end

    local batch = ctx:open_gate("race", { strategy = "http1_last_byte_sync", tail_bytes = 1 })
    assert(#batch.exchanges == 5, "expected 5 gate exchanges")
    for _, ex in ipairs(batch.exchanges) do
        assert(ex.status_code == 200)
        assert(extract.json_path(ex.body, "$.signed") == "true")
        ctx:emit_tag(ex.exchange_id, "luau-hit", true)
    end
end
"#;

    let runtime = LuauRuntime::new();
    let program = runtime
        .compile(ScriptSpec {
            language: ScriptLanguage::Luau,
            source: source.into(),
            args: json!({ "base_url": base_url, "key": "secret" }),
            limits: ScriptLimits::default(),
        })
        .unwrap();

    let engine = HttpEngineBuilder::new().build().unwrap();
    let sink = Arc::new(MemorySink::new());
    let handle = engine
        .start_program(
            ProgramJobConfig::new("luau-race").with_safety(SafetyPolicy::disabled()),
            program,
            sink.clone(),
        )
        .await
        .unwrap();

    let summary = handle.wait().await.unwrap();
    assert_eq!(summary.final_state, JobState::Completed);
    // 1 init + 5 gated exchanges = 6 recorded exchanges, 5 tags emitted.
    assert_eq!(summary.completed, 6);
    assert_eq!(summary.trigger_hits, 5);
    assert_eq!(sink.records_snapshot().len(), 6);
}

#[tokio::test]
async fn luau_sandbox_blocks_io_and_stops_infinite_loops() {
    let runtime = LuauRuntime::new();
    let engine = HttpEngineBuilder::new().build().unwrap();
    let sink = Arc::new(MemorySink::new());

    // 1. Confirm `io` and `os.execute` are absent in sandbox.
    let sandbox_check = runtime
        .compile(ScriptSpec {
            language: ScriptLanguage::Luau,
            source: r#"
function run(ctx, args)
    assert(io == nil, "io must not exist in sandbox")
    assert(package == nil, "package must not exist in sandbox")
end
"#
            .into(),
            args: json!({}),
            limits: ScriptLimits::default(),
        })
        .unwrap();
    let h1 = engine
        .start_program(
            ProgramJobConfig::new("sandbox-check").with_safety(SafetyPolicy::disabled()),
            sandbox_check,
            sink.clone(),
        )
        .await
        .unwrap();
    assert_eq!(h1.wait().await.unwrap().final_state, JobState::Completed);

    // 2. Infinite loop must abort cleanly via Luau VM interrupt timeout.
    let inf_loop = runtime
        .compile(ScriptSpec {
            language: ScriptLanguage::Luau,
            source: "function run(ctx, args) while true do end end".into(),
            args: json!({}),
            limits: ScriptLimits {
                max_memory_bytes: 16 * 1024 * 1024,
                timeout_ms: 150,
            },
        })
        .unwrap();
    let h2 = engine
        .start_program(
            ProgramJobConfig::new("inf-loop").with_safety(SafetyPolicy::disabled()),
            inf_loop,
            sink,
        )
        .await
        .unwrap();
    let res = h2.wait().await;
    assert!(res.is_err(), "infinite loop must fail with timeout error");
}

#[tokio::test]
async fn luau_script_inherits_scope_guardrail() {
    let runtime = LuauRuntime::new();
    let program = runtime
        .compile(ScriptSpec {
            language: ScriptLanguage::Luau,
            source: r#"
function run(ctx, args)
    ctx:send(http.get("http://blocked.evil.test/steal"))
end
"#
            .into(),
            args: json!({}),
            limits: ScriptLimits::default(),
        })
        .unwrap();

    let mut safety = SafetyPolicy::disabled();
    safety.scope_allowlist = vec![r"^http://127\.0\.0\.1:".into()];

    let engine = HttpEngineBuilder::new().build().unwrap();
    let sink = Arc::new(MemorySink::new());
    let handle = engine
        .start_program(
            ProgramJobConfig::new("scope-test").with_safety(safety),
            program,
            sink,
        )
        .await
        .unwrap();

    let err = handle.wait().await.unwrap_err();
    assert!(err.to_string().contains("scope guardrail"));
}

/// A script that raises an error, or has no `run` function, ends as `failed` with the reason.
#[tokio::test]
async fn failed_scripts_say_why() {
    let engine = HttpEngineBuilder::new().build().unwrap();
    for (source, reason) in [
        (r#"function run(ctx, args) error("boom") end"#, "boom"),
        ("local x = 1", "function run"),
    ] {
        let program = LuauRuntime::new()
            .compile(ScriptSpec {
                language: ScriptLanguage::Luau,
                source: source.into(),
                args: json!({}),
                limits: ScriptLimits::default(),
            })
            .unwrap();
        let handle = engine
            .start_program(ProgramJobConfig::new("broken"), program, Arc::new(MemorySink::new()))
            .await
            .unwrap();
        while handle.status().await.state == JobState::Running {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let snap = handle.status().await;
        assert_eq!(snap.state, JobState::Failed);
        assert!(snap.error.as_deref().unwrap().contains(reason), "{:?}", snap.error);
    }
}

/// Scripts get the settings of their job, too. Nothing listens at the proxy, so nothing arrives.
#[tokio::test]
async fn a_script_uses_the_proxy_of_its_job() {
    let addr = spawn_echo_server().await;
    let program = LuauRuntime::new()
        .compile(ScriptSpec {
            language: ScriptLanguage::Luau,
            source: "function run(ctx, args)\n    ctx:send(http.get(args.url))\nend".into(),
            args: json!({ "url": format!("http://{addr}/x") }),
            limits: ScriptLimits::default(),
        })
        .unwrap();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let proxy = json!({ "kind": "http_connect", "host": "127.0.0.1", "port": closed.port() });
    let config = ProgramJobConfig::new("proxy")
        .with_safety(SafetyPolicy::disabled())
        .with_execution(serde_json::from_value(json!({ "proxy": proxy })).unwrap());
    let sink = Arc::new(MemorySink::new());
    let handle = HttpEngineBuilder::new().build().unwrap().start_program(config, program, sink.clone()).await.unwrap();
    let _ = handle.wait().await;
    let sent = sink.records_snapshot();
    assert!(!sent.is_empty() && sent.iter().all(|r| r.response.is_none()));
}

#[tokio::test]
async fn luau_scripts_get_the_payloads_and_triggers_of_their_job() {
    let base_url = format!("http://127.0.0.1:{}", spawn_echo_server().await.port());
    let source = r#"
function run(ctx, args)
    assert(ctx:payload_count("words") == 2)
    assert(ctx:payload("words", 0) == nil and ctx:payload("words", 3) == nil)
    assert(ctx:payload("numbers", 3) == "30")
    assert(not pcall(function() return ctx:payload("other", 1) end))
    for i = 1, ctx:payload_count("words") do
        assert(ctx:send(http.get(args.base_url .. "/init?q=" .. ctx:payload("words", i))).status_code == 200)
        ctx:queue(http.get(args.base_url .. "/init"), "g")
    end
    ctx:open_gate("g", { strategy = "concurrent" })
end
"#;
    let program = LuauRuntime::new()
        .compile(ScriptSpec { language: ScriptLanguage::Luau, source: source.into(), args: json!({ "base_url": base_url }), limits: ScriptLimits::default() })
        .unwrap();
    let ok = serde_json::from_value::<Criterion>(serde_json::json!({ "condition": "$statusCode == 200" })).unwrap();
    let config = ProgramJobConfig::new("payloads")
        .with_safety(SafetyPolicy::disabled())
        .with_triggers(vec![TriggerRule { id: "ok".into(), criteria: vec![ok], action: TriggerAction::TagOnly }])
        .with_payload_sets(BTreeMap::from([
            ("words".to_string(), PayloadSource::Inline { items: vec!["a".into(), "b".into()], sha256: None }),
            ("numbers".to_string(), PayloadSource::IntRange { start: 10, end: 50, step: 10 }),
        ]));
    let handle = HttpEngineBuilder::new().build().unwrap().start_program(config, program, Arc::new(MemorySink::new())).await.unwrap();
    let summary = handle.wait().await.unwrap();
    assert_eq!((summary.completed, summary.trigger_hits), (4, 4));
}
