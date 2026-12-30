//! What a daemon knows after it was killed, and how jobs are deleted.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use engine_client::{DefaultHttpEngine, HttpEngine, HttpEngineBuilder};
use engine_core::{InsertionPoint, JobId, LocatorStep, RequestPlan, SafetyPolicy, Target, WireRequest};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Answers with 200, but never if the path has "hang".
async fn spawn_target() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    if !String::from_utf8_lossy(&buf[..n]).contains("hang") {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
                    }
                }
            });
        }
    });
    port
}

struct Daemon {
    process: Child,
    port: u16,
    client: DefaultHttpEngine,
}

impl Daemon {
    async fn start(db: &Path) -> Self {
        let port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let process = Command::new(env!("CARGO_BIN_EXE_engine-server"))
            .env("HTTP_ENGINE_BIND", format!("127.0.0.1:{port}"))
            .env("HTTP_ENGINE_TOKEN", "t")
            .env("HTTP_ENGINE_DB", db)
            .env("HTTP_ENGINE_MAX_JOB_REQUESTS", "1000")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let daemon = Self { process, port, client: HttpEngineBuilder::new().build().unwrap() };
        for _ in 0..200 {
            if daemon.client.get(&format!("http://127.0.0.1:{port}/health")).await.is_ok_and(|r| r.metrics.status_code == Some(200)) {
                return daemon;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the daemon didn't start");
    }

    /// The result, or the message of the error.
    async fn try_rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
        let request = WireRequest::post("/rpc").with_header("Authorization", "Bearer t").with_header("Content-Type", "application/json").with_body(body.into_bytes());
        let answer = self.client.send(RequestPlan::new(Target::http("127.0.0.1", self.port), request)).await.unwrap();
        let mut answer: Value = serde_json::from_slice(&answer.response.unwrap().body).unwrap();
        match answer["error"]["message"].as_str() {
            Some(e) => Err(e.to_string()),
            None => Ok(answer["result"].take()),
        }
    }

    async fn rpc(&self, method: &str, params: Value) -> Value {
        self.try_rpc(method, params).await.unwrap()
    }

    async fn job(&self, name: &str, paths: &[&str], target: u16) -> String {
        let items: Vec<_> = paths.iter().map(|p| RequestPlan::new(Target::http("127.0.0.1", target), WireRequest::get(p.to_string()))).collect();
        let spec = json!({ "name": name, "workload": { "type": "requests", "items": items }, "rate": { "max_concurrency": 1 }, "safety": SafetyPolicy::disabled() });
        self.rpc("jobs.create", json!({ "spec": spec })).await["jobId"].as_str().unwrap().to_string()
    }

    async fn until(&self, job: &str, reached: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..200 {
            let now = self.rpc("jobs.get", json!({ "jobId": job })).await;
            if reached(&now) {
                return now;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("it didn't happen: {}", self.rpc("jobs.get", json!({ "jobId": job })).await);
    }

    async fn rows(&self, job: &str) -> usize {
        self.rpc("results.query", json!({ "jobId": job })).await["rows"].as_array().unwrap().len()
    }

    fn kill(&mut self) {
        self.process.kill().unwrap();
        self.process.wait().unwrap();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[tokio::test]
async fn a_killed_daemon_knows_afterwards_which_jobs_had_ended() {
    let dir = std::env::temp_dir().join(format!("engine-restart-{}", JobId::new().prefixed()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = spawn_target().await;
    let mut daemon = Daemon::start(&dir.join("engine.sqlite")).await;
    let whole = daemon.job("whole", &["/1", "/2", "/3"], target).await;
    let last = daemon.until(&whole, |j| j["state"] == "completed").await;
    let cut = daemon.job("cut", &["/1", "/2", "/hang", "/4"], target).await;
    daemon.until(&cut, |j| j["completed"] == 2).await;
    assert_eq!(daemon.rows(&cut).await, 2);
    let set = daemon.rpc("payloads.put", json!({ "items": ["a"] })).await["sha256"].clone();
    daemon.kill();

    let daemon = Daemon::start(&dir.join("engine.sqlite")).await;
    let jobs = daemon.rpc("jobs.list", json!({})).await["jobs"].clone();
    assert_eq!(jobs.as_array().unwrap().iter().map(|j| (j["name"].as_str().unwrap(), j["state"].as_str().unwrap())).collect::<Vec<_>>(), [("whole", "completed"), ("cut", "interrupted")]);
    assert_eq!(daemon.rpc("jobs.get", json!({ "jobId": whole })).await, last);
    let cut_now = &jobs[1];
    assert_eq!((&cut_now["completed"], &cut_now["failed"], &cut_now["total"]), (&json!(2), &json!(0), &json!(4)));
    assert_eq!(daemon.rows(&cut).await, 2);
    assert!(daemon.try_rpc("jobs.resume", json!({ "jobId": cut })).await.is_err());

    // Uploaded payloads are gone, and a job that needs them says so.
    assert_eq!(daemon.rpc("payloads.has", json!({ "sha256": set })).await["exists"], false);
    let point = InsertionPoint::simple("a", LocatorStep::QueryParam { name: "a".into(), occurrence: None });
    let base = RequestPlan::new(Target::http("127.0.0.1", target), WireRequest::get("/?a=1"));
    let spec = json!({ "name": "x", "payload_sets": { "s": { "kind": "content_addressed", "sha256": set } }, "workload": { "type": "templated", "base": base, "insertion_points": [point], "payload_set_refs": ["s"] } });
    let refused = daemon.try_rpc("jobs.create", json!({ "spec": spec })).await.unwrap_err();
    assert!(refused.contains("uploaded again after a restart"), "{refused}");

    // An interrupted job can be deleted like any other.
    assert_eq!(daemon.rpc("jobs.delete", json!({ "jobId": cut })).await["deleted"], 2);
    drop(daemon);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn only_a_job_that_has_ended_can_be_deleted() {
    let dir = std::env::temp_dir().join(format!("engine-delete-{}", JobId::new().prefixed()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = spawn_target().await;
    let daemon = Daemon::start(&dir.join("engine.sqlite")).await;
    let running = daemon.job("running", &["/hang"], target).await;
    let ended = daemon.job("ended", &["/1", "/2", "/3"], target).await;
    daemon.until(&ended, |j| j["state"] == "completed").await;

    let refused = daemon.try_rpc("jobs.delete", json!({ "jobId": running })).await.unwrap_err();
    assert!(refused.contains("hasn't ended"), "{refused}");
    // A cancelled job still waits for its last request.
    daemon.rpc("jobs.cancel", json!({ "jobId": running })).await;
    assert!(daemon.try_rpc("jobs.delete", json!({ "jobId": running })).await.is_err());

    // A misspelled option must not delete what it was meant to keep.
    assert!(daemon.try_rpc("jobs.delete", json!({ "jobId": ended, "keep": [] })).await.is_err());
    let keep = daemon.rpc("results.query", json!({ "jobId": ended })).await["rows"][1]["exchange_id"].clone();
    let done = daemon.rpc("jobs.delete", json!({ "jobId": ended, "keepExchangeIds": [keep] })).await;
    assert_eq!((&done["deleted"], &done["kept"], &done["purged"]), (&json!(2), &json!(1), &json!(true)));
    assert_eq!(daemon.rows(&ended).await, 1);
    assert!(daemon.try_rpc("jobs.get", json!({ "jobId": ended })).await.is_err());
    daemon.rpc("jobs.delete", json!({ "jobId": ended })).await;
    assert!(daemon.try_rpc("results.query", json!({ "jobId": ended })).await.is_err());
    assert_eq!(daemon.rpc("jobs.list", json!({})).await["jobs"].as_array().unwrap().len(), 1);

    let session = daemon.rpc("sessions.open", json!({ "name": "s" })).await;
    assert!(daemon.try_rpc("jobs.delete", json!({ "jobId": session["jobId"] })).await.unwrap_err().contains("hasn't ended"));
    drop(daemon);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_job_that_was_seen_to_end_is_never_interrupted() {
    let dir = std::env::temp_dir().join(format!("engine-end-{}", JobId::new().prefixed()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = spawn_target().await;
    for _ in 0..8 {
        let mut daemon = Daemon::start(&dir.join("engine.sqlite")).await;
        assert!(daemon.rpc("jobs.list", json!({})).await["jobs"].as_array().unwrap().iter().all(|j| j["state"] == "completed"));
        let job = daemon.job("short", &["/1"], target).await;
        while daemon.rpc("jobs.get", json!({ "jobId": job })).await["state"] != "completed" {}
        daemon.kill();
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_daemon_keeps_only_the_latest_ended_jobs_in_memory() {
    let dir = std::env::temp_dir().join(format!("engine-many-{}", JobId::new().prefixed()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = spawn_target().await;
    let daemon = Daemon::start(&dir.join("engine.sqlite")).await;
    let hanging = daemon.job("hanging", &["/hang"], target).await;
    let mut jobs = Vec::new();
    for _ in 0..102 {
        let job = daemon.job("short", &["/1"], target).await;
        daemon.until(&job, |j| j["state"] == "completed").await;
        jobs.push(job);
    }
    // The error for a job in memory is about the slot.
    let mut errors = Vec::new();
    for job in [&jobs[0], &jobs[101], &hanging] {
        errors.push(daemon.try_rpc("jobs.getSessionSlot", json!({ "jobId": job, "slotId": "s" })).await.unwrap_err());
    }
    assert_eq!(errors.iter().map(|e| e.contains("job not found")).collect::<Vec<_>>(), [true, false, false], "{errors:?}");
    // Everything else about the older ones is still known.
    assert_eq!(daemon.rpc("jobs.list", json!({})).await["jobs"].as_array().unwrap().len(), 103);
    let first = daemon.rpc("jobs.get", json!({ "jobId": jobs[0] })).await;
    assert_eq!((&first["state"], &first["completed"]), (&json!("completed"), &json!(1)));
    assert_eq!(daemon.rpc("jobs.delete", json!({ "jobId": jobs[0] })).await["deleted"], 1);
    drop(daemon);
    let _ = std::fs::remove_dir_all(dir);
}
