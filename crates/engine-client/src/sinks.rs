//! Pluggable `ExchangeSink` implementations:
//! - `ChannelSink`: real-time in-process streaming (`mpsc`)
//! - `JsonlSink`: append-only newline-delimited JSON
//! - `HarSink` + canonical WASMS-aligned HAR 1.2 exporter (`sha256:` content-addressed + optional redaction)
//! - `SqliteSink`: WAL-mode SQLite with indexed metrics + typed `Attribution` columns + job checkpoints + query/summary API
//! - `FanoutSink`: multi-sink composition

use std::collections::{BTreeMap, HashMap};
use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use engine_core::{
    EngineError, EngineEvent, ExchangeId, ExchangeRecord, HealthSnapshot, JobId, JobSnapshot, JobState, RawHeader,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map as JsonMap, Value as JsonValue};
use sha2::{Digest, Sha256};

#[async_trait]
pub trait ExchangeSink: Send + Sync {
    async fn on_exchange(&self, record: Arc<ExchangeRecord>) -> Result<(), EngineError>;
    async fn on_event(&self, _event: &EngineEvent) -> Result<(), EngineError> {
        Ok(())
    }
    async fn flush(&self) -> Result<(), EngineError> {
        Ok(())
    }
    /// Called once when a job ends, after its last record. Fails if the sink lost records of this job, so that the job
    /// doesn't end as if all its results were there.
    async fn finish_job(&self, _job_id: JobId) -> Result<(), EngineError> {
        self.flush().await
    }
}

/// Streams exchanges over a Tokio `mpsc::Sender` (feeds analyzers, tests, and WebSocket bridges).
pub struct ChannelSink {
    tx: tokio::sync::mpsc::Sender<Arc<ExchangeRecord>>,
}

impl ChannelSink {
    pub fn new(tx: tokio::sync::mpsc::Sender<Arc<ExchangeRecord>>) -> Self {
        Self { tx }
    }
}

#[async_trait]
impl ExchangeSink for ChannelSink {
    async fn on_exchange(&self, record: Arc<ExchangeRecord>) -> Result<(), EngineError> {
        let _ = self.tx.send(record).await;
        Ok(())
    }
}

/// Composes multiple sinks concurrently.
pub struct FanoutSink {
    sinks: Vec<Arc<dyn ExchangeSink>>,
}

impl FanoutSink {
    pub fn new(sinks: Vec<Arc<dyn ExchangeSink>>) -> Self {
        Self { sinks }
    }
}

#[async_trait]
impl ExchangeSink for FanoutSink {
    async fn on_exchange(&self, record: Arc<ExchangeRecord>) -> Result<(), EngineError> {
        for s in &self.sinks {
            s.on_exchange(record.clone()).await?;
        }
        Ok(())
    }

    async fn on_event(&self, event: &EngineEvent) -> Result<(), EngineError> {
        for s in &self.sinks {
            s.on_event(event).await?;
        }
        Ok(())
    }

    /// Every sink is flushed, also after one that failed. The first error is returned.
    async fn flush(&self) -> Result<(), EngineError> {
        let mut first = Ok(());
        for s in &self.sinks {
            first = first.and(s.flush().await);
        }
        first
    }

    /// Every sink ends the job, also after one that failed. The first error is returned.
    async fn finish_job(&self, job_id: JobId) -> Result<(), EngineError> {
        let mut first = Ok(());
        for s in &self.sinks {
            first = first.and(s.finish_job(job_id).await);
        }
        first
    }
}

/// Append-only newline-delimited JSON sink.
pub struct JsonlSink {
    writer: StdMutex<BufWriter<std::fs::File>>,
}

impl JsonlSink {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EngineError> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(EngineError::Io)?;
        Ok(Self {
            writer: StdMutex::new(BufWriter::new(file)),
        })
    }
}

#[async_trait]
impl ExchangeSink for JsonlSink {
    async fn on_exchange(&self, record: Arc<ExchangeRecord>) -> Result<(), EngineError> {
        let line = serde_json::to_string(&*record)
            .map_err(|e| EngineError::Serialization(e.to_string()))?;
        let mut w = self.writer.lock().unwrap();
        writeln!(w, "{line}").map_err(EngineError::Io)?;
        Ok(())
    }

    async fn flush(&self) -> Result<(), EngineError> {
        self.writer.lock().unwrap().flush().map_err(EngineError::Io)
    }
}

// --- WASMS-Aligned HAR 1.2 Exporter & Sink ---

/// Redaction rules matching `@wasms/core` `toExchange` (default: unredacted per WASMS ADR 0022).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WasmsRedactionRules {
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub all_cookies: bool,
    #[serde(default)]
    pub query_params: Vec<String>,
}

impl WasmsRedactionRules {
    /// Standard credential headers defined in WASMS `evidence.md`.
    pub fn standard_credentials() -> Self {
        Self {
            headers: vec![
                "authorization".into(),
                "proxy-authorization".into(),
                "cookie".into(),
                "set-cookie".into(),
                "x-api-key".into(),
                "x-auth-token".into(),
            ],
            all_cookies: true,
            query_params: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RedactionNote {
    pub location: String,
    pub name: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WasmsHarExchange {
    pub hash: String,
    pub entry: JsonValue,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redactions: Vec<RedactionNote>,
    /// Bodies that aren't complete in `entry`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub truncated: Vec<TruncationNote>,
    pub source: String,
}

/// The size and hash of the body before it was cut. They are left out if the engine never had
/// all of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TruncationNote {
    pub part: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_hash: Option<String>,
}

/// Convert an `ExchangeRecord` into a canonical HAR 1.2 entry + WASMS `sha256:` hash
/// (volatile timing fields stripped prior to canonical key-sorted JSON hashing).
pub fn exchange_to_wasms_har(
    rec: &ExchangeRecord,
    redaction: Option<&WasmsRedactionRules>,
    source: &str,
) -> WasmsHarExchange {
    let mut redactions = Vec::new();
    let method = rec
        .request
        .request
        .method_bytes()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_else(|| "GET".to_string());
    let path = rec
        .request
        .request
        .target_bytes()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_else(|| "/".to_string());
    let url = if path.starts_with("http://") || path.starts_with("https://") {
        path
    } else if path.starts_with('/') {
        format!("{}{}", rec.target.origin_url(), path)
    } else {
        format!("{}/{}", rec.target.origin_url(), path)
    };

    let req_headers: Vec<JsonValue> = match &rec.request.request {
        engine_core::WireRequest::Structured { headers, .. } => {
            headers_to_har(headers, "request-header", redaction, &mut redactions)
        }
        _ => Vec::new(),
    };
    let req_body = match &rec.request.request {
        engine_core::WireRequest::Structured { body, .. } if !body.is_empty() => {
            Some(json!({ "text": String::from_utf8_lossy(body) }))
        }
        _ => None,
    };

    let (status, status_text, resp_headers, resp_body_text, resp_mime) = match &rec.response {
        Some(r) => (
            r.status_code.unwrap_or(0),
            String::from_utf8_lossy(&r.raw_status_line).into_owned(),
            headers_to_har(&r.headers, "response-header", redaction, &mut redactions),
            String::from_utf8_lossy(&r.body).into_owned(),
            rec.metrics
                .content_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".into()),
        ),
        None => (0, String::new(), Vec::new(), String::new(), "application/octet-stream".into()),
    };

    let mut req_obj = JsonMap::new();
    req_obj.insert("method".into(), json!(method));
    req_obj.insert("url".into(), json!(url));
    req_obj.insert("httpVersion".into(), json!(rec.metrics.protocol.as_str()));
    req_obj.insert("headers".into(), JsonValue::Array(req_headers));
    req_obj.insert("headersSize".into(), json!(-1));
    req_obj.insert("bodySize".into(), json!(rec.metrics.request_body_bytes));
    if let Some(pd) = req_body {
        req_obj.insert("postData".into(), pd);
    }

    let mut resp_obj = JsonMap::new();
    resp_obj.insert("status".into(), json!(status));
    resp_obj.insert("statusText".into(), json!(status_text));
    resp_obj.insert("httpVersion".into(), json!(rec.metrics.protocol.as_str()));
    resp_obj.insert("headers".into(), JsonValue::Array(resp_headers));
    resp_obj.insert(
        "content".into(),
        json!({
            "size": rec.metrics.response_body_decoded_bytes,
            "mimeType": resp_mime,
            "text": resp_body_text,
        }),
    );
    resp_obj.insert("headersSize".into(), json!(rec.metrics.response_header_bytes));
    resp_obj.insert("bodySize".into(), json!(rec.metrics.response_body_wire_bytes));

    // Canonical hash excludes volatile timing fields (WASMS evidence.md).
    let canonical_for_hash = json!({
        "request": JsonValue::Object(req_obj.clone()),
        "response": JsonValue::Object(resp_obj.clone()),
    });
    let canonical_str = canonical_json_string(&canonical_for_hash);
    let hash = format!("sha256:{}", hex::encode(Sha256::digest(canonical_str.as_bytes())));

    let mut full_entry = JsonMap::new();
    full_entry.insert(
        "startedDateTime".into(),
        json!(rec.metrics.timings.started_at_utc.to_rfc3339()),
    );
    full_entry.insert(
        "time".into(),
        json!(rec.metrics.timings.total.as_secs_f64() * 1000.0),
    );
    full_entry.insert("request".into(), JsonValue::Object(req_obj));
    full_entry.insert("response".into(), JsonValue::Object(resp_obj));
    full_entry.insert(
        "timings".into(),
        json!({
            "dns": rec.metrics.timings.dns.map(|d| d.as_secs_f64() * 1000.0).unwrap_or(-1.0),
            "connect": rec.metrics.timings.tcp_connect.map(|d| d.as_secs_f64() * 1000.0).unwrap_or(-1.0),
            "ssl": rec.metrics.timings.tls_handshake.map(|d| d.as_secs_f64() * 1000.0).unwrap_or(-1.0),
            "send": rec.metrics.timings.send.as_secs_f64() * 1000.0,
            "wait": rec.metrics.timings.ttfb.map(|d| d.as_secs_f64() * 1000.0).unwrap_or(0.0),
            "receive": rec.metrics.timings.body_read.map(|d| d.as_secs_f64() * 1000.0).unwrap_or(0.0),
        }),
    );

    let mut truncated = Vec::new();
    if rec.metrics.request_body_truncated {
        truncated.push(TruncationNote {
            part: "request-body".into(),
            original_size: Some(rec.metrics.request_body_bytes),
            original_hash: None,
        });
    }
    if rec.metrics.body_truncated {
        let known = !rec.response.iter().flat_map(|r| &r.anomalies).any(|a| {
            matches!(a, engine_core::ParseAnomaly::DecompressionLimitExceeded { .. })
        });
        truncated.push(TruncationNote {
            part: "response-body".into(),
            original_size: known.then_some(rec.metrics.response_body_decoded_bytes),
            original_hash: known.then(|| format!("sha256:{}", hex::encode(rec.metrics.body_sha256))),
        });
    }

    WasmsHarExchange {
        hash,
        truncated,
        entry: JsonValue::Object(full_entry),
        redactions,
        source: source.to_string(),
    }
}

fn headers_to_har(
    headers: &[RawHeader],
    location: &str,
    redaction: Option<&WasmsRedactionRules>,
    notes: &mut Vec<RedactionNote>,
) -> Vec<JsonValue> {
    headers
        .iter()
        .map(|h| {
            let name = String::from_utf8_lossy(&h.name).into_owned();
            let lower = name.to_ascii_lowercase();
            let mut val = h.value_str_lossy().into_owned();
            if let Some(rules) = redaction {
                let redact_cookie =
                    rules.all_cookies && (lower == "cookie" || lower == "set-cookie");
                let redact_hdr = rules.headers.iter().any(|r| r.eq_ignore_ascii_case(&name));
                if redact_cookie || redact_hdr {
                    val = "[REDACTED]".to_string();
                    notes.push(RedactionNote {
                        location: location.to_string(),
                        name: name.clone(),
                        reason: "redaction rule".into(),
                    });
                }
            }
            json!({ "name": name, "value": val })
        })
        .collect()
}

/// Deterministic key-sorted JSON serialization (no whitespace) for content-addressed hashing.
pub fn canonical_json_string(v: &JsonValue) -> String {
    let mut out = String::new();
    write_canonical_json(v, &mut out);
    out
}

fn write_canonical_json(v: &JsonValue, out: &mut String) {
    match v {
        JsonValue::Object(map) => {
            out.push('{');
            let sorted: BTreeMap<&String, &JsonValue> = map.iter().collect();
            for (i, (k, val)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                write_canonical_json(val, out);
            }
            out.push('}');
        }
        JsonValue::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        other => {
            out.push_str(&serde_json::to_string(other).unwrap_or_default());
        }
    }
}

/// HAR 1.2 sink writing one WASMS-compatible JSON exchange per line (or directory).
pub struct HarSink {
    writer: StdMutex<BufWriter<std::fs::File>>,
    redaction: Option<WasmsRedactionRules>,
    source: String,
}

impl HarSink {
    pub fn open(
        path: impl AsRef<Path>,
        redaction: Option<WasmsRedactionRules>,
        source: impl Into<String>,
    ) -> Result<Self, EngineError> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(EngineError::Io)?;
        Ok(Self {
            writer: StdMutex::new(BufWriter::new(file)),
            redaction,
            source: source.into(),
        })
    }
}

#[async_trait]
impl ExchangeSink for HarSink {
    async fn on_exchange(&self, record: Arc<ExchangeRecord>) -> Result<(), EngineError> {
        let har = exchange_to_wasms_har(&record, self.redaction.as_ref(), &self.source);
        let line =
            serde_json::to_string(&har).map_err(|e| EngineError::Serialization(e.to_string()))?;
        let mut w = self.writer.lock().unwrap();
        writeln!(w, "{line}").map_err(EngineError::Io)?;
        Ok(())
    }

    async fn flush(&self) -> Result<(), EngineError> {
        self.writer.lock().unwrap().flush().map_err(EngineError::Io)
    }
}

// --- WAL-mode SQLite Sink with Indexed Metrics, Typed Attribution & Checkpointing ---

/// Every condition given must hold. An unknown name is an error, not a condition left out.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExchangeQueryFilter {
    #[serde(alias = "jobId")]
    pub job_id: Option<String>,
    #[serde(alias = "statusCode")]
    pub status_code: Option<u16>,
    #[serde(alias = "interactionId")]
    pub interaction_id: Option<String>,
    #[serde(alias = "stateId")]
    pub state_id: Option<String>,
    #[serde(alias = "isBaseline")]
    pub is_baseline: Option<bool>,
    #[serde(alias = "hasTriggerHits")]
    pub has_trigger_hits: Option<bool>,
    /// `true` for requests without a response, whether they failed or were blocked.
    #[serde(alias = "hasError")]
    pub has_error: Option<bool>,
    /// Such as `timeout` or `scope_blocked`.
    #[serde(alias = "errorKind")]
    pub error_kind: Option<String>,
    #[serde(alias = "testCaseId")]
    pub test_case_id: Option<String>,
    #[serde(alias = "parameterName")]
    pub parameter_name: Option<String>,
    #[serde(alias = "structureHash")]
    pub structure_hash: Option<String>,
    /// Only rows after this `sequence`. Faster than `offset` for paging through many rows.
    #[serde(alias = "afterSequence")]
    pub after_sequence: Option<u64>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

impl ExchangeQueryFilter {
    /// The conditions as SQL with their values, without paging.
    fn conditions(&self) -> (String, Vec<rusqlite::types::Value>) {
        use rusqlite::types::Value;
        let text = |v: &Option<String>| v.clone().map(Value::Text);
        let mut sql = String::from(" WHERE 1=1");
        let mut vals = Vec::new();
        for (condition, value) in [
            ("job_id = ?", text(&self.job_id)),
            ("status_code = ?", self.status_code.map(|s| Value::Integer(s as i64))),
            ("interaction_id = ?", text(&self.interaction_id)),
            ("state_id = ?", text(&self.state_id)),
            ("is_baseline = ?", self.is_baseline.map(|b| Value::Integer(b as i64))),
            ("(trigger_hits_json != '[]') = ?", self.has_trigger_hits.map(|b| Value::Integer(b as i64))),
            ("error_kind = ?", text(&self.error_kind)),
            ("test_case_id = ?", text(&self.test_case_id)),
            ("parameter_name = ?", text(&self.parameter_name)),
            ("structure_hash = ?", text(&self.structure_hash)),
            ("sequence > ?", self.after_sequence.map(|s| Value::Integer(s as i64))),
        ] {
            if let Some(value) = value {
                sql.push_str(" AND ");
                sql.push_str(condition);
                vals.push(value);
            }
        }
        match self.has_error {
            Some(true) => sql.push_str(" AND error_kind IS NOT NULL"),
            Some(false) => sql.push_str(" AND error_kind IS NULL"),
            None => {}
        }
        (sql, vals)
    }
}

/// What `summarize` can group by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GroupField {
    Status,
    Error,
    BodySha256,
    Simhash,
    StructureHash,
    HeaderNamesHash,
    InteractionId,
    StateId,
    ParameterName,
    TestCaseId,
}

impl GroupField {
    fn column(self) -> &'static str {
        match self {
            Self::Status => "status_code",
            Self::Error => "error_kind",
            Self::BodySha256 => "body_sha256",
            Self::Simhash => "body_simhash",
            Self::StructureHash => "structure_hash",
            Self::HeaderNamesHash => "header_names_hash",
            Self::InteractionId => "interaction_id",
            Self::StateId => "state_id",
            Self::ParameterName => "parameter_name",
            Self::TestCaseId => "test_case_id",
        }
    }
}

/// Which buckets come first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BucketOrder {
    /// The smallest, which is where a fuzzing job's anomalies are.
    Asc,
    #[default]
    Desc,
}

impl BucketOrder {
    fn sql(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }
}

/// Exchanges that have the same value in every field grouped by.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SummaryBucket {
    pub key: BTreeMap<GroupField, JsonValue>,
    pub count: u64,
    /// The first exchange of the bucket, as an example.
    pub first_exchange_id: String,
    pub first_sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExchangeSummary {
    pub total: u64,
    pub by_status: BTreeMap<String, u64>,
    pub unique_bodies: u64,
    /// One for each combination of the fields grouped by, in the order asked for.
    pub buckets: Vec<SummaryBucket>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExchangeSummaryRow {
    pub exchange_id: String,
    pub job_id: Option<String>,
    pub sequence: u64,
    pub session_slot: Option<String>,
    pub interaction_id: Option<String>,
    pub state_id: Option<String>,
    pub parameter_name: Option<String>,
    pub test_case_id: Option<String>,
    pub payload_set_id: Option<String>,
    /// Position of the payload in its set.
    pub payload_index: Option<u64>,
    /// Identifies the payload itself, also in another job with another set.
    pub payload_hash: Option<String>,
    pub is_baseline: bool,
    pub status_code: Option<u16>,
    pub protocol: String,
    pub ttfb_us: Option<u64>,
    pub total_us: u64,
    pub response_body_bytes: u64,
    pub response_line_count: u64,
    pub response_word_count: u64,
    pub body_sha256: String,
    pub body_simhash: String,
    /// The same for responses that have the same header names.
    pub header_names_hash: String,
    /// The same for JSON and HTML bodies that differ only in their values.
    pub structure_hash: Option<String>,
    pub anomaly_count: u16,
    pub trigger_hits_json: String,
    /// The stored body is incomplete. The hashes and counts cover all of it.
    pub body_truncated: bool,
    pub error_kind: Option<String>,
    /// The request was sent twice. See [`ExchangeRecord::resent`].
    pub resent: bool,
}

enum DbWriteCmd {
    Insert(Arc<ExchangeRecord>),
    Flush(std::sync::mpsc::SyncSender<Result<(), String>>),
}

const SQLITE_INSERT_SQL: &str = r#"
INSERT OR REPLACE INTO exchanges (
    exchange_id, job_id, batch_id, sequence, session_slot,
    interaction_id, base_observation_id, state_id, parameter_name,
    test_case_id, payload_set_id, payload_index, is_baseline,
    status_code, protocol, ttfb_us, total_us,
    response_header_bytes, response_body_bytes, response_line_count, response_word_count,
    body_sha256, body_simhash, header_names_hash, structure_hash,
    anomaly_count, trigger_hits_json, error_kind, record_json, resent, body_truncated, payload_hash
) VALUES (
    ?1, ?2, ?3, ?4, ?5,
    ?6, ?7, ?8, ?9,
    ?10, ?11, ?12, ?13,
    ?14, ?15, ?16, ?17,
    ?18, ?19, ?20, ?21,
    ?22, ?23, ?24, ?25,
    ?26, ?27, ?28, ?29, ?30, ?31, ?32
)
"#;

/// High-throughput WAL-mode SQLite sink backed by a dedicated batched writer thread
/// (`BEGIN IMMEDIATE` ... up to 256 cached-prepared inserts ... `COMMIT`) so Tokio workers
/// never block on disk I/O while queries stay strictly consistent via flush barriers.
pub struct SqliteSink {
    conn: Arc<StdMutex<Connection>>,
    tx: std::sync::mpsc::SyncSender<DbWriteCmd>,
    /// One deletion at a time. Others can use the connection between its steps.
    deleting: StdMutex<()>,
    /// Records that a failed write lost, by job: how many, and the first error. A job takes its entry when it ends.
    lost: Lost,
}

/// How many records of each job a failed write lost, and the first error.
type Lost = Arc<StdMutex<HashMap<Option<JobId>, (u64, String)>>>;

/// What `delete_job` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deleted {
    pub deleted: u64,
    /// Results that the caller wanted to keep. They can still be read, and deleted later.
    pub kept: u64,
}

/// What `purge` left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Purged {
    /// Deleted data is gone from the database and its `-wal`. If not, something still reads the old state, and
    /// `purge` has to be called again.
    pub purged: bool,
    /// The size of the database.
    pub bytes: u64,
}

/// As it is written in JSON, such as `running`.
fn state_name(state: JobState) -> String {
    json!(state).as_str().unwrap_or_default().to_string()
}

fn sqlite(what: &'static str) -> impl Fn(rusqlite::Error) -> EngineError {
    move |e| EngineError::Transport(format!("SQLite {what} failed: {e}"))
}

impl SqliteSink {
    /// Only the owner can read the file, because results contain live sessions. SQLite gives its
    /// `-wal` and `-shm` files the same rights.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EngineError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| EngineError::Transport(format!("SQLite open failed: {e}")))?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| EngineError::Transport(format!("SQLite file can't be made private: {e}")))?;
        }
        let conn = Connection::open(path)
            .map_err(|e| EngineError::Transport(format!("SQLite open failed: {e}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, EngineError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| EngineError::Transport(format!("SQLite memory open failed: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, EngineError> {
        conn.execute_batch(
            r#"
            -- Has to come first: it only works in a database that is still empty.
            PRAGMA auto_vacuum = INCREMENTAL;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -16000;
            PRAGMA secure_delete = ON;

            CREATE TABLE IF NOT EXISTS exchanges (
                exchange_id TEXT PRIMARY KEY,
                job_id TEXT,
                batch_id TEXT,
                sequence INTEGER NOT NULL,
                session_slot TEXT,
                interaction_id TEXT,
                base_observation_id TEXT,
                state_id TEXT,
                parameter_name TEXT,
                test_case_id TEXT,
                payload_set_id TEXT,
                payload_index INTEGER,
                is_baseline INTEGER NOT NULL,
                status_code INTEGER,
                protocol TEXT NOT NULL,
                ttfb_us INTEGER,
                total_us INTEGER NOT NULL,
                response_header_bytes INTEGER NOT NULL,
                response_body_bytes INTEGER NOT NULL,
                response_line_count INTEGER NOT NULL,
                response_word_count INTEGER NOT NULL,
                body_sha256 TEXT NOT NULL,
                body_simhash TEXT NOT NULL,
                header_names_hash TEXT NOT NULL,
                structure_hash TEXT,
                anomaly_count INTEGER NOT NULL,
                trigger_hits_json TEXT NOT NULL,
                error_kind TEXT,
                record_json TEXT NOT NULL,
                resent INTEGER NOT NULL DEFAULT 0,
                body_truncated INTEGER NOT NULL DEFAULT 0,
                payload_hash TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_exchanges_job_seq ON exchanges(job_id, sequence);
            CREATE INDEX IF NOT EXISTS idx_exchanges_status ON exchanges(job_id, status_code);
            CREATE INDEX IF NOT EXISTS idx_exchanges_sha ON exchanges(job_id, body_sha256);
            CREATE INDEX IF NOT EXISTS idx_exchanges_attr ON exchanges(job_id, interaction_id, state_id);
            CREATE INDEX IF NOT EXISTS idx_exchanges_test ON exchanges(job_id, test_case_id);
            CREATE INDEX IF NOT EXISTS idx_exchanges_param ON exchanges(job_id, parameter_name);
            CREATE INDEX IF NOT EXISTS idx_exchanges_structure ON exchanges(job_id, structure_hash);
            CREATE INDEX IF NOT EXISTS idx_exchanges_error ON exchanges(job_id, error_kind);

            CREATE TABLE IF NOT EXISTS job_checkpoints (
                job_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                state TEXT NOT NULL,
                completed_seq INTEGER NOT NULL,
                spec_json TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                snapshot_json TEXT
            );
            "#,
        )
        .map_err(|e| EngineError::Transport(format!("SQLite schema init failed: {e}")))?;
        // Earlier versions saved the whole job here, with its credentials. Nothing reads it.
        conn.execute("UPDATE job_checkpoints SET spec_json = '{}' WHERE instr(spec_json, '\"workload\"') > 0", [])
            .map_err(|e| EngineError::Transport(format!("SQLite cleanup failed: {e}")))?;
        // Databases from before these columns existed.
        for (table, column, kind) in [
            ("exchanges", "resent", "INTEGER NOT NULL DEFAULT 0"),
            ("exchanges", "body_truncated", "INTEGER NOT NULL DEFAULT 0"),
            ("exchanges", "payload_hash", "TEXT"),
            ("job_checkpoints", "snapshot_json", "TEXT"),
        ] {
            if conn.prepare(&format!("SELECT {column} FROM {table}")).is_err() {
                conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"))
                    .map_err(|e| EngineError::Transport(format!("SQLite schema update failed: {e}")))?;
            }
        }

        // An older database can give back space only after it was rewritten once. If that fails, such as for lack of
        // disk space, everything else still works, and the next start tries again.
        let auto_vacuum: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0)).unwrap_or(0);
        if auto_vacuum != 2 {
            let _ = conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;");
        }

        let shared_conn = Arc::new(StdMutex::new(conn));
        let (tx, rx) = std::sync::mpsc::sync_channel::<DbWriteCmd>(8192);
        let writer_conn = shared_conn.clone();
        let lost = Lost::default();
        let writer_lost = lost.clone();

        std::thread::Builder::new()
            .name("http-engine-sqlite-writer".into())
            .spawn(move || {
                let mut batch: Vec<Arc<ExchangeRecord>> = Vec::with_capacity(256);
                let mut flush_waiters: Vec<std::sync::mpsc::SyncSender<Result<(), String>>> =
                    Vec::new();

                while let Ok(first) = rx.recv() {
                    match first {
                        DbWriteCmd::Insert(rec) => batch.push(rec),
                        DbWriteCmd::Flush(done) => flush_waiters.push(done),
                    }

                    // Drain all immediately queued commands up to batch size 256.
                    while batch.len() < 256 {
                        match rx.try_recv() {
                            Ok(DbWriteCmd::Insert(rec)) => batch.push(rec),
                            Ok(DbWriteCmd::Flush(done)) => {
                                flush_waiters.push(done);
                                break;
                            }
                            Err(_) => break,
                        }
                    }

                    let write_res = if !batch.is_empty() {
                        commit_sqlite_batch(&writer_conn, &batch)
                    } else {
                        Ok(())
                    };
                    // The whole batch is rolled back with the record that failed.
                    if let Err(e) = &write_res {
                        let mut lost = writer_lost.lock().unwrap();
                        for rec in &batch {
                            lost.entry(rec.job_id).or_insert_with(|| (0, e.clone())).0 += 1;
                        }
                    }
                    batch.clear();

                    for waiter in flush_waiters.drain(..) {
                        let _ = waiter.send(write_res.clone());
                    }
                }
            })
            .map_err(|e| EngineError::Transport(format!("SQLite writer thread spawn failed: {e}")))?;

        Ok(Self {
            conn: shared_conn,
            tx,
            deleting: StdMutex::new(()),
            lost,
        })
    }

    /// Block until the background batched writer has committed all previously queued inserts.
    pub fn flush_sync(&self) -> Result<(), EngineError> {
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        self.tx
            .send(DbWriteCmd::Flush(done_tx))
            .map_err(|_| EngineError::Transport("SQLite writer thread closed".into()))?;
        done_rx
            .recv()
            .map_err(|_| EngineError::Transport("SQLite flush barrier dropped".into()))?
            .map_err(EngineError::Transport)
    }

    /// Async flush barrier awaiting commit of all queued inserts without blocking a Tokio thread.
    pub async fn flush_async(&self) -> Result<(), EngineError> {
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        let tx = self.tx.clone();
        tokio::task::spawn_blocking(move || {
            tx.send(DbWriteCmd::Flush(done_tx))
                .map_err(|_| "SQLite writer thread closed".to_string())?;
            done_rx
                .recv()
                .map_err(|_| "SQLite flush barrier dropped".to_string())?
        })
        .await
        .map_err(|e| EngineError::Transport(format!("SQLite flush task failed: {e}")))?
        .map_err(EngineError::Transport)
    }

    pub fn save_checkpoint(
        &self,
        job_id: JobId,
        name: &str,
        state: &str,
        completed_seq: u64,
        spec_json: &str,
    ) -> Result<(), EngineError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            r#"
            INSERT INTO job_checkpoints (job_id, name, state, completed_seq, spec_json, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(job_id) DO UPDATE SET
                state = excluded.state,
                completed_seq = excluded.completed_seq,
                updated_at = excluded.updated_at
            "#,
            params![
                job_id.prefixed(),
                name,
                state,
                completed_seq as i64,
                spec_json,
                chrono::Utc::now().to_rfc3339()
            ],
        )
        .map_err(|e| EngineError::Transport(format!("SQLite checkpoint write failed: {e}")))?;
        Ok(())
    }

    pub fn load_checkpoint(&self, job_id: &str) -> Result<Option<(String, u64, String)>, EngineError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT state, completed_seq, spec_json FROM job_checkpoints WHERE job_id = ?1")
            .map_err(|e| EngineError::Transport(format!("SQLite prepare failed: {e}")))?;
        let mut rows = stmt
            .query(params![job_id])
            .map_err(|e| EngineError::Transport(format!("SQLite query failed: {e}")))?;
        if let Some(r) = rows
            .next()
            .map_err(|e| EngineError::Transport(format!("SQLite row failed: {e}")))?
        {
            let state: String = r.get(0).unwrap_or_default();
            let seq: i64 = r.get(1).unwrap_or(0);
            let spec: String = r.get(2).unwrap_or_default();
            return Ok(Some((state, seq as u64, spec)));
        }
        Ok(None)
    }

    /// Stores the current state of a job that has a checkpoint. Nothing happens if it was deleted meanwhile.
    pub fn save_snapshot(&self, snapshot: &JobSnapshot) -> Result<(), EngineError> {
        let json = serde_json::to_string(snapshot).map_err(|e| EngineError::Serialization(e.to_string()))?;
        let attempted = snapshot.completed + snapshot.failed + snapshot.blocked;
        self.conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE job_checkpoints SET state = ?2, completed_seq = ?3, snapshot_json = ?4, updated_at = ?5 WHERE job_id = ?1",
                params![snapshot.job_id.prefixed(), state_name(snapshot.state), attempted as i64, json, chrono::Utc::now().to_rfc3339()],
            )
            .map_err(sqlite("checkpoint update"))?;
        Ok(())
    }

    /// The last stored state of one job, or of every job, the oldest first.
    pub fn stored_snapshots(&self, job_id: Option<&str>) -> Result<Vec<JobSnapshot>, EngineError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT snapshot_json FROM job_checkpoints WHERE snapshot_json IS NOT NULL AND (?1 IS NULL OR job_id = ?1) ORDER BY job_id")
            .map_err(sqlite("checkpoint query"))?;
        let rows = stmt.query_map(params![job_id], |r| r.get::<_, String>(0)).map_err(sqlite("checkpoint query"))?;
        rows.map(|json| {
            serde_json::from_str(&json.map_err(sqlite("checkpoint query"))?).map_err(|e| EngineError::Serialization(e.to_string()))
        })
        .collect()
    }

    /// Marks every job as interrupted that hasn't ended, and counts its stored results. For the start of a daemon, when
    /// none of them can be running.
    pub fn mark_interrupted(&self) -> Result<(), EngineError> {
        let unfinished: Vec<(String, String, Option<String>)> = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn
                .prepare("SELECT job_id, name, snapshot_json FROM job_checkpoints WHERE state IN ('pending', 'running', 'paused')")
                .map_err(sqlite("checkpoint query"))?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(sqlite("checkpoint query"))?;
            rows.collect::<Result<_, _>>().map_err(sqlite("checkpoint query"))?
        };
        for (job_id, name, json) in unfinished {
            let known: Option<JobSnapshot> = json.and_then(|j| serde_json::from_str(&j).ok());
            let (completed, blocked, all, trigger_hits) = self
                .conn
                .lock()
                .unwrap()
                .query_row(
                    "SELECT COALESCE(SUM(error_kind IS NULL), 0), COALESCE(SUM(error_kind IN ('scope_blocked', 'safety_class_exceeded')), 0),
                            COUNT(*), COALESCE(SUM(json_array_length(trigger_hits_json)), 0)
                     FROM exchanges WHERE job_id = ?1",
                    params![job_id],
                    |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64, r.get::<_, i64>(3)? as u64)),
                )
                .map_err(sqlite("result count"))?;
            self.save_snapshot(&JobSnapshot {
                job_id: job_id.parse()?,
                name,
                state: JobState::Interrupted,
                pause_reason: None,
                error: Some("the engine stopped before the job ended".into()),
                completed,
                total: known.as_ref().and_then(|k| k.total),
                failed: all - completed - blocked,
                blocked,
                // At least these. Those without a record since the last snapshot aren't known.
                sent: known.as_ref().map_or(0, |k| k.sent).max(all - blocked),
                failed_runs: known.as_ref().map_or(0, |k| k.failed_runs),
                run_failures: known.as_ref().map(|k| k.run_failures.clone()).unwrap_or_default(),
                skipped_targets: known.map(|k| k.skipped_targets).unwrap_or_default(),
                trigger_hits,
                paused_slots: Vec::new(),
                health: HealthSnapshot::default(),
            })?;
        }
        Ok(())
    }

    /// Deletes the results of a job except those in `keep`, and its checkpoint. The caller makes sure that the job has
    /// ended. If this is interrupted, the job is still known, and deleting it again does the rest. The data is gone from
    /// the files only after `purge`.
    pub fn delete_job(&self, job_id: &str, keep: &[String]) -> Result<Deleted, EngineError> {
        let _one = self.deleting.lock().unwrap();
        self.flush_sync()?;
        let failed = sqlite("deletion");
        let kept = {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction().map_err(&failed)?;
            tx.execute_batch("CREATE TEMP TABLE IF NOT EXISTS kept (id TEXT PRIMARY KEY); DELETE FROM temp.kept;").map_err(&failed)?;
            for id in keep {
                tx.execute("INSERT OR IGNORE INTO temp.kept VALUES (?1)", params![id]).map_err(&failed)?;
            }
            // A wrong ID would otherwise delete the very result that it was meant to save.
            let unknown: Option<String> = tx
                .query_row("SELECT id FROM temp.kept WHERE id NOT IN (SELECT exchange_id FROM exchanges WHERE job_id = ?1) LIMIT 1", params![job_id], |r| r.get(0))
                .optional()
                .map_err(&failed)?;
            if let Some(id) = unknown {
                return Err(EngineError::InvalidTarget(format!("{id} is not a result of {job_id}, so nothing was deleted")));
            }
            let kept: i64 = tx.query_row("SELECT COUNT(*) FROM temp.kept", [], |r| r.get(0)).map_err(&failed)?;
            tx.commit().map_err(&failed)?;
            kept as u64
        };
        let mut deleted = 0;
        loop {
            // In small steps, so that running jobs can store their results in between.
            let n = self
                .conn
                .lock()
                .unwrap()
                .execute(
                    "DELETE FROM exchanges WHERE rowid IN (SELECT rowid FROM exchanges WHERE job_id = ?1 AND exchange_id NOT IN (SELECT id FROM temp.kept) LIMIT 200)",
                    params![job_id],
                )
                .map_err(&failed)?;
            deleted += n as u64;
            if n == 0 {
                break;
            }
        }
        self.conn.lock().unwrap().execute("DELETE FROM job_checkpoints WHERE job_id = ?1", params![job_id]).map_err(&failed)?;
        Ok(Deleted { deleted, kept })
    }

    /// Gives the space of deleted data back, and empties the `-wal`, which can still hold that data.
    pub fn purge(&self) -> Result<Purged, EngineError> {
        let _one = self.deleting.lock().unwrap();
        let failed = sqlite("purge");
        let number = |conn: &Connection, pragma: &str| conn.query_row(pragma, [], |r| r.get::<_, i64>(0));
        let mut free = i64::MAX;
        loop {
            let conn = self.conn.lock().unwrap();
            let now = number(&conn, "PRAGMA freelist_count").map_err(&failed)?;
            if now == 0 || now >= free {
                break;
            }
            free = now;
            // Frees one page for each row that is read.
            let mut stmt = conn.prepare("PRAGMA incremental_vacuum(1000)").map_err(&failed)?;
            let mut rows = stmt.query([]).map_err(&failed)?;
            while rows.next().map_err(&failed)?.is_some() {}
        }
        let conn = self.conn.lock().unwrap();
        // Waiting longer for a reader would hold up the results of running jobs.
        conn.busy_timeout(std::time::Duration::from_millis(250)).map_err(&failed)?;
        let busy = number(&conn, "PRAGMA wal_checkpoint(TRUNCATE)");
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(&failed)?;
        let bytes = number(&conn, "PRAGMA page_count").map_err(&failed)? * number(&conn, "PRAGMA page_size").map_err(&failed)?;
        Ok(Purged { purged: busy.map_err(&failed)? == 0, bytes: bytes as u64 })
    }

    pub fn query_summaries(
        &self,
        filter: &ExchangeQueryFilter,
    ) -> Result<Vec<ExchangeSummaryRow>, EngineError> {
        self.flush_sync()?;
        let conn = self.conn.lock().unwrap();
        let mut sql = String::from(
            "SELECT exchange_id, job_id, sequence, session_slot, interaction_id, state_id,
                    parameter_name, is_baseline, status_code, protocol, ttfb_us, total_us,
                    response_body_bytes, response_line_count, response_word_count,
                    body_sha256, body_simhash, anomaly_count, trigger_hits_json, error_kind,
                    resent, test_case_id, payload_set_id, payload_index, header_names_hash,
                    structure_hash, body_truncated, payload_hash
             FROM exchanges",
        );
        let (conditions, vals) = filter.conditions();
        sql.push_str(&conditions);
        sql.push_str(" ORDER BY sequence ASC");
        sql.push_str(&paging(filter));

        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| EngineError::Transport(format!("SQLite query prepare failed: {e}")))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(vals.iter()), |r| {
                Ok(ExchangeSummaryRow {
                    exchange_id: r.get(0)?,
                    job_id: r.get(1)?,
                    sequence: r.get::<_, i64>(2)? as u64,
                    session_slot: r.get(3)?,
                    interaction_id: r.get(4)?,
                    state_id: r.get(5)?,
                    parameter_name: r.get(6)?,
                    is_baseline: r.get::<_, i64>(7)? != 0,
                    status_code: r.get::<_, Option<i64>>(8)?.map(|v| v as u16),
                    protocol: r.get(9)?,
                    ttfb_us: r.get::<_, Option<i64>>(10)?.map(|v| v as u64),
                    total_us: r.get::<_, i64>(11)? as u64,
                    response_body_bytes: r.get::<_, i64>(12)? as u64,
                    response_line_count: r.get::<_, i64>(13)? as u64,
                    response_word_count: r.get::<_, i64>(14)? as u64,
                    body_sha256: r.get(15)?,
                    body_simhash: r.get(16)?,
                    anomaly_count: r.get::<_, i64>(17)? as u16,
                    trigger_hits_json: r.get(18)?,
                    error_kind: r.get(19)?,
                    resent: r.get(20)?,
                    test_case_id: r.get(21)?,
                    payload_set_id: r.get(22)?,
                    payload_index: r.get::<_, Option<i64>>(23)?.map(|v| v as u64),
                    header_names_hash: r.get(24)?,
                    structure_hash: r.get(25)?,
                    body_truncated: r.get(26)?,
                    payload_hash: r.get(27)?,
                })
            })
            .map_err(|e| EngineError::Transport(format!("SQLite query map failed: {e}")))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| EngineError::Transport(format!("SQLite row error: {e}")))?);
        }
        Ok(out)
    }

    /// Counts the exchanges that `filter` selects. Its paging applies to the buckets.
    pub fn summarize(
        &self,
        filter: &ExchangeQueryFilter,
        group_by: &[GroupField],
        order: BucketOrder,
    ) -> Result<ExchangeSummary, EngineError> {
        self.flush_sync()?;
        let conn = self.conn.lock().unwrap();
        let (conditions, vals) = filter.conditions();
        let failed = |e: rusqlite::Error| EngineError::Transport(format!("SQLite summary failed: {e}"));

        let (total, unique_bodies) = conn
            .query_row(
                &format!("SELECT COUNT(*), COUNT(DISTINCT body_sha256) FROM exchanges{conditions}"),
                rusqlite::params_from_iter(vals.iter()),
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
            )
            .map_err(failed)?;
        let by_status = conn
            .prepare(&format!(
                "SELECT COALESCE(status_code, 'error'), COUNT(*) FROM exchanges{conditions} GROUP BY status_code"
            ))
            .and_then(|mut stmt| {
                stmt.query_map(rusqlite::params_from_iter(vals.iter()), |r| {
                    let status = match r.get::<_, rusqlite::types::Value>(0)? {
                        rusqlite::types::Value::Integer(n) => n.to_string(),
                        _ => "error".to_string(),
                    };
                    Ok((status, r.get::<_, i64>(1)? as u64))
                })?
                .collect::<Result<BTreeMap<_, _>, _>>()
            })
            .map_err(failed)?;

        let mut buckets = Vec::new();
        if !group_by.is_empty() {
            let columns: Vec<_> = group_by.iter().map(|g| g.column()).collect();
            let columns = columns.join(", ");
            // With MIN, SQLite takes exchange_id from the row that has the lowest sequence.
            let sql = format!(
                "SELECT COUNT(*), MIN(sequence), exchange_id, {columns} FROM exchanges{conditions}
                 GROUP BY {columns} ORDER BY COUNT(*) {}, MIN(sequence){}",
                order.sql(),
                paging(filter)
            );
            let mut stmt = conn.prepare(&sql).map_err(failed)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(vals.iter()), |r| {
                    let mut key = BTreeMap::new();
                    for (i, field) in group_by.iter().enumerate() {
                        let value = match r.get::<_, rusqlite::types::Value>(3 + i)? {
                            rusqlite::types::Value::Integer(n) => json!(n),
                            rusqlite::types::Value::Text(t) => json!(t),
                            _ => JsonValue::Null,
                        };
                        key.insert(*field, value);
                    }
                    Ok(SummaryBucket {
                        key,
                        count: r.get::<_, i64>(0)? as u64,
                        first_sequence: r.get::<_, i64>(1)? as u64,
                        first_exchange_id: r.get(2)?,
                    })
                })
                .map_err(failed)?;
            for row in rows {
                buckets.push(row.map_err(failed)?);
            }
        }
        Ok(ExchangeSummary { total, by_status, unique_bodies, buckets })
    }

    pub fn get_exchange(&self, exchange_id: &str) -> Result<Option<ExchangeRecord>, EngineError> {
        self.flush_sync()?;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT record_json FROM exchanges WHERE exchange_id = ?1")
            .map_err(|e| EngineError::Transport(format!("SQLite prepare failed: {e}")))?;
        let mut rows = stmt
            .query(params![exchange_id])
            .map_err(|e| EngineError::Transport(format!("SQLite query failed: {e}")))?;
        if let Some(r) = rows
            .next()
            .map_err(|e| EngineError::Transport(format!("SQLite row error: {e}")))?
        {
            let json_str: String = r.get(0).unwrap_or_default();
            let rec: ExchangeRecord = serde_json::from_str(&json_str)
                .map_err(|e| EngineError::Serialization(e.to_string()))?;
            return Ok(Some(rec));
        }
        Ok(None)
    }

    /// The exchanges with these IDs, in their order. One that isn't stored is left out.
    pub fn get_exchanges(&self, exchange_ids: &[String]) -> Result<Vec<ExchangeRecord>, EngineError> {
        self.flush_sync()?;
        let failed = sqlite("reading exchanges");
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare_cached("SELECT record_json FROM exchanges WHERE exchange_id = ?1").map_err(&failed)?;
        let mut out = Vec::with_capacity(exchange_ids.len());
        for id in exchange_ids {
            let json: Option<String> = stmt.query_row(params![id], |r| r.get(0)).optional().map_err(&failed)?;
            if let Some(json) = json {
                out.push(serde_json::from_str(&json).map_err(|e| EngineError::Serialization(e.to_string()))?);
            }
        }
        Ok(out)
    }

    pub fn count_for_job(&self, job_id: &str) -> Result<u64, EngineError> {
        self.flush_sync()?;
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM exchanges WHERE job_id = ?1",
                params![job_id],
                |r| r.get(0),
            )
            .map_err(|e| EngineError::Transport(format!("SQLite count failed: {e}")))?;
        Ok(count as u64)
    }
}

/// SQLite takes an OFFSET only after a LIMIT, where -1 means all.
fn paging(filter: &ExchangeQueryFilter) -> String {
    match (filter.limit, filter.offset) {
        (None, None) => String::new(),
        (limit, offset) => format!(
            " LIMIT {} OFFSET {}",
            limit.map_or(-1, |l| l as i64),
            offset.unwrap_or(0)
        ),
    }
}

fn commit_sqlite_batch(
    conn_mutex: &StdMutex<Connection>,
    batch: &[Arc<ExchangeRecord>],
) -> Result<(), String> {
    // Serialize JSON outside the SQLite lock to minimize lock hold time.
    let mut serialized = Vec::with_capacity(batch.len());
    for record in batch {
        let record_json = serde_json::to_string(&**record).map_err(|e| e.to_string())?;
        let trigger_hits_json =
            serde_json::to_string(&record.trigger_hits).map_err(|e| e.to_string())?;
        serialized.push((record, record_json, trigger_hits_json));
    }

    let conn = conn_mutex.lock().unwrap();
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| format!("SQLite BEGIN failed: {e}"))?;

    let insert_res = (|| -> Result<(), String> {
        let mut stmt = conn
            .prepare_cached(SQLITE_INSERT_SQL)
            .map_err(|e| format!("SQLite prepare_cached failed: {e}"))?;
        for (record, record_json, trigger_hits_json) in &serialized {
            stmt.execute(params![
                record.exchange_id.prefixed(),
                record.job_id.map(|j| j.prefixed()),
                record.batch_id.map(|b| b.prefixed()),
                record.sequence as i64,
                record.session_slot.as_deref(),
                record.attribution.interaction_id.as_deref(),
                record.attribution.base_observation_id.as_deref(),
                record.attribution.state_id.as_deref(),
                record.attribution.parameter_name.as_deref(),
                record.attribution.test_case_id.as_deref(),
                record.attribution.payload_set_id.as_deref(),
                record.attribution.payload_index.map(|i| i as i64),
                if record.attribution.is_baseline {
                    1i64
                } else {
                    0i64
                },
                record.metrics.status_code.map(|c| c as i64),
                record.metrics.protocol.as_str(),
                record.metrics.timings.ttfb.map(|d| d.as_micros() as i64),
                record.metrics.timings.total.as_micros() as i64,
                record.metrics.response_header_bytes as i64,
                record.metrics.response_body_decoded_bytes as i64,
                record.metrics.response_line_count as i64,
                record.metrics.response_word_count as i64,
                hex::encode(record.metrics.body_sha256),
                format!("{:#018x}", record.metrics.body_simhash),
                format!("{:#018x}", record.metrics.header_names_hash),
                record.metrics.structure_hash.map(|h| format!("{:#018x}", h)),
                record.metrics.anomaly_count as i64,
                trigger_hits_json,
                record.error.as_ref().map(|e| e.kind.as_str()),
                record_json,
                record.resent,
                record.metrics.body_truncated,
                record.attribution.payload_hash.as_deref(),
            ])
            .map_err(|e| format!("SQLite batch insert failed: {e}"))?;
        }
        Ok(())
    })();

    match insert_res {
        Ok(()) => conn
            .execute_batch("COMMIT;")
            .map_err(|e| format!("SQLite COMMIT failed: {e}")),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

#[async_trait]
impl ExchangeSink for SqliteSink {
    async fn on_exchange(&self, record: Arc<ExchangeRecord>) -> Result<(), EngineError> {
        match self.tx.try_send(DbWriteCmd::Insert(record)) {
            Ok(()) => Ok(()),
            Err(std::sync::mpsc::TrySendError::Full(cmd)) => {
                let tx = self.tx.clone();
                tokio::task::spawn_blocking(move || tx.send(cmd))
                    .await
                    .map_err(|e| EngineError::Transport(format!("SQLite enqueue task failed: {e}")))?
                    .map_err(|_| EngineError::Transport("SQLite writer thread closed".into()))
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                Err(EngineError::Transport("SQLite writer thread closed".into()))
            }
        }
    }

    async fn flush(&self) -> Result<(), EngineError> {
        self.flush_async().await
    }

    async fn finish_job(&self, job_id: JobId) -> Result<(), EngineError> {
        let flushed = self.flush_async().await;
        match self.lost.lock().unwrap().remove(&Some(job_id)) {
            Some((count, first)) => Err(EngineError::Batch(format!("{count} results of the job could not be stored: {first}"))),
            None => flushed,
        }
    }
}

/// Simple in-memory sink useful for unit tests and small embedded scans.
#[derive(Default)]
pub struct MemorySink {
    pub records: StdMutex<Vec<Arc<ExchangeRecord>>>,
    pub events: StdMutex<Vec<EngineEvent>>,
}

impl MemorySink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn records_snapshot(&self) -> Vec<Arc<ExchangeRecord>> {
        self.records.lock().unwrap().clone()
    }

    pub fn events_snapshot(&self) -> Vec<EngineEvent> {
        self.events.lock().unwrap().clone()
    }

    pub fn find_by_id(&self, id: ExchangeId) -> Option<Arc<ExchangeRecord>> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.exchange_id == id)
            .cloned()
    }
}

#[async_trait]
impl ExchangeSink for MemorySink {
    async fn on_exchange(&self, record: Arc<ExchangeRecord>) -> Result<(), EngineError> {
        self.records.lock().unwrap().push(record);
        Ok(())
    }

    async fn on_event(&self, event: &EngineEvent) -> Result<(), EngineError> {
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}
