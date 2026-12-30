//! Deleted results are gone from the files, and the space is given back.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use engine_client::{ExchangeQueryFilter, ExchangeSink, HttpEngine, HttpEngineBuilder, SqliteSink};
use engine_core::{ExchangeRecord, JobId, JobSnapshot, JobState};
use rusqlite::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &str = "session-token-that-must-disappear";

struct Files(PathBuf);

impl Files {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("engine-{name}-{}", JobId::new().prefixed()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn db(&self) -> PathBuf {
        self.0.join("engine.sqlite")
    }
    /// Where the secret is found: in the database, or in what belongs to it.
    fn with_secret(&self) -> Vec<String> {
        let has = |p: &Path| std::fs::read(p).unwrap().windows(SECRET.len()).any(|w| w == SECRET.as_bytes());
        let mut found: Vec<String> = std::fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().path()).filter(|p| has(p)).map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        found.sort();
        found
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A real exchange whose response holds the secret and is about 20 KB long.
async fn exchange() -> ExchangeRecord {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let _ = sock.read(&mut [0u8; 4096]).await;
        let body = format!("{SECRET}{}", "x".repeat(20_000));
        let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await;
    });
    HttpEngineBuilder::new().build().unwrap().get(&format!("http://127.0.0.1:{port}/")).await.unwrap()
}

/// Stores a job that has ended with copies of an exchange, and gives their IDs.
async fn store(sink: &SqliteSink, job: JobId, one: &ExchangeRecord, count: u64) -> Vec<String> {
    sink.save_checkpoint(job, "job", "completed", count, "{}").unwrap();
    for sequence in 0..count {
        let mut copy = one.clone();
        (copy.exchange_id, copy.job_id, copy.sequence) = (Default::default(), Some(job), sequence);
        sink.on_exchange(Arc::new(copy)).await.unwrap();
    }
    ids(sink, job)
}

fn ids(sink: &SqliteSink, job: JobId) -> Vec<String> {
    let filter = ExchangeQueryFilter { job_id: Some(job.prefixed()), ..Default::default() };
    sink.query_summaries(&filter).unwrap().into_iter().map(|r| r.exchange_id).collect()
}

#[tokio::test]
async fn deleted_results_are_gone_from_every_file_and_the_space_is_given_back() {
    let files = Files::new("delete");
    let sink = SqliteSink::open(files.db()).unwrap();
    let one = exchange().await;
    let (first, other) = (JobId::new(), JobId::new());
    store(&sink, first, &one, 500).await;
    let mut harmless = one.clone();
    harmless.response = None;
    let others = store(&sink, other, &harmless, 3).await;
    let before = sink.purge().unwrap();
    assert!(before.purged && before.bytes > 10_000_000, "{before:?}");
    assert_eq!(files.with_secret(), ["engine.sqlite"]);

    let done = sink.delete_job(&first.prefixed(), &[]).unwrap();
    assert_eq!((done.deleted, done.kept), (500, 0));
    let after = sink.purge().unwrap();
    assert!(after.purged && after.bytes < 300_000, "{after:?}");
    assert_eq!(files.with_secret(), Vec::<String>::new());
    assert_eq!(std::fs::metadata(files.db()).unwrap().len(), after.bytes);
    assert!(ids(&sink, first).is_empty() && sink.load_checkpoint(&first.prefixed()).unwrap().is_none());
    assert_eq!(ids(&sink, other), others);
    assert!(sink.load_checkpoint(&other.prefixed()).unwrap().is_some());
}

#[tokio::test]
async fn single_results_can_be_kept_and_deleted_later() {
    let sink = SqliteSink::open_in_memory().unwrap();
    let one = exchange().await;
    let (job, other) = (JobId::new(), JobId::new());
    let all = store(&sink, job, &one, 450).await;
    let foreign = store(&sink, other, &one, 1).await;

    // Nothing is deleted if one of the results to keep isn't there.
    let refused = sink.delete_job(&job.prefixed(), &[all[0].clone(), foreign[0].clone()]).unwrap_err().to_string();
    assert!(refused.contains(&foreign[0]), "{refused}");
    assert_eq!(ids(&sink, job).len(), 450);

    let keep = [all[7].clone(), all[449].clone()];
    let done = sink.delete_job(&job.prefixed(), &keep).unwrap();
    assert_eq!((done.deleted, done.kept), (448, 2));
    assert_eq!(ids(&sink, job), keep);
    assert!(sink.get_exchange(&keep[0]).unwrap().is_some());
    let done = sink.delete_job(&job.prefixed(), &[]).unwrap();
    assert_eq!((done.deleted, done.kept), (2, 0));
    assert_eq!(ids(&sink, other), foreign);
}

#[tokio::test]
async fn while_something_reads_the_old_state_the_data_is_not_reported_as_gone() {
    let files = Files::new("reader");
    let sink = SqliteSink::open(files.db()).unwrap();
    let job = JobId::new();
    store(&sink, job, &exchange().await, 20).await;
    let reader = Connection::open(files.db()).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let seen: i64 = reader.query_row("SELECT COUNT(*) FROM exchanges", [], |r| r.get(0)).unwrap();
    assert_eq!(seen, 20);

    sink.delete_job(&job.prefixed(), &[]).unwrap();
    assert!(ids(&sink, job).is_empty());
    assert!(!sink.purge().unwrap().purged);
    assert!(!files.with_secret().is_empty());

    reader.execute_batch("COMMIT").unwrap();
    assert!(sink.purge().unwrap().purged);
    assert_eq!(files.with_secret(), Vec::<String>::new());
}

#[tokio::test]
async fn a_database_from_before_can_give_space_back_and_keeps_its_results() {
    let files = Files::new("old");
    let job = JobId::new();
    let all = {
        let sink = SqliteSink::open(files.db()).unwrap();
        store(&sink, job, &exchange().await, 100).await
    };
    let mode = |c: &Connection| c.query_row("PRAGMA auto_vacuum", [], |r| r.get::<_, i64>(0)).unwrap();
    {
        let old = Connection::open(files.db()).unwrap();
        old.execute_batch("ALTER TABLE job_checkpoints DROP COLUMN snapshot_json; ALTER TABLE exchanges DROP COLUMN payload_hash; PRAGMA auto_vacuum = NONE; VACUUM;").unwrap();
        assert_eq!(mode(&old), 0);
    }
    let sink = SqliteSink::open(files.db()).unwrap();
    assert_eq!(mode(&Connection::open(files.db()).unwrap()), 2);
    assert_eq!(ids(&sink, job), all);
    let before = sink.purge().unwrap().bytes;
    sink.delete_job(&job.prefixed(), &[]).unwrap();
    assert!(sink.purge().unwrap().bytes < before / 5);
}

#[tokio::test]
async fn a_job_that_was_deleted_does_not_come_back() {
    let sink = SqliteSink::open_in_memory().unwrap();
    let job = JobId::new();
    sink.save_checkpoint(job, "job", "running", 0, "{}").unwrap();
    sink.mark_interrupted().unwrap();
    let mut last: JobSnapshot = sink.stored_snapshots(Some(&job.prefixed())).unwrap().pop().unwrap();
    assert_eq!(last.state, JobState::Interrupted);
    sink.delete_job(&job.prefixed(), &[]).unwrap();
    last.state = JobState::Completed;
    sink.save_snapshot(&last).unwrap();
    assert!(sink.stored_snapshots(None).unwrap().is_empty());
}
