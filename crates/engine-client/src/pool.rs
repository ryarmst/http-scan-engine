use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_core::{
    ConnectionId, ConnectionMetadata, Http2Profile, Http3Profile, ProtocolPreference, ProxyConfig,
    Scheme, Target, TlsProfile,
};
use engine_h1::H1Connection;
use engine_h2::H2MultiplexClient;
use engine_h3::QuinnH3Connection;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

/// How many servers are remembered for having chosen HTTP/1.1.
const MOST_H1_CHOSEN: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub resolve_override: Option<SocketAddr>,
    pub sni_override: Option<String>,
    pub protocol_pref: ProtocolPreference,
    pub proxy_key: Option<String>,
    pub tls_key: Option<String>,
    pub h2_key: Option<String>,
    pub h3_key: Option<String>,
}

impl PoolKey {
    pub fn from_target(
        target: &Target,
        protocol_pref: ProtocolPreference,
        proxy: Option<&ProxyConfig>,
        tls: Option<&TlsProfile>,
        h2: Option<&Http2Profile>,
        h3: Option<&Http3Profile>,
    ) -> Self {
        let proxy_key = proxy.map(|p| format!("{p:?}"));
        // The whole profile, with the client certificate and the trusted roots: a connection that was opened as one
        // identity must never carry the request of another. Hashed, because the profile holds a private key.
        let tls_key = tls.map(|t| {
            let profile = serde_json::to_vec(t).expect("a TLS profile is plain data");
            hex::encode(Sha256::digest(profile))
        });
        let h2_key = h2.map(|p| format!("{p:?}"));
        let h3_key = h3.map(|p| format!("{p:?}"));
        Self {
            scheme: target.scheme,
            host: target.host.clone(),
            port: target.port,
            resolve_override: target.resolve_override,
            sni_override: target.sni_override.clone(),
            protocol_pref,
            proxy_key,
            tls_key,
            h2_key,
            h3_key,
        }
    }
}

pub enum PooledStream {
    H1(H1Connection),
}

impl PooledStream {
    pub fn is_healthy(&mut self) -> bool {
        match self {
            PooledStream::H1(c) => c.is_reusable(),
        }
    }
}

pub struct PooledConn {
    pub stream: PooledStream,
    pub meta: ConnectionMetadata,
    pub idle_since: Instant,
}

/// Shared concurrent HTTP/2 multiplexed pool entry.
#[derive(Clone)]
pub struct SharedH2Entry {
    pub client: H2MultiplexClient,
    pub meta: ConnectionMetadata,
    pub last_used: Instant,
}

/// Shared concurrent HTTP/3 QUIC pool entry (tracks concurrent in-flight streams).
#[derive(Clone)]
pub struct SharedH3Entry {
    pub conn: QuinnH3Connection,
    pub meta: ConnectionMetadata,
    pub in_flight: Arc<AtomicUsize>,
    pub last_used: Instant,
}

/// RAII guard decrementing an HTTP/3 entry's `in_flight` counter on drop.
pub struct H3StreamGuard {
    in_flight: Arc<AtomicUsize>,
}

impl Drop for H3StreamGuard {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Connection pool supporting:
/// - Exclusive keep-alive checkout for HTTP/1.1 sockets
/// - True concurrent multiplexed sharing for HTTP/2 (`H2MultiplexClient`) and HTTP/3 (`QuinnH3Connection`)
/// - Per-key dial coalescing for cold H2/H3 handshakes so bursts share a single multiplexed socket
pub struct ConnectionPool {
    h1_idle: Mutex<HashMap<PoolKey, Vec<PooledConn>>>,
    h2_shared: Mutex<HashMap<PoolKey, Vec<SharedH2Entry>>>,
    h3_shared: Mutex<HashMap<PoolKey, Vec<SharedH3Entry>>>,
    dial_locks: Mutex<HashMap<PoolKey, Arc<Mutex<()>>>>,
    /// Keys whose server chose HTTP/1.1 when it could have chosen HTTP/2.
    h1_chosen: std::sync::Mutex<HashSet<PoolKey>>,
    last_pruned: std::sync::Mutex<Instant>,
    max_idle_per_key: usize,
    max_streams_per_h2: usize,
    max_streams_per_h3: usize,
    idle_ttl: Duration,
}

impl ConnectionPool {
    pub fn new(
        max_idle_per_key: usize,
        idle_ttl: Duration,
        max_streams_per_h2: usize,
        max_streams_per_h3: usize,
    ) -> Self {
        Self {
            h1_idle: Mutex::new(HashMap::new()),
            h2_shared: Mutex::new(HashMap::new()),
            h3_shared: Mutex::new(HashMap::new()),
            dial_locks: Mutex::new(HashMap::new()),
            h1_chosen: std::sync::Mutex::new(HashSet::new()),
            last_pruned: std::sync::Mutex::new(Instant::now()),
            max_idle_per_key,
            max_streams_per_h2: max_streams_per_h2.max(1),
            max_streams_per_h3: max_streams_per_h3.max(1),
            idle_ttl,
        }
    }

    /// Closes what has been idle for too long, for every host. A lookup only clears the list of its own host, so the
    /// connections to hosts that a scan has moved on from would otherwise stay open for good. Runs at most once in
    /// half the idle time, from the calls that every request makes on its way to a connection.
    async fn prune_if_due(&self) {
        let now = Instant::now();
        {
            let mut last = self.last_pruned.lock().unwrap();
            if now.duration_since(*last) < (self.idle_ttl / 2).max(Duration::from_secs(1)) {
                return;
            }
            *last = now;
        }
        self.prune(now).await;
    }

    /// See [`Self::prune_if_due`]. Gives how many HTTP/1.1 connections, shared connections and dial locks are left.
    pub async fn prune(&self, now: Instant) -> (usize, usize, usize) {
        let fresh = |since: Instant| now.duration_since(since) <= self.idle_ttl;
        let h1 = {
            let mut map = self.h1_idle.lock().await;
            map.retain(|_, list| {
                list.retain_mut(|e| fresh(e.idle_since) && e.stream.is_healthy());
                !list.is_empty()
            });
            map.values().map(Vec::len).sum::<usize>()
        };
        let h2 = {
            let mut map = self.h2_shared.lock().await;
            map.retain(|_, list| {
                list.retain(|e| e.client.is_healthy() && (e.client.in_flight() > 0 || fresh(e.last_used)));
                !list.is_empty()
            });
            map.values().map(Vec::len).sum::<usize>()
        };
        let h3 = {
            let mut map = self.h3_shared.lock().await;
            map.retain(|_, list| {
                list.retain(|e| e.conn.is_healthy() && (e.in_flight.load(Ordering::Relaxed) > 0 || fresh(e.last_used)));
                !list.is_empty()
            });
            map.values().map(Vec::len).sum::<usize>()
        };
        let locks = {
            let mut map = self.dial_locks.lock().await;
            // Nobody else holds a lock that only the map refers to.
            map.retain(|_, lock| Arc::strong_count(lock) > 1);
            map.len()
        };
        (h1, h2 + h3, locks)
    }

    /// Return a per-`PoolKey` lock used to coalesce concurrent cold H2/H3 dials.
    pub async fn dial_lock(&self, key: &PoolKey) -> Arc<Mutex<()>> {
        self.prune_if_due().await;
        let mut map = self.dial_locks.lock().await;
        map.entry(key.clone())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Whether the server of this key last chose HTTP/1.1. Its connections can't be shared, so there is nothing to
    /// wait for, and each request dials for itself.
    pub fn chose_h1(&self, key: &PoolKey) -> bool {
        self.h1_chosen.lock().unwrap().contains(key)
    }

    /// Remembers what the server chose on a new connection.
    pub fn note_choice(&self, key: &PoolKey, h1: bool) {
        let mut chosen = self.h1_chosen.lock().unwrap();
        if h1 {
            // Forgetting them only costs the first requests to each a wait, and a daemon runs for long.
            if chosen.len() >= MOST_H1_CHOSEN {
                chosen.clear();
            }
            chosen.insert(key.clone());
        } else {
            chosen.remove(key);
        }
    }

    /// Check out an idle HTTP/1.1 keep-alive connection.
    pub async fn checkout_h1(&self, key: &PoolKey) -> Option<PooledConn> {
        self.prune_if_due().await;
        let mut map = self.h1_idle.lock().await;
        let list = map.get_mut(key)?;
        let now = Instant::now();
        while let Some(mut entry) = list.pop() {
            if entry.stream.is_healthy() && now.duration_since(entry.idle_since) <= self.idle_ttl {
                return Some(entry);
            }
        }
        None
    }

    /// Check in an idle HTTP/1.1 keep-alive connection.
    pub async fn checkin_h1(&self, key: PoolKey, conn: H1Connection, mut meta: ConnectionMetadata) {
        if conn.is_closed() || self.max_idle_per_key == 0 {
            return;
        }
        self.prune_if_due().await;
        meta.reused = true;
        let mut map = self.h1_idle.lock().await;
        let list = map.entry(key).or_default();
        if list.len() < self.max_idle_per_key {
            list.push(PooledConn {
                stream: PooledStream::H1(conn),
                meta,
                idle_since: Instant::now(),
            });
        }
    }

    /// Acquire a shared HTTP/2 multiplexed client with available stream capacity (`in_flight < max_streams_per_h2`).
    pub async fn acquire_h2(&self, key: &PoolKey) -> Option<(H2MultiplexClient, ConnectionMetadata)> {
        let mut map = self.h2_shared.lock().await;
        let list = map.get_mut(key)?;
        let now = Instant::now();
        list.retain(|e| {
            e.client.is_healthy()
                && (e.client.in_flight() > 0 || now.duration_since(e.last_used) <= self.idle_ttl)
        });
        // Pick the least-loaded healthy H2 connection that still has stream headroom.
        let best = list
            .iter_mut()
            .filter(|e| e.client.in_flight() < self.max_streams_per_h2)
            .min_by_key(|e| e.client.in_flight())?;
        best.last_used = now;
        let mut meta = best.meta.clone();
        meta.reused = true;
        Some((best.client.clone(), meta))
    }

    /// Register a newly dialed HTTP/2 multiplexed client for concurrent sharing.
    pub async fn register_h2(
        &self,
        key: PoolKey,
        client: H2MultiplexClient,
        meta: ConnectionMetadata,
    ) {
        if !client.is_healthy() {
            return;
        }
        let mut map = self.h2_shared.lock().await;
        let list = map.entry(key).or_default();
        list.push(SharedH2Entry {
            client,
            meta,
            last_used: Instant::now(),
        });
    }

    /// Acquire a shared HTTP/3 QUIC connection with available stream capacity.
    pub async fn acquire_h3(
        &self,
        key: &PoolKey,
    ) -> Option<(QuinnH3Connection, ConnectionMetadata, H3StreamGuard)> {
        let mut map = self.h3_shared.lock().await;
        let list = map.get_mut(key)?;
        let now = Instant::now();
        list.retain(|e| {
            e.conn.is_healthy()
                && (e.in_flight.load(Ordering::Relaxed) > 0
                    || now.duration_since(e.last_used) <= self.idle_ttl)
        });
        let best = list
            .iter_mut()
            .filter(|e| e.in_flight.load(Ordering::Relaxed) < self.max_streams_per_h3)
            .min_by_key(|e| e.in_flight.load(Ordering::Relaxed))?;
        best.last_used = now;
        best.in_flight.fetch_add(1, Ordering::Relaxed);
        let guard = H3StreamGuard {
            in_flight: best.in_flight.clone(),
        };
        let mut meta = best.meta.clone();
        meta.reused = true;
        Some((best.conn.clone(), meta, guard))
    }

    /// Register a newly dialed HTTP/3 QUIC connection for concurrent sharing (accounting for 1 initial in-flight stream).
    pub async fn register_h3(
        &self,
        key: PoolKey,
        conn: QuinnH3Connection,
        meta: ConnectionMetadata,
    ) -> H3StreamGuard {
        self.prune_if_due().await;
        let in_flight = Arc::new(AtomicUsize::new(1));
        if conn.is_healthy() {
            let mut map = self.h3_shared.lock().await;
            let list = map.entry(key).or_default();
            list.push(SharedH3Entry {
                conn,
                meta,
                in_flight: in_flight.clone(),
                last_used: Instant::now(),
            });
        }
        H3StreamGuard { in_flight }
    }

    pub fn new_connection_id() -> ConnectionId {
        ConnectionId::new()
    }
}
