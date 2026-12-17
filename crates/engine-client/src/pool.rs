use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use engine_core::{
    ConnectionId, ConnectionMetadata, Http2Profile, Http3Profile, ProtocolPreference, ProxyConfig,
    Scheme, Target, TlsProfile,
};
use engine_h1::H1Connection;
use engine_h2::H2Connection;
use engine_h3::QuinnH3Connection;
use tokio::sync::Mutex;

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
        let tls_key = tls.map(|t| {
            format!(
                "{}:{}:{:?}:{:?}:{:?}",
                t.danger_accept_invalid_certs,
                t.extra_root_certs_pem.len(),
                t.alpn_protocols,
                t.impersonate_preset,
                t.fingerprint
            )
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
    H2(H2Connection),
    H3(QuinnH3Connection),
}

impl PooledStream {
    pub fn is_healthy(&self) -> bool {
        match self {
            PooledStream::H1(c) => !c.is_closed(),
            PooledStream::H2(c) => c.is_healthy(),
            PooledStream::H3(c) => c.is_healthy(),
        }
    }
}

pub struct PooledConn {
    pub stream: PooledStream,
    pub meta: ConnectionMetadata,
    pub idle_since: Instant,
}

pub struct ConnectionPool {
    inner: Mutex<HashMap<PoolKey, Vec<PooledConn>>>,
    max_idle_per_key: usize,
    idle_ttl: Duration,
}

impl ConnectionPool {
    pub fn new(max_idle_per_key: usize, idle_ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            max_idle_per_key,
            idle_ttl,
        }
    }

    pub async fn checkout(&self, key: &PoolKey) -> Option<PooledConn> {
        let mut map = self.inner.lock().await;
        let list = map.get_mut(key)?;
        let now = Instant::now();
        while let Some(entry) = list.pop() {
            if entry.stream.is_healthy() && now.duration_since(entry.idle_since) <= self.idle_ttl {
                return Some(entry);
            }
        }
        None
    }

    pub async fn checkin(&self, key: PoolKey, stream: PooledStream, mut meta: ConnectionMetadata) {
        if !stream.is_healthy() || self.max_idle_per_key == 0 {
            return;
        }
        meta.reused = true;
        let mut map = self.inner.lock().await;
        let list = map.entry(key).or_default();
        if list.len() < self.max_idle_per_key {
            list.push(PooledConn {
                stream,
                meta,
                idle_since: Instant::now(),
            });
        }
    }

    pub fn new_connection_id() -> ConnectionId {
        ConnectionId::new()
    }
}
