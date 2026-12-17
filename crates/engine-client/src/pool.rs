use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use engine_core::{ConnectionId, ConnectionMetadata, ProxyConfig, Scheme, Target, TlsProfile};
use engine_h1::H1Connection;
use tokio::sync::Mutex;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub resolve_override: Option<SocketAddr>,
    pub sni_override: Option<String>,
    pub proxy_key: Option<String>,
    pub tls_key: Option<String>,
}

impl PoolKey {
    pub fn from_target(
        target: &Target,
        proxy: Option<&ProxyConfig>,
        tls: Option<&TlsProfile>,
    ) -> Self {
        let proxy_key = proxy.map(|p| format!("{p:?}"));
        let tls_key = tls.map(|t| {
            format!(
                "{}:{}:{:?}:{:?}",
                t.danger_accept_invalid_certs,
                t.extra_root_certs_pem.len(),
                t.alpn_protocols,
                t.impersonate_preset
            )
        });
        Self {
            scheme: target.scheme,
            host: target.host.clone(),
            port: target.port,
            resolve_override: target.resolve_override,
            sni_override: target.sni_override.clone(),
            proxy_key,
            tls_key,
        }
    }
}

pub struct PooledH1 {
    pub conn: H1Connection,
    pub meta: ConnectionMetadata,
    pub idle_since: Instant,
}

pub struct ConnectionPool {
    inner: Mutex<HashMap<PoolKey, Vec<PooledH1>>>,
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

    pub async fn checkout(&self, key: &PoolKey) -> Option<PooledH1> {
        let mut map = self.inner.lock().await;
        let list = map.get_mut(key)?;
        let now = Instant::now();
        while let Some(entry) = list.pop() {
            if !entry.conn.is_closed() && now.duration_since(entry.idle_since) <= self.idle_ttl {
                return Some(entry);
            }
        }
        None
    }

    pub async fn checkin(&self, key: PoolKey, conn: H1Connection, mut meta: ConnectionMetadata) {
        if conn.is_closed() || self.max_idle_per_key == 0 {
            return;
        }
        meta.reused = true;
        let mut map = self.inner.lock().await;
        let list = map.entry(key).or_default();
        if list.len() < self.max_idle_per_key {
            list.push(PooledH1 {
                conn,
                meta,
                idle_since: Instant::now(),
            });
        }
    }

    pub fn new_connection_id() -> ConnectionId {
        ConnectionId::new()
    }
}
