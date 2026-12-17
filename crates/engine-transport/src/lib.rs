//! Low-level TCP/UDP sockets, DNS override, pluggable TLS, proxy tunneling, and timing instrumentation.

#[cfg(feature = "tls-boring")]
pub mod boring_tls;
pub mod clock;
pub mod proxy;
pub mod stream;
pub mod tcp;
pub mod tls;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use engine_core::{
    ConnectOptions, EngineError, Protocol, ProtocolPreference, Scheme, Target, TlsMetadata,
    TlsProfile,
};

#[cfg(feature = "tls-boring")]
pub use boring_tls::BoringTlsConnector;
pub use clock::mono_now_ns;
pub use stream::{ExchangeIoMetrics, InstrumentedStream, TransportStream, UpgradedStream};
pub use tcp::resolve_host_cached;
pub use tls::{
    build_rustls_client_config, cached_rustls_client_config, parse_client_hello, ParsedClientHello,
    RustlsConnector, TlsConnector,
};

pub struct ConnectedTransport {
    pub stream: InstrumentedStream,
    pub protocol: Protocol,
    pub local_addr: Option<SocketAddr>,
    pub remote_addr: Option<SocketAddr>,
    pub tls: Option<TlsMetadata>,
    pub dns_duration: Option<Duration>,
    pub tcp_connect_duration: Duration,
    pub tls_handshake_duration: Option<Duration>,
}

/// High-level transport dialer composing TCP, optional Proxy tunnel, and pluggable TLS.
#[derive(Clone)]
pub struct TransportConnector {
    tls: Arc<dyn TlsConnector>,
}

impl Default for TransportConnector {
    fn default() -> Self {
        Self::new(Arc::new(RustlsConnector::new()))
    }
}

impl TransportConnector {
    pub fn new(tls: Arc<dyn TlsConnector>) -> Self {
        Self { tls }
    }

    pub async fn connect(
        &self,
        target: &Target,
        opts: &ConnectOptions,
        alpn_override: Option<&[Vec<u8>]>,
    ) -> Result<ConnectedTransport, EngineError> {
        if target.protocol == ProtocolPreference::Http3Only {
            return Err(EngineError::UnsupportedProtocol(
                "http/3 not yet implemented (scheduled for Milestone 5)".into(),
            ));
        }

        let tcp_out = if let Some(proxy) = &opts.proxy {
            proxy::connect_via_proxy(proxy, target, &opts.socket_opts, &opts.timeouts).await?
        } else {
            tcp::connect_tcp_target(target, &opts.socket_opts, &opts.timeouts).await?
        };

        let remote_addr = Some(tcp_out.remote_addr);
        let local_addr = tcp_out.stream.local_addr().ok();

        match target.scheme {
            Scheme::Http => Ok(ConnectedTransport {
                stream: InstrumentedStream::new(TransportStream::Plain(tcp_out.stream)),
                protocol: match target.protocol {
                    ProtocolPreference::Http2PriorKnowledge | ProtocolPreference::Http2Only => {
                        Protocol::Http2
                    }
                    _ => Protocol::Http1_1,
                },
                local_addr,
                remote_addr,
                tls: None,
                dns_duration: tcp_out.dns_duration,
                tcp_connect_duration: tcp_out.tcp_connect_duration,
                tls_handshake_duration: None,
            }),
            Scheme::Https => {
                let default_alpn: Vec<Vec<u8>> = match target.protocol {
                    ProtocolPreference::Http1Only => vec![b"http/1.1".to_vec()],
                    ProtocolPreference::Http2Only | ProtocolPreference::Http2PriorKnowledge => {
                        vec![b"h2".to_vec()]
                    }
                    ProtocolPreference::Auto => {
                        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                    }
                    ProtocolPreference::Http3Only => unreachable!(),
                };
                let alpn = alpn_override.unwrap_or(&default_alpn);
                let profile = opts.tls_profile.clone().unwrap_or_default();

                let (tls_stream, tls_meta, tls_dur) = self
                    .tls
                    .connect(
                        tcp_out.stream,
                        target.effective_sni(),
                        alpn,
                        &profile,
                        opts.timeouts.tls_handshake,
                    )
                    .await?;

                let negotiated = match tls_meta.alpn.as_deref() {
                    Some("h2") => Protocol::Http2,
                    _ => {
                        if target.protocol == ProtocolPreference::Http2Only {
                            return Err(EngineError::UnsupportedProtocol(format!(
                                "server did not negotiate HTTP/2 via ALPN (negotiated={:?})",
                                tls_meta.alpn
                            )));
                        }
                        Protocol::Http1_1
                    }
                };

                Ok(ConnectedTransport {
                    stream: InstrumentedStream::new(tls_stream),
                    protocol: negotiated,
                    local_addr,
                    remote_addr,
                    tls: Some(tls_meta),
                    dns_duration: tcp_out.dns_duration,
                    tcp_connect_duration: tcp_out.tcp_connect_duration,
                    tls_handshake_duration: Some(tls_dur),
                })
            }
        }
    }
}

/// Convenience helper for creating a `TlsProfile` trusting custom PEM roots.
pub fn tls_profile_with_root_pem(pem: Vec<u8>) -> TlsProfile {
    TlsProfile {
        extra_root_certs_pem: vec![pem],
        ..TlsProfile::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn tls_handshake_captures_sni_alpn_and_timings() {
        let cert = rcgen::generate_simple_self_signed(vec!["custom-sni.test".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let cert_pem = cert.cert.pem().into_bytes();
        let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            let sni = tls.get_ref().1.server_name().map(str::to_string);
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(b"pong").await.unwrap();
            tls.flush().await.unwrap();
            sni
        });

        let target = Target::https("ignored-host.test", addr.port())
            .with_resolve_override(addr)
            .with_sni_override("custom-sni.test");
        let opts = ConnectOptions {
            tls_profile: Some(tls_profile_with_root_pem(cert_pem)),
            ..ConnectOptions::default()
        };

        let connector = TransportConnector::default();
        let mut conn = connector.connect(&target, &opts, None).await.unwrap();

        assert_eq!(conn.protocol, Protocol::Http1_1);
        assert!(conn.tls_handshake_duration.is_some());
        let tls_meta = conn.tls.as_ref().unwrap();
        assert_eq!(tls_meta.sni.as_deref(), Some("custom-sni.test"));
        assert_eq!(tls_meta.alpn.as_deref(), Some("http/1.1"));
        assert_eq!(tls_meta.peer_cert_sha256.len(), 1);

        conn.stream.write_all(b"ping").await.unwrap();
        conn.stream.flush().await.unwrap();
        let mut resp = [0u8; 4];
        conn.stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        let io = conn.stream.io_metrics();
        assert_eq!(io.bytes_written, 4);
        assert_eq!(io.bytes_read, 4);
        assert!(io.write_started_mono_ns.is_some());
        assert!(io.last_byte_sent_mono_ns.is_some());
        assert!(io.first_byte_recv_mono_ns.is_some());

        let seen_sni = srv.await.unwrap();
        assert_eq!(seen_sni.as_deref(), Some("custom-sni.test"));
    }

    #[tokio::test]
    async fn browser_tls_presets_emit_distinct_client_hello_wire_fingerprints() {
        async fn capture_client_hello(profile: TlsProfile) -> ParsedClientHello {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let cap = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                parse_client_hello(&buf[..n]).expect("valid TLS ClientHello")
            });

            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let connector = RustlsConnector::new();
            let _ = connector
                .connect(
                    stream,
                    "fp.local.test",
                    &[b"h2".to_vec(), b"http/1.1".to_vec()],
                    &profile,
                    Duration::from_secs(2),
                )
                .await;

            cap.await.unwrap()
        }

        let chrome = capture_client_hello(TlsProfile::chrome()).await;
        let firefox = capture_client_hello(TlsProfile::firefox()).await;
        let safari = capture_client_hello(TlsProfile::safari()).await;

        assert_eq!(chrome.sni.as_deref(), Some("fp.local.test"));
        assert_eq!(chrome.alpn, vec!["h2", "http/1.1"]);

        // Chrome: TLS_AES_128_GCM_SHA256 (0x1301) -> TLS_AES_256_GCM_SHA384 (0x1302) -> ChaCha20 (0x1303)
        assert_eq!(&chrome.cipher_suites[..3], &[0x1301, 0x1302, 0x1303]);
        // Firefox: TLS_AES_128_GCM_SHA256 (0x1301) -> ChaCha20 (0x1303) -> TLS_AES_256_GCM_SHA384 (0x1302)
        assert_eq!(&firefox.cipher_suites[..3], &[0x1301, 0x1303, 0x1302]);
        // Safari: TLS_AES_256_GCM_SHA384 (0x1302) -> ChaCha20 (0x1303) -> TLS_AES_128_GCM_SHA256 (0x1301)
        assert_eq!(&safari.cipher_suites[..3], &[0x1302, 0x1303, 0x1301]);
        assert_ne!(chrome.cipher_suites, firefox.cipher_suites);
        assert_ne!(chrome.cipher_suites, safari.cipher_suites);

        // Verify supported groups start with X25519 (0x001d), P256 (0x0017), P384 (0x0018).
        assert_eq!(&chrome.supported_groups[..3], &[0x001d, 0x0017, 0x0018]);
    }
}
