use base64::Engine as _;
use engine_core::{EngineError, ProxyConfig, SocketOptions, Target, TimeoutConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::tcp::{connect_tcp_host_port, TcpConnectOutput};

/// Establish a TCP tunnel through an HTTP CONNECT or SOCKS5 proxy.
pub async fn connect_via_proxy(
    proxy: &ProxyConfig,
    target: &Target,
    socket_opts: &SocketOptions,
    timeouts: &TimeoutConfig,
) -> Result<TcpConnectOutput, EngineError> {
    match proxy {
        ProxyConfig::HttpConnect {
            host,
            port,
            username,
            password,
        } => {
            let mut out = connect_tcp_host_port(host, *port, socket_opts, timeouts).await?;
            let dest_host = target
                .resolve_override
                .map(|a| a.ip().to_string())
                .unwrap_or_else(|| target.host.clone());
            let mut req = format!(
                "CONNECT {dest_host}:{} HTTP/1.1\r\nHost: {dest_host}:{}\r\n",
                target.port, target.port
            );
            if let Some(u) = username {
                let creds = format!("{u}:{}", password.as_deref().unwrap_or(""));
                let b64 = base64::engine::general_purpose::STANDARD.encode(creds);
                req.push_str(&format!("Proxy-Authorization: Basic {b64}\r\n"));
            }
            req.push_str("\r\n");

            tokio::time::timeout(timeouts.connect, out.stream.write_all(req.as_bytes()))
                .await
                .map_err(|_| EngineError::Timeout {
                    stage: "proxy_connect",
                    detail: "timed out writing HTTP CONNECT".into(),
                })?
                .map_err(|e| EngineError::Proxy(format!("proxy write failed: {e}")))?;

            let mut buf = Vec::with_capacity(512);
            let mut byte = [0u8; 1];
            loop {
                let n = tokio::time::timeout(timeouts.connect, out.stream.read(&mut byte))
                    .await
                    .map_err(|_| EngineError::Timeout {
                        stage: "proxy_connect",
                        detail: "timed out reading HTTP CONNECT response".into(),
                    })?
                    .map_err(|e| EngineError::Proxy(format!("proxy read failed: {e}")))?;
                if n == 0 {
                    return Err(EngineError::Proxy(
                        "proxy closed connection before CONNECT response completed".into(),
                    ));
                }
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
                if buf.len() > 16 * 1024 {
                    return Err(EngineError::Proxy(
                        "HTTP CONNECT response header exceeded 16 KiB".into(),
                    ));
                }
            }

            let status_line = std::str::from_utf8(&buf)
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("");
            if !status_line.contains(" 200") {
                return Err(EngineError::Proxy(format!(
                    "HTTP CONNECT rejected: {status_line}"
                )));
            }
            Ok(out)
        }
        ProxyConfig::Socks5 {
            host,
            port,
            username,
            password,
        } => {
            let mut out = connect_tcp_host_port(host, *port, socket_opts, timeouts).await?;
            let use_auth = username.is_some();
            let greeting: Vec<u8> = if use_auth {
                vec![0x05, 0x02, 0x00, 0x02]
            } else {
                vec![0x05, 0x01, 0x00]
            };
            out.stream
                .write_all(&greeting)
                .await
                .map_err(|e| EngineError::Proxy(format!("SOCKS5 greeting write failed: {e}")))?;

            let mut choice = [0u8; 2];
            out.stream
                .read_exact(&mut choice)
                .await
                .map_err(|e| EngineError::Proxy(format!("SOCKS5 greeting read failed: {e}")))?;
            if choice[0] != 0x05 {
                return Err(EngineError::Proxy(format!(
                    "unexpected SOCKS version: {}",
                    choice[0]
                )));
            }
            match choice[1] {
                0x00 => {}
                0x02 => {
                    let u = username.as_deref().unwrap_or("").as_bytes();
                    let p = password.as_deref().unwrap_or("").as_bytes();
                    if u.len() > 255 || p.len() > 255 {
                        return Err(EngineError::Proxy("SOCKS5 credentials exceed 255 bytes".into()));
                    }
                    let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                    auth.push(0x01);
                    auth.push(u.len() as u8);
                    auth.extend_from_slice(u);
                    auth.push(p.len() as u8);
                    auth.extend_from_slice(p);
                    out.stream
                        .write_all(&auth)
                        .await
                        .map_err(|e| EngineError::Proxy(format!("SOCKS5 auth write failed: {e}")))?;
                    let mut auth_resp = [0u8; 2];
                    out.stream
                        .read_exact(&mut auth_resp)
                        .await
                        .map_err(|e| EngineError::Proxy(format!("SOCKS5 auth read failed: {e}")))?;
                    if auth_resp[1] != 0x00 {
                        return Err(EngineError::Proxy("SOCKS5 authentication failed".into()));
                    }
                }
                other => {
                    return Err(EngineError::Proxy(format!(
                        "SOCKS5 unsupported auth method: {other:#x}"
                    )));
                }
            }

            let mut req = vec![0x05, 0x01, 0x00];
            if let Some(addr) = target.resolve_override {
                match addr.ip() {
                    std::net::IpAddr::V4(v4) => {
                        req.push(0x01);
                        req.extend_from_slice(&v4.octets());
                    }
                    std::net::IpAddr::V6(v6) => {
                        req.push(0x04);
                        req.extend_from_slice(&v6.octets());
                    }
                }
            } else {
                let host_bytes = target.host.as_bytes();
                if host_bytes.len() > 255 {
                    return Err(EngineError::Proxy("SOCKS5 target hostname > 255 bytes".into()));
                }
                req.push(0x03);
                req.push(host_bytes.len() as u8);
                req.extend_from_slice(host_bytes);
            }
            req.extend_from_slice(&target.port.to_be_bytes());
            out.stream
                .write_all(&req)
                .await
                .map_err(|e| EngineError::Proxy(format!("SOCKS5 connect write failed: {e}")))?;

            let mut hdr = [0u8; 4];
            out.stream
                .read_exact(&mut hdr)
                .await
                .map_err(|e| EngineError::Proxy(format!("SOCKS5 connect read failed: {e}")))?;
            if hdr[1] != 0x00 {
                return Err(EngineError::Proxy(format!(
                    "SOCKS5 connect rejected with code {:#x}",
                    hdr[1]
                )));
            }
            let tail_len = match hdr[3] {
                0x01 => 4 + 2,
                0x04 => 16 + 2,
                0x03 => {
                    let mut len = [0u8; 1];
                    out.stream.read_exact(&mut len).await.map_err(|e| {
                        EngineError::Proxy(format!("SOCKS5 bind domain len read failed: {e}"))
                    })?;
                    (len[0] as usize) + 2
                }
                other => {
                    return Err(EngineError::Proxy(format!(
                        "SOCKS5 invalid address type {other:#x}"
                    )));
                }
            };
            let mut discard = vec![0u8; tail_len];
            out.stream
                .read_exact(&mut discard)
                .await
                .map_err(|e| EngineError::Proxy(format!("SOCKS5 bind tail read failed: {e}")))?;

            Ok(out)
        }
    }
}
