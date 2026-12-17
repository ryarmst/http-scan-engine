use std::net::SocketAddr;
use std::time::{Duration, Instant};

use engine_core::{EngineError, SocketOptions, Target, TimeoutConfig};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{lookup_host, TcpStream};

pub struct TcpConnectOutput {
    pub stream: TcpStream,
    pub remote_addr: SocketAddr,
    pub dns_duration: Option<Duration>,
    pub tcp_connect_duration: Duration,
}

/// Resolve and connect a TCP socket with explicit `socket2` tuning.
pub async fn connect_tcp_target(
    target: &Target,
    socket_opts: &SocketOptions,
    timeouts: &TimeoutConfig,
) -> Result<TcpConnectOutput, EngineError> {
    if let Some(pinned) = target.resolve_override {
        let start = Instant::now();
        let stream = connect_addr(pinned, socket_opts, timeouts.connect).await?;
        return Ok(TcpConnectOutput {
            stream,
            remote_addr: pinned,
            dns_duration: None,
            tcp_connect_duration: start.elapsed(),
        });
    }

    connect_tcp_host_port(&target.host, target.port, socket_opts, timeouts).await
}

pub async fn connect_tcp_host_port(
    host: &str,
    port: u16,
    socket_opts: &SocketOptions,
    timeouts: &TimeoutConfig,
) -> Result<TcpConnectOutput, EngineError> {
    let (addrs, dns_duration) = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        (vec![SocketAddr::new(ip, port)], None)
    } else {
        let dns_start = Instant::now();
        let resolved = tokio::time::timeout(timeouts.connect, lookup_host((host, port)))
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "dns",
                detail: format!("DNS lookup timed out for {host}:{port}"),
            })?
            .map_err(|e| EngineError::Transport(format!("DNS lookup failed for {host}:{port}: {e}")))?;
        let addrs: Vec<SocketAddr> = resolved.collect();
        if addrs.is_empty() {
            return Err(EngineError::Transport(format!(
                "DNS lookup returned no addresses for {host}:{port}"
            )));
        }
        (addrs, Some(dns_start.elapsed()))
    };

    let mut last_err = None;
    for addr in addrs {
        let connect_start = Instant::now();
        match connect_addr(addr, socket_opts, timeouts.connect).await {
            Ok(stream) => {
                return Ok(TcpConnectOutput {
                    stream,
                    remote_addr: addr,
                    dns_duration,
                    tcp_connect_duration: connect_start.elapsed(),
                });
            }
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| EngineError::Transport("TCP connect failed".into())))
}

async fn connect_addr(
    addr: SocketAddr,
    opts: &SocketOptions,
    timeout: Duration,
) -> Result<TcpStream, EngineError> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };

    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| EngineError::Transport(format!("socket create failed: {e}")))?;

    socket
        .set_nonblocking(true)
        .map_err(|e| EngineError::Transport(format!("set_nonblocking failed: {e}")))?;
    socket
        .set_nodelay(opts.tcp_nodelay)
        .map_err(|e| EngineError::Transport(format!("set_nodelay failed: {e}")))?;

    if let Some(sz) = opts.send_buffer_size {
        let _ = socket.set_send_buffer_size(sz);
    }
    if let Some(sz) = opts.recv_buffer_size {
        let _ = socket.set_recv_buffer_size(sz);
    }
    if let Some(ka) = opts.keepalive {
        let keepalive = TcpKeepalive::new().with_time(ka);
        let _ = socket.set_tcp_keepalive(&keepalive);
    }
    if let Some(bind_addr) = opts.local_bind_addr {
        socket
            .bind(&bind_addr.into())
            .map_err(|e| EngineError::Transport(format!("bind({bind_addr}) failed: {e}")))?;
    }

    match socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => {
            return Err(EngineError::Transport(format!("connect({addr}) failed: {e}")));
        }
    }

    let std_stream: std::net::TcpStream = socket.into();
    let tcp = TcpStream::from_std(std_stream)
        .map_err(|e| EngineError::Transport(format!("tokio TcpStream conversion failed: {e}")))?;

    tokio::time::timeout(timeout, tcp.writable())
        .await
        .map_err(|_| EngineError::Timeout {
            stage: "tcp_connect",
            detail: format!("TCP connect to {addr} timed out"),
        })?
        .map_err(|e| EngineError::Transport(format!("TCP connect wait failed for {addr}: {e}")))?;

    if let Some(err) = tcp
        .take_error()
        .map_err(|e| EngineError::Transport(format!("take_error failed: {e}")))?
    {
        return Err(EngineError::Transport(format!(
            "TCP connect to {addr} failed: {err}"
        )));
    }

    Ok(tcp)
}
