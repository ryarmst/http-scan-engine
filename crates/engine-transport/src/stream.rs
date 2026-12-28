use std::io;
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use engine_core::{EngineError, WireResponse};
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::clock::mono_now_ns;

/// Underlying socket transport that preserves direct access to TCP socket options
/// (`TCP_NODELAY`, `TCP_CORK`) even when wrapped in TLS.
pub enum TransportStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    #[cfg(feature = "tls-boring")]
    BoringTls(Box<tokio_boring::SslStream<TcpStream>>),
}

impl TransportStream {
    pub fn tcp_ref(&self) -> &TcpStream {
        match self {
            TransportStream::Plain(s) => s,
            TransportStream::Tls(s) => s.get_ref().0,
            #[cfg(feature = "tls-boring")]
            TransportStream::BoringTls(s) => s.get_ref(),
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.tcp_ref().local_addr().ok()
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.tcp_ref().peer_addr().ok()
    }

    pub fn set_nodelay(&self, enabled: bool) -> Result<(), EngineError> {
        self.tcp_ref()
            .set_nodelay(enabled)
            .map_err(|e| EngineError::Transport(format!("set_nodelay({enabled}) failed: {e}")))
    }

    /// Whether an idle connection is still open and has nothing to read. Doesn't wait.
    fn is_quiet(&mut self) -> bool {
        // Ask the socket itself, because tokio may not have seen its latest events yet.
        let empty = |s: &Self| {
            let peeked = SockRef::from(s.tcp_ref()).peek(&mut [MaybeUninit::uninit()]);
            matches!(peeked, Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        };
        if matches!(self, TransportStream::Plain(_)) {
            return empty(self);
        }
        // TLS messages that carry no data, such as session tickets, are normal at any time. Reading
        // consumes them, and only finishes if there is data or the server has closed.
        let mut byte = [0u8; 1];
        let mut cx = Context::from_waker(Waker::noop());
        let read = Pin::new(&mut *self).poll_read(&mut cx, &mut ReadBuf::new(&mut byte));
        read.is_pending() && empty(self)
    }

    #[cfg(target_os = "linux")]
    pub fn set_cork(&self, enabled: bool) -> Result<(), EngineError> {
        use std::os::fd::AsRawFd;
        let fd = self.tcp_ref().as_raw_fd();
        let val: libc::c_int = if enabled { 1 } else { 0 };
        // SAFETY: valid TCP socket fd and properly sized c_int pointer for TCP_CORK.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_CORK,
                (&val as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(EngineError::Transport(format!(
                "setsockopt(TCP_CORK, {enabled}) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn set_cork(&self, _enabled: bool) -> Result<(), EngineError> {
        Ok(())
    }
}

impl AsyncRead for TransportStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            TransportStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            TransportStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "tls-boring")]
            TransportStream::BoringTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TransportStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            TransportStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            TransportStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            #[cfg(feature = "tls-boring")]
            TransportStream::BoringTls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            TransportStream::Plain(s) => Pin::new(s).poll_flush(cx),
            TransportStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(feature = "tls-boring")]
            TransportStream::BoringTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            TransportStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            TransportStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "tls-boring")]
            TransportStream::BoringTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Snapshot of monotonic I/O timestamps captured for a single HTTP exchange.
#[derive(Clone, Copy, Debug, Default)]
pub struct ExchangeIoMetrics {
    pub write_started_mono_ns: Option<u64>,
    pub last_byte_sent_mono_ns: Option<u64>,
    pub first_byte_recv_mono_ns: Option<u64>,
    pub bytes_written: u64,
    pub bytes_read: u64,
}

/// Wraps a `TransportStream` to record nanosecond write/read milestones per exchange.
pub struct InstrumentedStream {
    inner: TransportStream,
    io_metrics: ExchangeIoMetrics,
}

impl InstrumentedStream {
    pub fn new(inner: TransportStream) -> Self {
        Self {
            inner,
            io_metrics: ExchangeIoMetrics::default(),
        }
    }

    pub fn reset_exchange_metrics(&mut self) {
        self.io_metrics = ExchangeIoMetrics::default();
    }

    pub fn io_metrics(&self) -> ExchangeIoMetrics {
        self.io_metrics
    }

    /// Whether an idle connection is still open and has nothing to read. Doesn't wait.
    pub fn is_quiet(&mut self) -> bool {
        self.inner.is_quiet()
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }

    pub fn set_nodelay(&self, enabled: bool) -> Result<(), EngineError> {
        self.inner.set_nodelay(enabled)
    }

    pub fn set_cork(&self, enabled: bool) -> Result<(), EngineError> {
        self.inner.set_cork(enabled)
    }

    pub fn into_inner(self) -> TransportStream {
        self.inner
    }
}

impl AsyncRead for InstrumentedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let n = buf.filled().len() - before;
            if n > 0 {
                if self.io_metrics.first_byte_recv_mono_ns.is_none() {
                    self.io_metrics.first_byte_recv_mono_ns = Some(mono_now_ns());
                }
                self.io_metrics.bytes_read += n as u64;
            }
        }
        poll
    }
}

impl AsyncWrite for InstrumentedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.io_metrics.write_started_mono_ns.is_none() && !buf.is_empty() {
            self.io_metrics.write_started_mono_ns = Some(mono_now_ns());
        }
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.io_metrics.bytes_written += *n as u64;
                self.io_metrics.last_byte_sent_mono_ns = Some(mono_now_ns());
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        if let Poll::Ready(Ok(())) = &poll {
            if self.io_metrics.bytes_written > 0 {
                self.io_metrics.last_byte_sent_mono_ns = Some(mono_now_ns());
            }
        }
        poll
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Result of an HTTP `101 Switching Protocols` handoff for future `engine-ws` or `h2c`.
pub struct UpgradedStream {
    pub stream: InstrumentedStream,
    /// Any bytes already read past the 101 response header terminator.
    pub leftover: Bytes,
    pub response: WireResponse,
}
