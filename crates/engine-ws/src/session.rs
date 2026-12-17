//! Stateful WebSocket session consuming `engine-h1`'s `UpgradedStream` with nanosecond timing,
//! raw frame manipulation, fragmented message reassembly, and synchronized multi-frame bursts.

use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use chrono::{DateTime, Utc};
use engine_core::EngineError;
use engine_transport::{mono_now_ns, InstrumentedStream, UpgradedStream};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::frame::{encode_ws_frame, opcode, try_decode_ws_frame, WsFrame};
use crate::handshake::{WsConnectOptions, WsHandshakeInfo};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsDirection {
    Send,
    Recv,
}

/// Timestamped WebSocket frame record suitable for telemetry, sinks, and control-plane streaming.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WsFrameRecord {
    pub sequence: u64,
    pub direction: WsDirection,
    pub frame: WsFrame,
    pub timestamp_utc: DateTime<Utc>,
    pub mono_ns: u64,
    pub wire_bytes: usize,
}

/// Reassembled WebSocket message (may span multiple fragmented frames).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsMessage {
    pub opcode: u8,
    #[serde(with = "crate::frame::serde_ws_bytes")]
    pub payload: Bytes,
    pub frame_count: usize,
    pub first_mono_ns: u64,
    pub last_mono_ns: u64,
}

impl WsMessage {
    pub fn text_lossy(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.payload)
    }
}

/// Stateful WebSocket session constructed from an HTTP `101 Switching Protocols` handoff.
#[async_trait]
pub trait WsSession: Send {
    fn handshake(&self) -> &WsHandshakeInfo;

    async fn send_frame(&mut self, frame: WsFrame) -> Result<WsFrameRecord, EngineError>;

    async fn send_text(&mut self, text: &str) -> Result<WsFrameRecord, EngineError> {
        self.send_frame(WsFrame::text(text)).await
    }

    async fn send_binary(&mut self, data: Bytes) -> Result<WsFrameRecord, EngineError> {
        self.send_frame(WsFrame::binary(data)).await
    }

    /// Synchronized multi-frame burst: serializes all frames into one contiguous buffer and
    /// flushes in a single socket write (optionally bracketed by Linux `TCP_CORK` + `TCP_NODELAY`).
    async fn send_burst(
        &mut self,
        frames: &[WsFrame],
        use_tcp_cork: bool,
    ) -> Result<Vec<WsFrameRecord>, EngineError>;

    /// Read the next single RFC 6455 frame (returns `Ok(None)` on clean EOF).
    async fn recv_frame(&mut self, timeout: Duration) -> Result<Option<WsFrameRecord>, EngineError>;

    /// Read and reassemble a complete message across `CONTINUATION` frames.
    async fn recv_message(&mut self, timeout: Duration) -> Result<Option<WsMessage>, EngineError>;

    /// Send a RFC 6455 `CLOSE` frame with status code & reason.
    async fn close(&mut self, code: u16, reason: &str) -> Result<(), EngineError>;

    /// Low-level raw wire escape hatch for writing arbitrary bytes directly on the upgraded socket.
    async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), EngineError>;
}

/// Default `WsSession` implementation backed by `engine_transport::InstrumentedStream`.
pub struct RawWsSession {
    stream: InstrumentedStream,
    read_buf: BytesMut,
    handshake: WsHandshakeInfo,
    opts: WsConnectOptions,
    seq: u64,
    closed: bool,
}

impl RawWsSession {
    pub fn from_upgraded(
        upgraded: UpgradedStream,
        handshake: WsHandshakeInfo,
        opts: WsConnectOptions,
    ) -> Self {
        let mut read_buf = BytesMut::with_capacity(upgraded.leftover.len().max(4096));
        if !upgraded.leftover.is_empty() {
            read_buf.extend_from_slice(&upgraded.leftover);
        }
        Self {
            stream: upgraded.stream,
            read_buf,
            handshake,
            opts,
            seq: 0,
            closed: false,
        }
    }

    fn next_seq(&mut self) -> u64 {
        let s = self.seq;
        self.seq += 1;
        s
    }

    async fn read_next_raw_frame(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<(WsFrame, usize)>, EngineError> {
        let fut = async {
            loop {
                if let Some(decoded) =
                    try_decode_ws_frame(&mut self.read_buf, self.opts.max_frame_bytes)?
                {
                    return Ok(Some(decoded));
                }
                let mut tmp = [0u8; 8192];
                let n = self
                    .stream
                    .read(&mut tmp)
                    .await
                    .map_err(|e| EngineError::Transport(format!("WebSocket read failed: {e}")))?;
                if n == 0 {
                    self.closed = true;
                    return Ok(None);
                }
                self.read_buf.extend_from_slice(&tmp[..n]);
            }
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "ws_recv",
                detail: "WebSocket frame receive timed out".into(),
            })?
    }
}

#[async_trait]
impl WsSession for RawWsSession {
    fn handshake(&self) -> &WsHandshakeInfo {
        &self.handshake
    }

    async fn send_frame(&mut self, frame: WsFrame) -> Result<WsFrameRecord, EngineError> {
        let mut wire = BytesMut::with_capacity(frame.payload.len() + 14);
        let wire_bytes = encode_ws_frame(&frame, &mut wire);
        self.stream
            .write_all(&wire)
            .await
            .map_err(|e| EngineError::Transport(format!("WebSocket write failed: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| EngineError::Transport(format!("WebSocket flush failed: {e}")))?;
        let mono_ns = mono_now_ns();
        let timestamp_utc = Utc::now();
        let seq = self.next_seq();
        Ok(WsFrameRecord {
            sequence: seq,
            direction: WsDirection::Send,
            frame,
            timestamp_utc,
            mono_ns,
            wire_bytes,
        })
    }

    async fn send_burst(
        &mut self,
        frames: &[WsFrame],
        use_tcp_cork: bool,
    ) -> Result<Vec<WsFrameRecord>, EngineError> {
        if frames.is_empty() {
            return Ok(Vec::new());
        }

        let mut bundle = BytesMut::new();
        let mut sizes = Vec::with_capacity(frames.len());
        for frame in frames {
            let n = encode_ws_frame(frame, &mut bundle);
            sizes.push(n);
        }

        if use_tcp_cork {
            let _ = self.stream.set_cork(true);
        }
        let _ = self.stream.set_nodelay(true);
        let write_res = self.stream.write_all(&bundle).await;
        let flush_res = self.stream.flush().await;
        if use_tcp_cork {
            let _ = self.stream.set_cork(false);
        }
        write_res.map_err(|e| EngineError::Transport(format!("WebSocket burst write failed: {e}")))?;
        flush_res.map_err(|e| EngineError::Transport(format!("WebSocket burst flush failed: {e}")))?;

        let mono_ns = mono_now_ns();
        let timestamp_utc = Utc::now();
        let mut records = Vec::with_capacity(frames.len());
        for (frame, wire_bytes) in frames.iter().zip(sizes) {
            let seq = self.next_seq();
            records.push(WsFrameRecord {
                sequence: seq,
                direction: WsDirection::Send,
                frame: frame.clone(),
                timestamp_utc,
                mono_ns,
                wire_bytes,
            });
        }
        Ok(records)
    }

    async fn recv_frame(&mut self, timeout: Duration) -> Result<Option<WsFrameRecord>, EngineError> {
        let Some((frame, wire_bytes)) = self.read_next_raw_frame(timeout).await? else {
            return Ok(None);
        };
        let mono_ns = mono_now_ns();
        let timestamp_utc = Utc::now();
        if self.opts.auto_pong && frame.opcode == opcode::PING {
            let _ = self.send_frame(WsFrame::pong(frame.payload.clone())).await;
        }
        let seq = self.next_seq();
        Ok(Some(WsFrameRecord {
            sequence: seq,
            direction: WsDirection::Recv,
            frame,
            timestamp_utc,
            mono_ns,
            wire_bytes,
        }))
    }

    async fn recv_message(&mut self, timeout: Duration) -> Result<Option<WsMessage>, EngineError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut msg_opcode: Option<u8> = None;
        let mut payload = BytesMut::new();
        let mut frame_count = 0usize;
        let mut first_mono_ns = 0u64;

        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(EngineError::Timeout {
                    stage: "ws_recv_message",
                    detail: "timed out waiting for complete WebSocket message".into(),
                });
            }
            let Some(rec) = self.recv_frame(remaining).await? else {
                return Ok(None);
            };
            let f = rec.frame;
            if frame_count == 0 {
                first_mono_ns = rec.mono_ns;
            }

            // Control frames (CLOSE / PING / PONG) may be interleaved inside fragmented messages.
            if f.opcode >= 0x8 {
                if msg_opcode.is_none() {
                    return Ok(Some(WsMessage {
                        opcode: f.opcode,
                        payload: f.payload,
                        frame_count: 1,
                        first_mono_ns: rec.mono_ns,
                        last_mono_ns: rec.mono_ns,
                    }));
                }
                continue;
            }

            if msg_opcode.is_none() {
                msg_opcode = Some(f.opcode);
            }
            payload.extend_from_slice(&f.payload);
            frame_count += 1;

            if f.fin {
                return Ok(Some(WsMessage {
                    opcode: msg_opcode.unwrap_or(opcode::BINARY),
                    payload: payload.freeze(),
                    frame_count,
                    first_mono_ns,
                    last_mono_ns: rec.mono_ns,
                }));
            }
        }
    }

    async fn close(&mut self, code: u16, reason: &str) -> Result<(), EngineError> {
        if !self.closed {
            let _ = self.send_frame(WsFrame::close(code, reason)).await;
            let _ = self.stream.shutdown().await;
            self.closed = true;
        }
        Ok(())
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), EngineError> {
        self.stream
            .write_all(bytes)
            .await
            .map_err(|e| EngineError::Transport(format!("WebSocket raw write failed: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| EngineError::Transport(format!("WebSocket raw flush failed: {e}")))
    }
}
