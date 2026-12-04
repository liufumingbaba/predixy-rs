use std::collections::VecDeque;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::{Mutex, RwLock};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc::UnboundedSender;

use crate::config::model::CommonPoolConf;
use crate::error::ProxyError;
use crate::observability::logger::OpsLogger;
use crate::observability::metrics::ProxyMetrics;
use crate::protocol::resp::{RespCodec, RespValue, RespVersion};

use super::node::{normalize_addr, ServerRole};

/// Default maximum idle connections cached per logical Redis database per backend node.
pub const DEFAULT_MAX_IDLE_PER_DB: usize = 64;

/// Default TCP connect timeout applied when `ServerTimeout` is configured as `0`.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout used by background DB 0 recovery and `INFO server` probes when `ServerTimeout == 0`.
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Channel sender used to deliver out-of-band RESP3 `>` Push frames.
pub type PushSender = UnboundedSender<RespValue>;

/// Lifecycle state of a backend Redis connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnState {
    Idle,
    InTransaction,
    PubSub,
    Blocked,
    Closed,
}

/// Version and runtime metadata parsed from a backend `INFO server` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendServerInfo {
    pub redis_version: String,
    pub redis_mode: String,
    pub os: String,
    pub arch_bits: String,
}

impl BackendServerInfo {
    /// Parses `INFO server` text output into `BackendServerInfo`.
    pub fn parse_from_info_str(info: &str) -> Option<Self> {
        let mut redis_version = String::new();
        let mut redis_mode = String::new();
        let mut os = String::new();
        let mut arch_bits = String::new();

        for raw_line in info.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "redis_version" => redis_version = val.to_string(),
                "redis_mode" => redis_mode = val.to_string(),
                "os" => os = val.to_string(),
                "arch_bits" => arch_bits = val.to_string(),
                _ => {}
            }
        }

        if redis_version.is_empty() {
            return None;
        }

        Some(Self {
            redis_version,
            redis_mode,
            os,
            arch_bits,
        })
    }
}

struct ConnLifecycleGuard {
    node: Weak<ServerNodePool>,
    counted_active: AtomicBool,
    counted_pending: AtomicBool,
}

impl ConnLifecycleGuard {
    fn detached() -> Arc<Self> {
        Arc::new(Self {
            node: Weak::new(),
            counted_active: AtomicBool::new(false),
            counted_pending: AtomicBool::new(false),
        })
    }

    fn attached(node: Weak<ServerNodePool>) -> Arc<Self> {
        if let Some(n) = node.upgrade() {
            n.active_connections.fetch_add(1, Ordering::Relaxed);
            n.total_connects.fetch_add(1, Ordering::Relaxed);
        }
        Arc::new(Self {
            node,
            counted_active: AtomicBool::new(true),
            counted_pending: AtomicBool::new(false),
        })
    }

    fn mark_pending(&self) {
        if !self.counted_pending.swap(true, Ordering::AcqRel) {
            if let Some(n) = self.node.upgrade() {
                n.pending_requests.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn clear_pending(&self) {
        if self.counted_pending.swap(false, Ordering::AcqRel) {
            if let Some(n) = self.node.upgrade() {
                dec_atomic_usize(&n.pending_requests);
            }
        }
    }
}

impl Drop for ConnLifecycleGuard {
    fn drop(&mut self) {
        if let Some(n) = self.node.upgrade() {
            if self.counted_pending.swap(false, Ordering::AcqRel) {
                dec_atomic_usize(&n.pending_requests);
            }
            if self.counted_active.swap(false, Ordering::AcqRel) {
                dec_atomic_usize(&n.active_connections);
            }
        }
    }
}

fn dec_atomic_usize(atom: &AtomicUsize) {
    let _ = atom.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |curr| {
        Some(curr.saturating_sub(1))
    });
}

/// Resets an `AtomicBool` flag when dropped so async cancellation cannot leak a probing lock.
struct BoolResetGuard<'a>(&'a AtomicBool);

impl Drop for BoolResetGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Encodes raw Redis command arguments into a RESP array directly into `dst`.
pub fn encode_command_args(args: &[Bytes], dst: &mut BytesMut) {
    dst.put_u8(b'*');
    let mut len_buf = itoa::Buffer::new();
    dst.extend_from_slice(len_buf.format(args.len()).as_bytes());
    dst.extend_from_slice(b"\r\n");

    for arg in args {
        dst.put_u8(b'$');
        let mut arg_buf = itoa::Buffer::new();
        dst.extend_from_slice(arg_buf.format(arg.len()).as_bytes());
        dst.extend_from_slice(b"\r\n");
        dst.extend_from_slice(arg);
        dst.extend_from_slice(b"\r\n");
    }
}

async fn write_all_generic<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    data: &[u8],
    addr: &str,
    io_timeout: Duration,
    node: &Weak<ServerNodePool>,
    metrics: Option<&Arc<ProxyMetrics>>,
) -> Result<(), ProxyError> {
    let write_res = if io_timeout.is_zero() {
        writer.write_all(data).await
    } else {
        match tokio::time::timeout(io_timeout, writer.write_all(data)).await {
            Ok(res) => res,
            Err(_) => {
                return Err(ProxyError::Timeout(format!(
                    "向后端节点 {} 写入数据超时",
                    addr
                )));
            }
        }
    };

    write_res?;

    let bytes_len = data.len() as u64;
    if let Some(n) = node.upgrade() {
        n.send_bytes.fetch_add(bytes_len, Ordering::Relaxed);
    }
    if let Some(m) = metrics {
        m.add_send_server_bytes(bytes_len);
    }
    Ok(())
}

async fn read_frame_generic<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    read_buf: &mut BytesMut,
    codec: &RespCodec,
    addr: &str,
    io_timeout: Option<Duration>,
    node: &Weak<ServerNodePool>,
    metrics: Option<&Arc<ProxyMetrics>>,
) -> Result<Option<RespValue>, ProxyError> {
    if let Some(frame) = codec.decode_resp(read_buf)? {
        return Ok(Some(frame));
    }

    let deadline = io_timeout
        .filter(|d| !d.is_zero())
        .map(|d| tokio::time::Instant::now() + d);

    loop {
        let read_res = match deadline {
            Some(dl) => {
                let now = tokio::time::Instant::now();
                if now >= dl {
                    return Err(ProxyError::Timeout(format!(
                        "等待后端节点 {} 响应超时",
                        addr
                    )));
                }
                match tokio::time::timeout_at(dl, reader.read_buf(read_buf)).await {
                    Ok(res) => res,
                    Err(_) => {
                        return Err(ProxyError::Timeout(format!(
                            "等待后端节点 {} 响应超时",
                            addr
                        )));
                    }
                }
            }
            None => reader.read_buf(read_buf).await,
        };

        let n = read_res?;
        if n == 0 {
            if read_buf.is_empty() {
                return Ok(None);
            }
            return Err(ProxyError::BackendClosed(format!(
                "后端节点 {} 在响应帧未完成时断开连接",
                addr
            )));
        }

        let bytes_len = n as u64;
        if let Some(node_ref) = node.upgrade() {
            node_ref.recv_bytes.fetch_add(bytes_len, Ordering::Relaxed);
        }
        if let Some(m) = metrics {
            m.add_recv_server_bytes(bytes_len);
        }

        if let Some(frame) = codec.decode_resp(read_buf)? {
            return Ok(Some(frame));
        }
    }
}

/// A single asynchronous TCP connection to a backend Redis or Sentinel instance.
pub struct BackendConn {
    addr: String,
    db: usize,
    state: ConnState,
    requested_resp: RespVersion,
    negotiated_resp: RespVersion,
    readonly_mode: bool,
    stream: TcpStream,
    read_buf: BytesMut,
    codec: RespCodec,
    push_tx: Option<PushSender>,
    created_at: Instant,
    last_used_at: Instant,
    metrics: Option<Arc<ProxyMetrics>>,
    lifecycle: Arc<ConnLifecycleGuard>,
}

impl BackendConn {
    /// Connects to `addr`, configures TCP nodelay/keepalive, authenticates, negotiates RESP3,
    /// optionally enters Cluster `READONLY` mode, and selects `db`.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_and_init(
        addr: &str,
        db: usize,
        password: Option<&str>,
        target_resp: RespVersion,
        connect_timeout: Duration,
        io_timeout: Duration,
        keepalive_secs: u64,
        readonly_mode: bool,
        push_tx: Option<PushSender>,
    ) -> Result<Self, ProxyError> {
        let connect_addr = normalize_addr(addr);
        let stream = if connect_timeout.is_zero() {
            TcpStream::connect(&connect_addr).await?
        } else {
            match tokio::time::timeout(connect_timeout, TcpStream::connect(&connect_addr)).await {
                Ok(res) => res?,
                Err(_) => {
                    return Err(ProxyError::Timeout(format!(
                        "连接后端节点 {} 超时",
                        connect_addr
                    )));
                }
            }
        };

        stream.set_nodelay(true)?;
        if keepalive_secs > 0 {
            let sock_ref = SockRef::from(&stream);
            let ka = TcpKeepalive::new().with_time(Duration::from_secs(keepalive_secs));
            if let Err(err) = sock_ref.set_tcp_keepalive(&ka) {
                tracing::debug!(addr = %connect_addr, error = %err, "设置 TCP keepalive 失败");
            }
        }

        let now = Instant::now();
        let mut conn = Self {
            addr: connect_addr,
            db,
            state: ConnState::Idle,
            requested_resp: target_resp,
            negotiated_resp: RespVersion::Resp2,
            readonly_mode,
            stream,
            read_buf: BytesMut::with_capacity(8192),
            codec: RespCodec::new(),
            push_tx,
            created_at: now,
            last_used_at: now,
            metrics: None,
            lifecycle: ConnLifecycleGuard::detached(),
        };

        if let Some(pwd) = password.filter(|p| !p.is_empty()) {
            let auth_args = [
                Bytes::from_static(b"AUTH"),
                Bytes::copy_from_slice(pwd.as_bytes()),
            ];
            let reply = conn.send_request(&auth_args, io_timeout).await?;
            Self::expect_ok_reply(&conn.addr, "AUTH", reply, |msg| {
                ProxyError::Auth(format!("后端节点 {} AUTH 失败: {}", conn.addr, msg))
            })?;
        }

        if target_resp == RespVersion::Resp3 {
            let hello_args = [Bytes::from_static(b"HELLO"), Bytes::from_static(b"3")];
            let reply = conn.send_request(&hello_args, io_timeout).await?;
            match reply.into_inner() {
                RespValue::Map(_) | RespValue::Array(_) => {
                    conn.negotiated_resp = RespVersion::Resp3;
                }
                _ => {
                    conn.negotiated_resp = RespVersion::Resp2;
                }
            }
        }

        if readonly_mode {
            let ro_args = [Bytes::from_static(b"READONLY")];
            let reply = conn.send_request(&ro_args, io_timeout).await?;
            Self::expect_ok_reply(&conn.addr, "READONLY", reply, |msg| {
                ProxyError::Protocol(format!("后端节点 {} READONLY 失败: {}", conn.addr, msg))
            })?;
        }

        if db != 0 {
            let select_args = [
                Bytes::from_static(b"SELECT"),
                Bytes::from(db.to_string()),
            ];
            let reply = conn.send_request(&select_args, io_timeout).await?;
            Self::expect_ok_reply(&conn.addr, "SELECT", reply, |msg| {
                if msg.to_ascii_lowercase().contains("index") {
                    ProxyError::InvalidDb(db as i64)
                } else {
                    ProxyError::Protocol(format!(
                        "后端节点 {} SELECT {} 失败: {}",
                        conn.addr, db, msg
                    ))
                }
            })?;
        }

        Ok(conn)
    }

    fn expect_ok_reply<F>(
        addr: &str,
        cmd: &str,
        reply: RespValue,
        on_err: F,
    ) -> Result<(), ProxyError>
    where
        F: FnOnce(String) -> ProxyError,
    {
        match reply.into_inner() {
            RespValue::SimpleString(s) if s.eq_ignore_ascii_case(b"OK") => Ok(()),
            RespValue::SimpleError(e) | RespValue::BlobError(e) => {
                Err(on_err(String::from_utf8_lossy(&e).into_owned()))
            }
            other => Err(on_err(format!(
                "后端 {} 执行 {} 返回非预期响应: {:?}",
                addr, cmd, other
            ))),
        }
    }

    /// Attaches a node pool lifecycle observer and shared proxy metrics to this connection.
    fn attach_pool_observer(
        &mut self,
        node: Weak<ServerNodePool>,
        metrics: Arc<ProxyMetrics>,
    ) {
        self.lifecycle = ConnLifecycleGuard::attached(node);
        self.metrics = Some(metrics);
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    pub fn db(&self) -> usize {
        self.db
    }

    pub fn state(&self) -> ConnState {
        self.state
    }

    pub fn set_state(&mut self, state: ConnState) {
        self.state = state;
    }

    pub fn requested_resp(&self) -> RespVersion {
        self.requested_resp
    }

    pub fn negotiated_resp(&self) -> RespVersion {
        self.negotiated_resp
    }

    pub fn is_readonly_mode(&self) -> bool {
        self.readonly_mode
    }

    pub fn created_at(&self) -> Instant {
        self.created_at
    }

    pub fn last_used_at(&self) -> Instant {
        self.last_used_at
    }

    pub fn set_push_tx(&mut self, push_tx: Option<PushSender>) {
        self.push_tx = push_tx;
    }

    pub fn read_buf_empty(&self) -> bool {
        self.read_buf.is_empty()
    }

    pub fn is_healthy(&self) -> bool {
        self.state == ConnState::Idle && self.read_buf.is_empty()
    }

    /// Writes raw command arguments as a RESP array to the backend TCP stream.
    pub async fn write_command(
        &mut self,
        args: &[Bytes],
        io_timeout: Duration,
    ) -> Result<(), ProxyError> {
        let estimated = args.iter().map(|a| a.len() + 16).sum::<usize>() + 16;
        let mut buf = BytesMut::with_capacity(estimated);
        encode_command_args(args, &mut buf);
        if let Err(e) = write_all_generic(
            &mut self.stream,
            &buf,
            &self.addr,
            io_timeout,
            &self.lifecycle.node,
            self.metrics.as_ref(),
        )
        .await
        {
            self.state = ConnState::Closed;
            return Err(e);
        }
        self.record_req_count(1);
        self.last_used_at = Instant::now();
        Ok(())
    }

    /// Alias for `write_command` used by `PubSub` tasks alongside `read_next_frame`.
    pub async fn send_raw_args(
        &mut self,
        args: &[Bytes],
        io_timeout: Duration,
    ) -> Result<(), ProxyError> {
        self.write_command(args, io_timeout).await
    }

    /// Encodes and writes an arbitrary `RespValue` frame to the backend TCP stream.
    pub async fn send_value(
        &mut self,
        val: &RespValue,
        io_timeout: Duration,
    ) -> Result<(), ProxyError> {
        let mut buf = BytesMut::with_capacity(128);
        self.codec.encode(val, self.negotiated_resp, &mut buf);
        if let Err(e) = write_all_generic(
            &mut self.stream,
            &buf,
            &self.addr,
            io_timeout,
            &self.lifecycle.node,
            self.metrics.as_ref(),
        )
        .await
        {
            self.state = ConnState::Closed;
            return Err(e);
        }
        self.record_req_count(1);
        self.last_used_at = Instant::now();
        Ok(())
    }

    /// Reads one raw RESP2/RESP3 frame from the backend without skipping `Push` frames.
    pub async fn read_frame(
        &mut self,
        io_timeout: Option<Duration>,
    ) -> Result<Option<RespValue>, ProxyError> {
        match read_frame_generic(
            &mut self.stream,
            &mut self.read_buf,
            &self.codec,
            &self.addr,
            io_timeout,
            &self.lifecycle.node,
            self.metrics.as_ref(),
        )
        .await
        {
            Ok(Some(frame)) => {
                self.last_used_at = Instant::now();
                Ok(Some(frame))
            }
            Ok(None) => {
                self.state = ConnState::Closed;
                Ok(None)
            }
            Err(e) => {
                self.state = ConnState::Closed;
                Err(e)
            }
        }
    }

    /// Cancel-safe frame reader intended for dedicated `PubSub` listener loops.
    pub async fn read_next_frame(
        &mut self,
        io_timeout: Option<Duration>,
    ) -> Result<Option<RespValue>, ProxyError> {
        self.read_frame(io_timeout).await
    }

    /// Reads the next command reply while intercepting any out-of-band RESP3 `Push` frames.
    pub async fn read_reply_skip_push(
        &mut self,
        io_timeout: Duration,
    ) -> Result<RespValue, ProxyError> {
        let deadline = (!io_timeout.is_zero()).then(|| tokio::time::Instant::now() + io_timeout);
        loop {
            let remaining = match deadline {
                Some(dl) => {
                    let now = tokio::time::Instant::now();
                    if now >= dl {
                        self.state = ConnState::Closed;
                        return Err(ProxyError::Timeout(format!(
                            "等待后端节点 {} 响应超时",
                            self.addr
                        )));
                    }
                    Some(dl - now)
                }
                None => None,
            };

            match self.read_frame(remaining).await? {
                Some(frame) => {
                    if frame.is_push() && self.state != ConnState::PubSub {
                        if let Some(tx) = &self.push_tx {
                            let _ = tx.send(frame);
                        }
                        continue;
                    }
                    self.record_resp_count(1);
                    return Ok(frame);
                }
                None => {
                    self.state = ConnState::Closed;
                    return Err(ProxyError::BackendClosed(format!(
                        "后端节点 {} 关闭了连接",
                        self.addr
                    )));
                }
            }
        }
    }

    /// Sends a command and awaits the corresponding non-Push reply.
    pub async fn send_request(
        &mut self,
        args: &[Bytes],
        io_timeout: Duration,
    ) -> Result<RespValue, ProxyError> {
        self.write_command(args, io_timeout).await?;
        self.read_reply_skip_push(io_timeout).await
    }

    /// Pipelines `ASKING` followed by `args` for Redis Cluster `ASK` redirections.
    pub async fn send_asking_and_request(
        &mut self,
        args: &[Bytes],
        io_timeout: Duration,
    ) -> Result<RespValue, ProxyError> {
        let estimated = args.iter().map(|a| a.len() + 16).sum::<usize>() + 48;
        let mut buf = BytesMut::with_capacity(estimated);
        encode_command_args(&[Bytes::from_static(b"ASKING")], &mut buf);
        encode_command_args(args, &mut buf);

        if let Err(e) = write_all_generic(
            &mut self.stream,
            &buf,
            &self.addr,
            io_timeout,
            &self.lifecycle.node,
            self.metrics.as_ref(),
        )
        .await
        {
            self.state = ConnState::Closed;
            return Err(e);
        }
        self.record_req_count(2);
        self.last_used_at = Instant::now();

        let ask_reply = self.read_reply_skip_push(io_timeout).await?;
        let main_reply = self.read_reply_skip_push(io_timeout).await?;
        if ask_reply.is_error() {
            return Ok(ask_reply);
        }
        Ok(main_reply)
    }

    /// Executes `INFO server` and extracts version/mode/OS metadata if permitted by the backend.
    pub async fn probe_server_info(&mut self, io_timeout: Duration) -> Option<BackendServerInfo> {
        let args = [Bytes::from_static(b"INFO"), Bytes::from_static(b"server")];
        let reply = self.send_request(&args, io_timeout).await.ok()?;
        if reply.is_error() {
            return None;
        }
        let text = reply.as_str()?;
        BackendServerInfo::parse_from_info_str(text)
    }

    /// Splits this connection into independent read and write halves for `tokio::select!` Pub/Sub loops.
    pub fn into_split(self) -> (BackendReadHalf, BackendWriteHalf) {
        let (read_half, write_half) = self.stream.into_split();
        let read = BackendReadHalf {
            addr: self.addr.clone(),
            read_half,
            read_buf: self.read_buf,
            codec: self.codec,
            metrics: self.metrics.clone(),
            lifecycle: Arc::clone(&self.lifecycle),
        };
        let write = BackendWriteHalf {
            addr: self.addr,
            write_half,
            negotiated_resp: self.negotiated_resp,
            codec: RespCodec::new(),
            metrics: self.metrics,
            lifecycle: self.lifecycle,
        };
        (read, write)
    }

    fn record_req_count(&self, delta: u64) {
        if let Some(n) = self.lifecycle.node.upgrade() {
            n.total_requests.fetch_add(delta, Ordering::Relaxed);
        }
    }

    fn record_resp_count(&self, delta: u64) {
        if let Some(n) = self.lifecycle.node.upgrade() {
            n.total_responses.fetch_add(delta, Ordering::Relaxed);
        }
    }

    /// Checks whether a pooled idle TCP stream is still alive without blocking.
    fn is_idle_socket_alive(&mut self) -> bool {
        if self.state != ConnState::Idle || !self.read_buf.is_empty() {
            return false;
        }
        let mut probe = [0u8; 256];
        loop {
            match self.stream.try_read(&mut probe) {
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => return true,
                Ok(0) => {
                    self.state = ConnState::Closed;
                    return false;
                }
                Ok(n) => {
                    self.read_buf.extend_from_slice(&probe[..n]);
                    loop {
                        match self.codec.decode_resp(&mut self.read_buf) {
                            Ok(Some(frame)) if frame.is_push() => {
                                if let Some(tx) = &self.push_tx {
                                    let _ = tx.send(frame);
                                }
                            }
                            Ok(Some(_)) | Err(_) => {
                                self.state = ConnState::Closed;
                                return false;
                            }
                            Ok(None) => {
                                if !self.read_buf.is_empty() {
                                    self.state = ConnState::Closed;
                                    return false;
                                }
                                break;
                            }
                        }
                    }
                }
                Err(_) => {
                    self.state = ConnState::Closed;
                    return false;
                }
            }
        }
    }
}

/// Read half returned by [`BackendConn::into_split`] for cancel-safe `tokio::select!` loops.
pub struct BackendReadHalf {
    addr: String,
    read_half: OwnedReadHalf,
    read_buf: BytesMut,
    codec: RespCodec,
    metrics: Option<Arc<ProxyMetrics>>,
    lifecycle: Arc<ConnLifecycleGuard>,
}

impl BackendReadHalf {
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// Cancel-safe read of the next RESP2/RESP3 frame (returns `Ok(None)` on clean EOF).
    pub async fn read_next_frame(
        &mut self,
        io_timeout: Option<Duration>,
    ) -> Result<Option<RespValue>, ProxyError> {
        let frame = read_frame_generic(
            &mut self.read_half,
            &mut self.read_buf,
            &self.codec,
            &self.addr,
            io_timeout,
            &self.lifecycle.node,
            self.metrics.as_ref(),
        )
        .await?;
        if frame.is_some() {
            if let Some(n) = self.lifecycle.node.upgrade() {
                n.total_responses.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(frame)
    }
}

/// Write half returned by [`BackendConn::into_split`] for concurrent `PubSub` upstream commands.
pub struct BackendWriteHalf {
    addr: String,
    write_half: OwnedWriteHalf,
    negotiated_resp: RespVersion,
    codec: RespCodec,
    metrics: Option<Arc<ProxyMetrics>>,
    lifecycle: Arc<ConnLifecycleGuard>,
}

impl BackendWriteHalf {
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// Sends raw Redis command arguments over the write half.
    pub async fn send_raw_args(
        &mut self,
        args: &[Bytes],
        io_timeout: Duration,
    ) -> Result<(), ProxyError> {
        let estimated = args.iter().map(|a| a.len() + 16).sum::<usize>() + 16;
        let mut buf = BytesMut::with_capacity(estimated);
        encode_command_args(args, &mut buf);
        write_all_generic(
            &mut self.write_half,
            &buf,
            &self.addr,
            io_timeout,
            &self.lifecycle.node,
            self.metrics.as_ref(),
        )
        .await?;
        if let Some(n) = self.lifecycle.node.upgrade() {
            n.total_requests.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Encodes and sends an arbitrary `RespValue` over the write half.
    pub async fn send_value(
        &mut self,
        val: &RespValue,
        io_timeout: Duration,
    ) -> Result<(), ProxyError> {
        let mut buf = BytesMut::with_capacity(128);
        self.codec.encode(val, self.negotiated_resp, &mut buf);
        write_all_generic(
            &mut self.write_half,
            &buf,
            &self.addr,
            io_timeout,
            &self.lifecycle.node,
            self.metrics.as_ref(),
        )
        .await?;
        if let Some(n) = self.lifecycle.node.upgrade() {
            n.total_requests.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// Per-backend connection pool with 16-DB separation, failure circuit breaking,
/// and independent DB 0 recovery probing.
pub struct ServerNodePool {
    self_weak: Weak<ServerNodePool>,
    pub addr: String,
    pub group: String,
    pub dc: String,
    password: Option<String>,
    pub role: RwLock<ServerRole>,
    db_pools: Vec<Mutex<VecDeque<BackendConn>>>,
    db_num: usize,
    max_idle_per_db: usize,
    connect_timeout: Duration,
    io_timeout: Duration,
    keepalive_secs: u64,
    pub failed: AtomicBool,
    failed_since: Mutex<Option<Instant>>,
    pub consecutive_failures: AtomicUsize,
    pub failure_limit: usize,
    pub retry_timeout: Duration,
    last_probe_at: Mutex<Option<Instant>>,
    pub pending_requests: AtomicUsize,
    pub active_connections: AtomicUsize,
    pub total_connects: AtomicU64,
    pub total_requests: AtomicU64,
    pub total_responses: AtomicU64,
    pub send_bytes: AtomicU64,
    pub recv_bytes: AtomicU64,
    pub server_info: RwLock<Option<BackendServerInfo>>,
    startup_unhealthy: AtomicBool,
    startup_probe_error: RwLock<Option<String>>,
    probing_info: AtomicBool,
    probing_recovery: AtomicBool,
    metrics: Arc<ProxyMetrics>,
}

impl std::fmt::Debug for ServerNodePool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerNodePool")
            .field("addr", &self.addr)
            .field("group", &self.group)
            .field("dc", &self.dc)
            .field("role", &self.role())
            .field("failed", &self.is_failed())
            .finish()
    }
}

impl ServerNodePool {
    /// Creates a new `Arc<ServerNodePool>` from explicit parameters.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        addr: String,
        group: String,
        dc: String,
        password: Option<String>,
        role: ServerRole,
        db_num: usize,
        connect_timeout: Duration,
        io_timeout: Duration,
        keepalive_secs: u64,
        failure_limit: usize,
        retry_timeout: Duration,
        metrics: Arc<ProxyMetrics>,
    ) -> Arc<Self> {
        let normalized = normalize_addr(&addr);
        let dbs = db_num.max(1);
        let mut db_pools = Vec::with_capacity(dbs);
        for _ in 0..dbs {
            db_pools.push(Mutex::new(VecDeque::new()));
        }

        Arc::new_cyclic(|weak| Self {
            self_weak: weak.clone(),
            addr: normalized,
            group,
            dc,
            password,
            role: RwLock::new(role),
            db_pools,
            db_num: dbs,
            max_idle_per_db: DEFAULT_MAX_IDLE_PER_DB,
            connect_timeout,
            io_timeout,
            keepalive_secs,
            failed: AtomicBool::new(false),
            failed_since: Mutex::new(None),
            consecutive_failures: AtomicUsize::new(0),
            failure_limit: failure_limit.max(1),
            retry_timeout,
            last_probe_at: Mutex::new(None),
            pending_requests: AtomicUsize::new(0),
            active_connections: AtomicUsize::new(0),
            total_connects: AtomicU64::new(0),
            total_requests: AtomicU64::new(0),
            total_responses: AtomicU64::new(0),
            send_bytes: AtomicU64::new(0),
            recv_bytes: AtomicU64::new(0),
            server_info: RwLock::new(None),
            startup_unhealthy: AtomicBool::new(false),
            startup_probe_error: RwLock::new(None),
            probing_info: AtomicBool::new(false),
            probing_recovery: AtomicBool::new(false),
            metrics,
        })
    }

    /// Creates a `ServerNodePool` inheriting timeouts, DB count, keepalive, and failure thresholds
    /// from `CommonPoolConf`.
    pub fn from_common(
        addr: String,
        group: String,
        dc: String,
        node_password: Option<String>,
        role: ServerRole,
        common: &CommonPoolConf,
        metrics: Arc<ProxyMetrics>,
    ) -> Arc<Self> {
        let password = node_password.or_else(|| common.password.clone());
        let connect_timeout = if common.server_timeout.is_zero() {
            DEFAULT_CONNECT_TIMEOUT
        } else {
            common.server_timeout
        };
        let keepalive_secs = if common.keep_alive.is_zero() {
            0
        } else {
            common.keep_alive.as_secs().max(1)
        };
        Self::new(
            addr,
            group,
            dc,
            password,
            role,
            common.databases as usize,
            connect_timeout,
            common.server_timeout,
            keepalive_secs,
            common.server_failure_limit,
            common.server_retry_timeout,
            metrics,
        )
    }

    pub fn db_num(&self) -> usize {
        self.db_num
    }

    pub fn io_timeout(&self) -> Duration {
        self.io_timeout
    }

    pub fn role(&self) -> ServerRole {
        *self.role.read()
    }

    /// Updates the node's role and clears cached idle connections if Primary<->Replica flipped
    /// (preventing stale `READONLY` state on pooled connections).
    pub fn set_role(&self, new_role: ServerRole) {
        let changed = {
            let mut guard = self.role.write();
            let prev = *guard;
            *guard = new_role;
            prev != new_role
        };
        if changed {
            self.clear_idle_connections();
        }
    }

    pub fn is_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub fn pending_requests(&self) -> usize {
        self.pending_requests.load(Ordering::Relaxed)
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Relaxed)
    }

    /// Returns total currently pooled idle connections across all DB buckets.
    pub fn idle_connections(&self) -> usize {
        self.db_pools.iter().map(|q| q.lock().len()).sum()
    }

    pub fn server_info(&self) -> Option<BackendServerInfo> {
        self.server_info.read().clone()
    }

    pub fn is_startup_unhealthy(&self) -> bool {
        self.startup_unhealthy.load(Ordering::Acquire)
    }

    pub fn startup_probe_error(&self) -> Option<String> {
        self.startup_probe_error.read().clone()
    }

    fn clear_startup_unhealthy(&self) {
        if self.startup_unhealthy.swap(false, Ordering::AcqRel) {
            *self.startup_probe_error.write() = None;
        }
    }

    /// Emits a structured `[后端连接]` Notice or Warn log line and returns whether the backend is healthy.
    pub fn log_startup_connectivity(&self, logger: &OpsLogger) -> bool {
        let role_cn = self.role().label_cn();
        if let Some(err_reason) = self.startup_probe_error() {
            logger.log_backend_connect_warn(&self.group, role_cn, &self.addr, &err_reason);
            false
        } else if self.is_failed() {
            logger.log_backend_connect_warn(&self.group, role_cn, &self.addr, "节点处于故障熔断状态");
            false
        } else if let Some(info) = self.server_info() {
            let mode_desc = if info.redis_mode.is_empty() {
                "standalone"
            } else {
                info.redis_mode.as_str()
            };
            let ver_desc = format!("Redis {} ({})", info.redis_version, mode_desc);
            logger.log_backend_connected(&self.group, role_cn, &self.addr, &ver_desc, &self.dc);
            true
        } else {
            logger.log_backend_connected(
                &self.group,
                role_cn,
                &self.addr,
                "Redis 连通正常 (INFO 受限)",
                &self.dc,
            );
            true
        }
    }

    /// Clears all cached idle connections across every DB bucket.
    pub fn clear_idle_connections(&self) {
        for pool in &self.db_pools {
            let mut guard = pool.lock();
            guard.clear();
        }
    }

    /// Records a backend failure; trips `failed = true` and emits `log_backend_failed` once
    /// `consecutive_failures` reaches `failure_limit`.
    pub fn record_failure(&self, reason: &str, logger: &OpsLogger) {
        let count = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
        if count >= self.failure_limit {
            let was_failed = self.failed.swap(true, Ordering::AcqRel);
            if !was_failed {
                *self.failed_since.lock() = Some(Instant::now());
                self.clear_idle_connections();
                let role_str = self.role().as_str();
                logger.log_backend_failed(&self.addr, role_str, &self.group, reason, count);
            }
        }
    }

    /// Resets `consecutive_failures` back to zero after a successful request.
    pub fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Release);
        if self.startup_unhealthy.load(Ordering::Relaxed) {
            self.clear_startup_unhealthy();
        }
    }

    fn pop_matching_idle(
        &self,
        db: usize,
        target_resp: RespVersion,
        readonly_cluster_slave: bool,
    ) -> Option<BackendConn> {
        loop {
            let maybe_conn = {
                let mut queue = self.db_pools[db].lock();
                let pos = queue.iter().rposition(|c| {
                    c.requested_resp() == target_resp
                        && c.is_readonly_mode() == readonly_cluster_slave
                        && c.is_healthy()
                });
                pos.and_then(|idx| queue.remove(idx))
            };
            let mut conn = maybe_conn?;
            if conn.is_idle_socket_alive() {
                return Some(conn);
            }
        }
    }

    async fn connect_fresh(
        &self,
        db: usize,
        target_resp: RespVersion,
        readonly_cluster_slave: bool,
        push_tx: Option<PushSender>,
    ) -> Result<BackendConn, ProxyError> {
        let mut conn = BackendConn::connect_and_init(
            &self.addr,
            db,
            self.password.as_deref(),
            target_resp,
            self.connect_timeout,
            self.io_timeout,
            self.keepalive_secs,
            readonly_cluster_slave,
            push_tx,
        )
        .await?;

        conn.attach_pool_observer(self.self_weak.clone(), Arc::clone(&self.metrics));
        Ok(conn)
    }

    async fn maybe_probe_server_info(&self, conn: &mut BackendConn) -> Result<(), ProxyError> {
        if self.server_info.read().is_some() {
            return Ok(());
        }
        if self.probing_info.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let _reset_guard = BoolResetGuard(&self.probing_info);
        if self.server_info.read().is_some() {
            return Ok(());
        }

        let probe_timeout = if self.io_timeout.is_zero() {
            DEFAULT_PROBE_TIMEOUT
        } else {
            self.io_timeout
        };
        let info_opt = conn.probe_server_info(probe_timeout).await;
        if let Some(info) = info_opt {
            *self.server_info.write() = Some(info);
        }
        if conn.state() == ConnState::Closed {
            return Err(ProxyError::BackendClosed(format!(
                "后端节点 {} 在采集 INFO server 时断开连接",
                self.addr
            )));
        }
        Ok(())
    }

    /// Checks out a pooled idle connection for `(db, target_resp, readonly_cluster_slave)` or opens
    /// a new one, automatically probing `INFO server` on first connection.
    pub async fn checkout_or_connect(
        &self,
        db: usize,
        target_resp: RespVersion,
        readonly_cluster_slave: bool,
        _logger: &OpsLogger,
    ) -> Result<BackendConn, ProxyError> {
        if db >= self.db_num {
            return Err(ProxyError::InvalidDb(db as i64));
        }

        if let Some(mut conn) = self.pop_matching_idle(db, target_resp, readonly_cluster_slave) {
            conn.lifecycle.mark_pending();
            conn.last_used_at = Instant::now();
            return Ok(conn);
        }

        let mut conn = self
            .connect_fresh(db, target_resp, readonly_cluster_slave, None)
            .await?;
        self.maybe_probe_server_info(&mut conn).await?;
        conn.lifecycle.mark_pending();
        conn.last_used_at = Instant::now();
        Ok(conn)
    }

    /// Checks out or establishes a dedicated connection for `PubSub`, `Transaction`, or `Blocked` commands.
    pub async fn checkout_dedicated(
        &self,
        db: usize,
        target_resp: RespVersion,
        readonly_cluster_slave: bool,
        push_tx: Option<PushSender>,
    ) -> Result<BackendConn, ProxyError> {
        if db >= self.db_num {
            return Err(ProxyError::InvalidDb(db as i64));
        }

        if let Some(mut conn) = self.pop_matching_idle(db, target_resp, readonly_cluster_slave) {
            conn.set_push_tx(push_tx);
            conn.last_used_at = Instant::now();
            return Ok(conn);
        }

        let mut conn = self
            .connect_fresh(db, target_resp, readonly_cluster_slave, push_tx)
            .await?;
        self.maybe_probe_server_info(&mut conn).await?;
        conn.last_used_at = Instant::now();
        Ok(conn)
    }

    /// Returns a healthy `Idle` connection back to its `db_pools[db]` bucket.
    pub fn checkin(&self, mut conn: BackendConn) {
        conn.lifecycle.clear_pending();
        conn.set_push_tx(None);

        if !conn.is_healthy() || self.is_failed() {
            return;
        }
        let db = conn.db();
        if db >= self.db_num {
            return;
        }
        conn.last_used_at = Instant::now();

        let mut queue = self.db_pools[db].lock();
        if queue.len() < self.max_idle_per_db {
            queue.push_back(conn);
        }
    }

    /// Explicitly performs an independent DB 0 `CONNECT -> AUTH -> PING` health check when `is_failed()`.
    ///
    /// Even if business traffic uses `db != 0` (e.g. DB 6), recovery always probes DB 0 so an empty
    /// or recovering Redis instance can transition back to healthy cleanly without business traffic
    /// needing to retry on DB 6 first.
    pub async fn probe_recovery_db0(&self, logger: &OpsLogger) -> bool {
        if !self.is_failed() {
            return false;
        }

        if self
            .probing_recovery
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        struct RecoveryProbeGuard<'a>(&'a AtomicBool);
        impl Drop for RecoveryProbeGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = RecoveryProbeGuard(&self.probing_recovery);

        if !self.retry_timeout.is_zero() {
            let mut last = self.last_probe_at.lock();
            if let Some(prev) = *last {
                if prev.elapsed() < self.retry_timeout {
                    return false;
                }
            }
            *last = Some(Instant::now());
        }

        let probe_timeout = if self.io_timeout.is_zero() {
            DEFAULT_PROBE_TIMEOUT
        } else {
            self.io_timeout
        };
        let connect_timeout = if self.connect_timeout.is_zero() {
            probe_timeout
        } else {
            self.connect_timeout.min(probe_timeout)
        };

        let mut conn = match BackendConn::connect_and_init(
            &self.addr,
            0,
            self.password.as_deref(),
            RespVersion::Resp2,
            connect_timeout,
            probe_timeout,
            self.keepalive_secs,
            false,
            None,
        )
        .await
        {
            Ok(c) => c,
            Err(_) => return false,
        };

        let ping_args = [Bytes::from_static(b"PING")];
        let ping_ok = match conn.send_request(&ping_args, probe_timeout).await {
            Ok(reply) => !reply.is_error(),
            Err(_) => false,
        };
        if !ping_ok {
            return false;
        }

        if let Some(info) = conn.probe_server_info(probe_timeout).await {
            *self.server_info.write() = Some(info);
        }

        self.clear_idle_connections();
        let elapsed_ms = self
            .failed_since
            .lock()
            .take()
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);

        self.consecutive_failures.store(0, Ordering::Release);
        self.failed.store(false, Ordering::Release);
        self.clear_startup_unhealthy();

        let role_str = self.role().as_str();
        logger.log_backend_recovered(&self.addr, role_str, &self.group, elapsed_ms);
        true
    }

    /// Probes `INFO server` (falling back to `PING`) out-of-band on DB 0 during pool initialization
    /// or startup-unhealthy recovery, recording any connection/auth error cleanly.
    pub async fn warm_server_info(&self) {
        if self.server_info.read().is_some() {
            self.clear_startup_unhealthy();
            return;
        }
        let probe_timeout = if self.io_timeout.is_zero() {
            DEFAULT_PROBE_TIMEOUT
        } else {
            self.io_timeout.min(DEFAULT_PROBE_TIMEOUT)
        };
        let connect_timeout = self.connect_timeout.min(probe_timeout);
        match BackendConn::connect_and_init(
            &self.addr,
            0,
            self.password.as_deref(),
            RespVersion::Resp2,
            connect_timeout,
            probe_timeout,
            self.keepalive_secs,
            false,
            None,
        )
        .await
        {
            Ok(mut conn) => {
                if let Some(info) = conn.probe_server_info(probe_timeout).await {
                    *self.server_info.write() = Some(info);
                    self.clear_startup_unhealthy();
                    return;
                }
                let ping_args = [Bytes::from_static(b"PING")];
                match conn.send_request(&ping_args, probe_timeout).await {
                    Ok(reply) if !reply.is_error() => {
                        self.clear_startup_unhealthy();
                    }
                    Ok(reply) => {
                        let msg = reply
                            .as_str()
                            .unwrap_or("PING 返回异常响应")
                            .to_string();
                        *self.startup_probe_error.write() = Some(msg);
                        self.startup_unhealthy.store(true, Ordering::Release);
                    }
                    Err(e) => {
                        *self.startup_probe_error.write() = Some(e.to_string());
                        self.startup_unhealthy.store(true, Ordering::Release);
                    }
                }
            }
            Err(e) => {
                *self.startup_probe_error.write() = Some(e.to_string());
                self.startup_unhealthy.store(true, Ordering::Release);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parse_backend_server_info_extracts_version_and_metadata() {
        let sample = "# Server\r\n\
            redis_version:7.4.11\r\n\
            redis_mode:standalone\r\n\
            os:Linux 6.8.0-45-generic x86_64\r\n\
            arch_bits:64\r\n";
        let info = BackendServerInfo::parse_from_info_str(sample).expect("should parse server info");
        assert_eq!(info.redis_version, "7.4.11");
        assert_eq!(info.redis_mode, "standalone");
        assert_eq!(info.os, "Linux 6.8.0-45-generic x86_64");
        assert_eq!(info.arch_bits, "64");

        assert!(BackendServerInfo::parse_from_info_str("# Server\r\narch_bits:64\r\n").is_none());
    }

    #[tokio::test]
    async fn failure_circuit_breaker_and_db0_recovery_probe_lifecycle() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let codec = RespCodec::new();
            let mut buf = BytesMut::with_capacity(512);
            let mut auth_seen = false;
            let mut select_seen = false;

            loop {
                let n = stream.read_buf(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                while let Some(frame) = codec.decode(&mut buf).unwrap() {
                    let args = frame.extract_command_args().unwrap();
                    let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                    let mut out = BytesMut::new();
                    match cmd.as_str() {
                        "AUTH" => {
                            auth_seen = args.get(1).map(|b| b.as_ref()) == Some(b"secret");
                            let resp = if auth_seen {
                                RespValue::ok()
                            } else {
                                RespValue::error("WRONGPASS invalid password")
                            };
                            resp.encode(RespVersion::Resp2, &mut out);
                        }
                        "SELECT" => {
                            select_seen = true;
                            RespValue::ok().encode(RespVersion::Resp2, &mut out);
                        }
                        "PING" => {
                            RespValue::pong().encode(RespVersion::Resp2, &mut out);
                        }
                        "INFO" => {
                            let payload = "redis_version:7.4.11\r\nredis_mode:standalone\r\nos:Linux\r\narch_bits:64\r\n";
                            RespValue::bulk(payload).encode(RespVersion::Resp2, &mut out);
                        }
                        _ => RespValue::ok().encode(RespVersion::Resp2, &mut out),
                    }
                    stream.write_all(&out).await.unwrap();
                }
            }
            (auth_seen, select_seen)
        });

        let (logger, log_buf) = OpsLogger::new_memory();
        let metrics = Arc::new(ProxyMetrics::default());
        let node = ServerNodePool::new(
            addr.to_string(),
            "shard0".to_string(),
            "bj".to_string(),
            Some("secret".to_string()),
            ServerRole::Master,
            16,
            Duration::from_secs(2),
            Duration::from_secs(2),
            0,
            2,
            Duration::from_millis(10),
            metrics,
        );

        // First failure below limit -> not failed yet
        node.record_failure("timeout 1", &logger);
        assert!(!node.is_failed());
        assert_eq!(node.consecutive_failures.load(Ordering::Relaxed), 1);

        // Record success resets consecutive failures
        node.record_success();
        assert_eq!(node.consecutive_failures.load(Ordering::Relaxed), 0);

        // Two consecutive failures reach limit=2 -> node marked failed
        node.record_failure("timeout 1", &logger);
        node.record_failure("timeout 2", &logger);
        assert!(node.is_failed());
        assert_eq!(node.consecutive_failures.load(Ordering::Relaxed), 2);

        // DB 0 recovery probe connects on DB 0 (never SELECT), AUTH + PING + INFO server
        let recovered = node.probe_recovery_db0(&logger).await;
        assert!(recovered);
        assert!(!node.is_failed());
        assert_eq!(node.consecutive_failures.load(Ordering::Relaxed), 0);
        assert_eq!(
            node.server_info().map(|s| s.redis_version),
            Some("7.4.11".to_string())
        );

        // Calling probe_recovery_db0 while healthy is a no-op
        assert!(!node.probe_recovery_db0(&logger).await);

        let logs = log_buf.lock().clone();
        assert!(logs.iter().any(|l| l.contains("[后端故障]")));
        assert!(logs.iter().any(|l| l.contains("[后端恢复]")));

        let (auth_seen, select_seen) = server_task.await.unwrap();
        assert!(auth_seen);
        assert!(!select_seen, "DB 0 recovery probe must not issue SELECT");
    }

    #[tokio::test]
    async fn resp3_push_frames_are_skipped_and_forwarded_during_commands() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let codec = RespCodec::new();
            let mut buf = BytesMut::with_capacity(512);

            loop {
                let n = stream.read_buf(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                while let Some(frame) = codec.decode(&mut buf).unwrap() {
                    let args = frame.extract_command_args().unwrap();
                    let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                    let mut out = BytesMut::new();
                    match cmd.as_str() {
                        "HELLO" => {
                            let map = RespValue::Map(vec![
                                (RespValue::bulk("server"), RespValue::bulk("redis")),
                                (RespValue::bulk("proto"), RespValue::Integer(3)),
                            ]);
                            map.encode(RespVersion::Resp3, &mut out);
                        }
                        "SELECT" => {
                            RespValue::ok().encode(RespVersion::Resp3, &mut out);
                        }
                        "GET" => {
                            let push = RespValue::Push {
                                kind: Bytes::from_static(b"invalidate"),
                                items: vec![RespValue::Array(vec![RespValue::bulk("k1")])],
                            };
                            push.encode(RespVersion::Resp3, &mut out);
                            RespValue::bulk("val1").encode(RespVersion::Resp3, &mut out);
                        }
                        _ => RespValue::ok().encode(RespVersion::Resp3, &mut out),
                    }
                    stream.write_all(&out).await.unwrap();
                }
            }
        });

        let (push_tx, mut push_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut conn = BackendConn::connect_and_init(
            &addr.to_string(),
            6,
            None,
            RespVersion::Resp3,
            Duration::from_secs(2),
            Duration::from_secs(2),
            0,
            false,
            Some(push_tx),
        )
        .await
        .unwrap();

        assert_eq!(conn.negotiated_resp(), RespVersion::Resp3);
        assert_eq!(conn.db(), 6);

        let reply = conn
            .send_request(
                &[Bytes::from_static(b"GET"), Bytes::from_static(b"k1")],
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(reply, RespValue::bulk("val1"));

        let push = push_rx.try_recv().expect("push frame should be delivered");
        assert!(push.is_push());

        drop(conn);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn multi_db_resp2_resp3_isolation_readonly_and_into_split() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let codec = RespCodec::new();
                    let mut buf = BytesMut::with_capacity(512);
                    let mut current_db = "0".to_string();
                    loop {
                        let Ok(n) = stream.read_buf(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        while let Ok(Some(frame)) = codec.decode(&mut buf) {
                            let args = frame.extract_command_args().unwrap();
                            let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                            let mut out = BytesMut::new();
                            let ver = RespVersion::Resp2;
                            match cmd.as_str() {
                                "HELLO" => {
                                    // Simulate legacy backend rejecting HELLO 3
                                    RespValue::error("ERR unknown command 'HELLO'")
                                        .encode(ver, &mut out);
                                }
                                "SELECT" => {
                                    current_db = String::from_utf8_lossy(&args[1]).into_owned();
                                    RespValue::ok().encode(ver, &mut out);
                                }
                                "READONLY" => {
                                    RespValue::ok().encode(ver, &mut out);
                                }
                                "INFO" => {
                                    RespValue::bulk("redis_version:5.0.14\r\nredis_mode:standalone\r\n")
                                        .encode(ver, &mut out);
                                }
                                "GET" => {
                                    RespValue::bulk(format!("db={}", current_db)).encode(ver, &mut out);
                                }
                                "SUBSCRIBE" => {
                                    RespValue::Array(vec![
                                        RespValue::bulk("subscribe"),
                                        RespValue::bulk("ch1"),
                                        RespValue::Integer(1),
                                    ])
                                    .encode(ver, &mut out);
                                    RespValue::Array(vec![
                                        RespValue::bulk("message"),
                                        RespValue::bulk("ch1"),
                                        RespValue::bulk("hello-pubsub"),
                                    ])
                                    .encode(ver, &mut out);
                                }
                                _ => {
                                    RespValue::ok().encode(ver, &mut out);
                                }
                            }
                            if stream.write_all(&out).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });

        let logger = OpsLogger::stdout_default();
        let metrics = Arc::new(ProxyMetrics::default());
        let node = ServerNodePool::new(
            addr.to_string(),
            "g0".to_string(),
            "".to_string(),
            None,
            ServerRole::StaticSlave,
            16,
            Duration::from_secs(2),
            Duration::from_secs(2),
            0,
            3,
            Duration::from_secs(1),
            metrics,
        );

        // Checkout DB 6 with Resp3 (backend falls back to Resp2 without error)
        let mut c6 = node
            .checkout_or_connect(6, RespVersion::Resp3, true, &logger)
            .await
            .unwrap();
        assert_eq!(c6.negotiated_resp(), RespVersion::Resp2);
        assert!(c6.is_readonly_mode());
        let r6 = c6
            .send_request(&[Bytes::from_static(b"GET"), Bytes::from_static(b"k")], Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(r6, RespValue::bulk("db=6"));
        node.checkin(c6);

        // Checkout DB 3 with Resp2 -> must NOT reuse DB 6 / Resp3 slot
        let mut c3 = node
            .checkout_or_connect(3, RespVersion::Resp2, false, &logger)
            .await
            .unwrap();
        let r3 = c3
            .send_request(&[Bytes::from_static(b"GET"), Bytes::from_static(b"k")], Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(r3, RespValue::bulk("db=3"));
        node.checkin(c3);
        assert_eq!(node.idle_connections(), 2);
        assert_eq!(node.pending_requests(), 0);

        // Dedicated PubSub checkout + into_split
        let mut sub_conn = node
            .checkout_dedicated(0, RespVersion::Resp2, false, None)
            .await
            .unwrap();
        sub_conn.set_state(ConnState::PubSub);
        let (mut reader, mut writer) = sub_conn.into_split();
        writer
            .send_raw_args(
                &[Bytes::from_static(b"SUBSCRIBE"), Bytes::from_static(b"ch1")],
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        let ack = reader.read_next_frame(Some(Duration::from_secs(1))).await.unwrap().unwrap();
        let msg = reader.read_next_frame(Some(Duration::from_secs(1))).await.unwrap().unwrap();
        assert!(matches!(ack, RespValue::Array(_)));
        assert_eq!(
            msg,
            RespValue::Array(vec![
                RespValue::bulk("message"),
                RespValue::bulk("ch1"),
                RespValue::bulk("hello-pubsub"),
            ])
        );

        drop(reader);
        drop(writer);
        srv.abort();
    }

    #[tokio::test]
    async fn warm_server_info_records_startup_error_and_clears_on_success() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unused_addr = listener.local_addr().unwrap();
        drop(listener);

        let (logger, log_buf) = OpsLogger::new_memory();
        let node = ServerNodePool::new(
            unused_addr.to_string(),
            "g0".to_string(),
            String::new(),
            None,
            ServerRole::Master,
            1,
            Duration::from_millis(150),
            Duration::from_millis(150),
            0,
            3,
            Duration::from_millis(100),
            Arc::new(ProxyMetrics::default()),
        );

        node.warm_server_info().await;
        assert!(node.is_startup_unhealthy());
        assert!(node.startup_probe_error().is_some());
        assert!(!node.log_startup_connectivity(&logger));
        assert!(log_buf
            .lock()
            .iter()
            .any(|l| l.contains("[WARN] [后端连接]") && l.contains("状态: 暂未连通")));

        node.record_success();
        assert!(!node.is_startup_unhealthy());
        assert!(node.startup_probe_error().is_none());
    }
}
