pub mod admin;
pub mod router;
pub mod script;

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use chrono::Utc;
use dashmap::DashMap;
use futures::future::join_all;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};

use crate::auth::{AuthMode, AuthRule, Authority};
use crate::config::model::ProxyConfig;
use crate::error::ProxyError;
use crate::observability::logger::OpsLogger;
use crate::observability::metrics::ProxyMetrics;
use crate::pool::{split_host_port, BackendConn, ConnState, ServerNodePool, ServerPool};
use crate::protocol::command::{CommandAccess, CommandCategory, CommandSpec, CommandTable};
use crate::protocol::resp::{RespCodec, RespValue, RespVersion};

use self::admin::{handle_local_admin, AdminOutcome};
use self::router::{
    ensure_same_shard, execute_single_backend_params, format_key_preview, handle_routed_command,
    is_readonly_reply, parse_cluster_redirect,
};
use self::script::handle_script_or_function;

const MAX_CLIENT_READ_BUF: usize = 64 * 1024 * 1024;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: usize = 5;

/// Atomically updatable runtime configuration subset (mutable via `CONFIG SET`).
pub struct RuntimeConfig {
    pub client_timeout_secs: AtomicU64,
    pub client_timeout_ms: AtomicU64,
    pub max_memory_bytes: AtomicU64,
    pub slow_log_threshold_ms: AtomicU64,
    pub status_log_interval_ms: AtomicU64,
    pub status_log_notify: Notify,
}

impl RuntimeConfig {
    /// Initializes runtime configuration values from parsed `ProxyConfig`.
    pub fn from_config(cfg: &ProxyConfig) -> Self {
        Self {
            client_timeout_secs: AtomicU64::new(cfg.client_timeout.as_secs()),
            client_timeout_ms: AtomicU64::new(cfg.client_timeout.as_millis() as u64),
            max_memory_bytes: AtomicU64::new(cfg.max_memory),
            slow_log_threshold_ms: AtomicU64::new(cfg.slow_log_threshold_ms),
            status_log_interval_ms: AtomicU64::new(
                u64::try_from(cfg.status_log_interval.as_millis()).unwrap_or(u64::MAX),
            ),
            status_log_notify: Notify::new(),
        }
    }

    pub fn status_log_interval(&self) -> Duration {
        Duration::from_millis(self.status_log_interval_ms.load(Ordering::Relaxed))
    }

    pub fn status_log_interval_secs(&self) -> u64 {
        self.status_log_interval().as_secs()
    }

    pub fn set_status_log_interval(&self, dur: Duration) {
        let ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
        self.status_log_interval_ms.store(ms, Ordering::Relaxed);
        self.status_log_notify.notify_waiters();
    }

    pub fn client_timeout(&self) -> Duration {
        let ms = self.client_timeout_ms.load(Ordering::Relaxed);
        if ms > 0 {
            Duration::from_millis(ms)
        } else {
            Duration::from_secs(self.client_timeout_secs.load(Ordering::Relaxed))
        }
    }

    pub fn client_timeout_secs(&self) -> u64 {
        self.client_timeout_secs.load(Ordering::Relaxed)
    }

    pub fn set_client_timeout(&self, dur: Duration) {
        self.client_timeout_secs
            .store(dur.as_secs(), Ordering::Relaxed);
        self.client_timeout_ms
            .store(dur.as_millis() as u64, Ordering::Relaxed);
    }
}

/// Live client metadata snapshot exposed for `CLIENT LIST`.
pub struct ClientTrack {
    pub id: u64,
    pub peer_addr: String,
    pub name: Mutex<Option<String>>,
    pub last_cmd: Mutex<String>,
    pub db: AtomicUsize,
    pub resp: AtomicU8,
    pub created_at: Instant,
}

/// Shared proxy execution context injected into every client session.
pub struct ProxyContext {
    pub config: Arc<ProxyConfig>,
    pub runtime_cfg: Arc<RuntimeConfig>,
    pub pool: Arc<dyn ServerPool>,
    pub authority: Arc<Authority>,
    pub commands: Arc<CommandTable>,
    pub logger: Arc<OpsLogger>,
    pub metrics: Arc<ProxyMetrics>,
    pub start_time: Instant,
    pub start_epoch_secs: i64,
    pub next_client_id: AtomicU64,
    listen_port: AtomicU16,
    pub clients: DashMap<u64, Arc<ClientTrack>>,
}

impl ProxyContext {
    /// Creates a new `ProxyContext` ready to serve client traffic.
    pub fn new(
        config: Arc<ProxyConfig>,
        pool: Arc<dyn ServerPool>,
        authority: Arc<Authority>,
        commands: Arc<CommandTable>,
        logger: Arc<OpsLogger>,
        metrics: Arc<ProxyMetrics>,
    ) -> Self {
        let runtime_cfg = Arc::new(RuntimeConfig::from_config(&config));
        let (_, port_opt) = split_host_port(&config.bind);
        let initial_port = port_opt.and_then(|p| p.parse::<u16>().ok()).unwrap_or(7617);
        Self {
            config,
            runtime_cfg,
            pool,
            authority,
            commands,
            logger,
            metrics,
            start_time: Instant::now(),
            start_epoch_secs: Utc::now().timestamp(),
            next_client_id: AtomicU64::new(1),
            listen_port: AtomicU16::new(initial_port),
            clients: DashMap::new(),
        }
    }

    pub fn listen_port(&self) -> u16 {
        self.listen_port.load(Ordering::Relaxed)
    }

    pub fn set_listen_port(&self, port: u16) {
        self.listen_port.store(port, Ordering::Relaxed);
    }
}

/// Client reply suppression mode controlled by `CLIENT REPLY ON|OFF|SKIP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyMode {
    Normal,
    Off,
    Skip,
}

/// Strongly typed per-connection session state machine.
pub enum SessionMode {
    Pooled,
    Transaction {
        conn: BackendConn,
        node: Arc<ServerNodePool>,
        in_multi: bool,
        dirty: bool,
        db_changed: bool,
    },
}

/// Per-connection client session state.
pub struct ClientSession {
    pub id: u64,
    pub peer_addr: String,
    pub name: Option<String>,
    pub lib_name: Option<String>,
    pub lib_ver: Option<String>,
    pub db: usize,
    pub resp_version: RespVersion,
    pub auth_rule: Option<AuthRule>,
    pub reply_mode: ReplyMode,
    pub created_at: Instant,
    pub last_cmd: String,
    pub mode: SessionMode,
    pub track: Arc<ClientTrack>,
}

impl ClientSession {
    fn new(id: u64, peer_addr: String, ctx: &ProxyContext) -> Self {
        let now = Instant::now();
        let track = Arc::new(ClientTrack {
            id,
            peer_addr: peer_addr.clone(),
            name: Mutex::new(None),
            last_cmd: Mutex::new(String::new()),
            db: AtomicUsize::new(0),
            resp: AtomicU8::new(RespVersion::Resp2.as_u8()),
            created_at: now,
        });
        ctx.clients.insert(id, Arc::clone(&track));
        Self {
            id,
            peer_addr,
            name: None,
            lib_name: None,
            lib_ver: None,
            db: 0,
            resp_version: RespVersion::Resp2,
            auth_rule: ctx.authority.default_rule().cloned(),
            reply_mode: ReplyMode::Normal,
            created_at: now,
            last_cmd: String::new(),
            mode: SessionMode::Pooled,
            track,
        }
    }

    pub fn set_name(&mut self, name: Option<String>) {
        self.name = name.clone();
        *self.track.name.lock() = name;
    }

    pub fn set_db(&mut self, db: usize) {
        self.db = db;
        self.track.db.store(db, Ordering::Relaxed);
    }

    pub fn set_last_cmd(&mut self, cmd: &str) {
        self.last_cmd.clear();
        self.last_cmd.push_str(cmd);
        *self.track.last_cmd.lock() = self.last_cmd.clone();
    }

    pub fn sync_resp_track(&self) {
        self.track
            .resp
            .store(self.resp_version.as_u8(), Ordering::Relaxed);
    }

    pub fn reset(&mut self, default_rule: Option<AuthRule>) {
        self.set_db(0);
        self.resp_version = RespVersion::Resp2;
        self.sync_resp_track();
        self.set_name(None);
        self.reply_mode = ReplyMode::Normal;
        self.auth_rule = default_rule;
        self.mode = SessionMode::Pooled;
    }
}

struct ClientConnectionGuard {
    ctx: Arc<ProxyContext>,
    client_id: u64,
    active_tasks: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
}

impl ClientConnectionGuard {
    fn new(
        ctx: Arc<ProxyContext>,
        client_id: u64,
        active_tasks: Arc<AtomicUsize>,
        drain_notify: Arc<Notify>,
    ) -> Self {
        ctx.metrics.inc_client_connections();
        active_tasks.fetch_add(1, Ordering::AcqRel);
        Self {
            ctx,
            client_id,
            active_tasks,
            drain_notify,
        }
    }
}

impl Drop for ClientConnectionGuard {
    fn drop(&mut self) {
        self.ctx.clients.remove(&self.client_id);
        self.ctx.metrics.dec_client_connections();
        if self.active_tasks.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drain_notify.notify_waiters();
        }
    }
}

/// Converts a `CommandAccess` requirement into the corresponding `AuthMode`.
pub const fn required_auth_mode(access: CommandAccess) -> AuthMode {
    match access {
        CommandAccess::Read => AuthMode::Read,
        CommandAccess::Write => AuthMode::Write,
        CommandAccess::Admin => AuthMode::Admin,
    }
}

/// Runs the proxy listener on `ctx.config.bind` until `SIGINT` or `SIGTERM` is received,
/// then drains active connections cleanly for up to 10 seconds.
pub async fn serve(ctx: Arc<ProxyContext>) -> Result<(), ProxyError> {
    serve_until(ctx, wait_for_shutdown_signal()).await
}

/// Runs the proxy listener on `ctx.config.bind` until `shutdown_signal` resolves,
/// then stops accepting new connections and drains active sessions.
pub async fn serve_until<F>(ctx: Arc<ProxyContext>, shutdown_signal: F) -> Result<(), ProxyError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let bind_addr = ctx.config.bind.trim().to_string();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let active_tasks = Arc::new(AtomicUsize::new(0));
    let drain_notify = Arc::new(Notify::new());

    if bind_addr.starts_with('/') || bind_addr.starts_with('.') {
        serve_unix_socket(
            PathBuf::from(&bind_addr),
            ctx,
            shutdown_signal,
            shutdown_tx,
            shutdown_rx,
            active_tasks,
            drain_notify,
        )
        .await
    } else {
        serve_tcp(
            &bind_addr,
            ctx,
            shutdown_signal,
            shutdown_tx,
            shutdown_rx,
            active_tasks,
            drain_notify,
        )
        .await
    }
}

async fn serve_tcp<F>(
    bind_addr: &str,
    ctx: Arc<ProxyContext>,
    shutdown_signal: F,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    active_tasks: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
) -> Result<(), ProxyError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        ProxyError::Config(format!("无法绑定监听地址 '{}': {}", bind_addr, e))
    })?;
    if let Ok(local) = listener.local_addr() {
        ctx.set_listen_port(local.port());
    }

    tokio::pin!(shutdown_signal);

    loop {
        tokio::select! {
            _ = &mut shutdown_signal => {
                ctx.logger.log_shutdown("收到终止信号，停止接收新连接并排空活跃请求");
                let _ = shutdown_tx.send(true);
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, addr)) => {
                        let _ = stream.set_nodelay(true);
                        ctx.metrics.inc_accept();
                        let peer_addr = addr.to_string();
                        let ctx_clone = Arc::clone(&ctx);
                        let rx = shutdown_rx.clone();
                        let tasks = Arc::clone(&active_tasks);
                        let notify = Arc::clone(&drain_notify);
                        tokio::spawn(async move {
                            handle_client_connection(stream, peer_addr, ctx_clone, rx, tasks, notify).await;
                        });
                    }
                    Err(err) => {
                        ctx.logger.log_client_error("listener", &format!("TCP accept 失败: {}", err), "请检查系统文件描述符限制 (ulimit -n)");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }

    drain_active_clients(&ctx, &active_tasks, &drain_notify).await;
    Ok(())
}

#[cfg(unix)]
async fn serve_unix_socket<F>(
    sock_path: PathBuf,
    ctx: Arc<ProxyContext>,
    shutdown_signal: F,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    active_tasks: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
) -> Result<(), ProxyError>
where
    F: Future<Output = ()> + Send + 'static,
{
    if let Some(parent) = sock_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }

    let listener = tokio::net::UnixListener::bind(&sock_path).map_err(|e| {
        ProxyError::Config(format!(
            "无法创建 Unix Domain Socket '{}': {}",
            sock_path.display(),
            e
        ))
    })?;
    ctx.set_listen_port(0);

    let sock_label = format!("unix:{}", sock_path.display());
    tokio::pin!(shutdown_signal);

    loop {
        tokio::select! {
            _ = &mut shutdown_signal => {
                ctx.logger.log_shutdown("收到终止信号，停止接收新连接并排空活跃请求");
                let _ = shutdown_tx.send(true);
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        ctx.metrics.inc_accept();
                        let ctx_clone = Arc::clone(&ctx);
                        let rx = shutdown_rx.clone();
                        let peer_addr = sock_label.clone();
                        let tasks = Arc::clone(&active_tasks);
                        let notify = Arc::clone(&drain_notify);
                        tokio::spawn(async move {
                            handle_client_connection(stream, peer_addr, ctx_clone, rx, tasks, notify).await;
                        });
                    }
                    Err(err) => {
                        ctx.logger.log_client_error(&sock_label, &format!("Unix socket accept 失败: {}", err), "");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }

    drain_active_clients(&ctx, &active_tasks, &drain_notify).await;
    let _ = std::fs::remove_file(&sock_path);
    Ok(())
}

#[cfg(not(unix))]
async fn serve_unix_socket<F>(
    sock_path: PathBuf,
    _ctx: Arc<ProxyContext>,
    _shutdown_signal: F,
    _shutdown_tx: watch::Sender<bool>,
    _shutdown_rx: watch::Receiver<bool>,
    _active_tasks: Arc<AtomicUsize>,
    _drain_notify: Arc<Notify>,
) -> Result<(), ProxyError>
where
    F: Future<Output = ()> + Send + 'static,
{
    Err(ProxyError::Config(format!(
        "当前操作系统不支持 Unix Domain Socket 监听: '{}'",
        sock_path.display()
    )))
}

async fn drain_active_clients(
    ctx: &ProxyContext,
    active_tasks: &AtomicUsize,
    drain_notify: &Notify,
) {
    if active_tasks.load(Ordering::Acquire) == 0 {
        ctx.logger.log_shutdown("所有客户端连接已清理完毕");
        return;
    }
    let wait_res = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
        while active_tasks.load(Ordering::Acquire) > 0 {
            drain_notify.notified().await;
        }
    })
    .await;

    let remaining = active_tasks.load(Ordering::Acquire);
    match wait_res {
        Ok(()) => ctx.logger.log_shutdown("所有客户端连接已排空并优雅关闭"),
        Err(_) => ctx.logger.log_shutdown(&format!(
            "等待排空超时 ({} 秒)，强制关闭剩余 {} 个活跃客户端连接",
            SHUTDOWN_DRAIN_TIMEOUT.as_secs(),
            remaining
        )),
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Handles a single accepted client stream through its full RESP2/RESP3 lifecycle.
pub async fn handle_client_connection<S>(
    mut stream: S,
    peer_addr: String,
    ctx: Arc<ProxyContext>,
    mut shutdown_rx: watch::Receiver<bool>,
    active_tasks: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let client_id = ctx.next_client_id.fetch_add(1, Ordering::Relaxed);
    let _guard = ClientConnectionGuard::new(Arc::clone(&ctx), client_id, active_tasks, drain_notify);

    let mut session = ClientSession::new(client_id, peer_addr.clone(), &ctx);
    ctx.logger.log_client_connected(&peer_addr);

    let buf_cap = ctx.config.buf_size.max(4096);
    let codec = RespCodec::new();
    let mut read_buf = BytesMut::with_capacity(buf_cap);
    let mut write_buf = BytesMut::with_capacity(buf_cap);

    let close_reason: Option<String>;
    let mut had_error = false;
    let mut only_probe_cmds = true;
    let mut lookahead: Option<RespValue> = None;

    'session_loop: loop {
        // 1. Decode and process complete frames from `read_buf` (concurrently batching Normal
        //    pipelined commands while leaving trailing bytes in `read_buf` for mode transitions).
        let mut decode_err: Option<ProxyError> = None;

        'frame_loop: loop {
            let first_frame = match lookahead.take() {
                Some(f) => f,
                None => match codec.decode(&mut read_buf) {
                    Ok(Some(f)) => f,
                    Ok(None) => break 'frame_loop,
                    Err(e) => {
                        decode_err = Some(e);
                        break 'frame_loop;
                    }
                },
            };

            match collect_batch_or_single(
                &ctx,
                &session,
                first_frame,
                &codec,
                &mut read_buf,
                &mut lookahead,
                &mut decode_err,
            ) {
                BatchOrSingle::Concurrent(batch) => {
                    let results = execute_concurrent_batch(&ctx, &session, &batch).await;
                    for res in results {
                        match res {
                            Ok(reply) => {
                                if reply.is_error() {
                                    ctx.metrics.inc_errors();
                                }
                                encode_reply_respecting_mode(
                                    &mut session,
                                    &reply,
                                    &codec,
                                    &mut write_buf,
                                );
                                ctx.metrics.inc_responses();
                            }
                            Err(err) => {
                                ctx.metrics.inc_errors();
                                let err_val = RespValue::error(err.to_redis_error());
                                encode_reply_respecting_mode(
                                    &mut session,
                                    &err_val,
                                    &codec,
                                    &mut write_buf,
                                );
                                ctx.metrics.inc_responses();
                            }
                        }
                    }
                    if let Some(last_frame) = batch.last() {
                        if let Ok(last_args) = last_frame.extract_command_args() {
                            let last_cmd =
                                String::from_utf8_lossy(&last_args[0]).to_ascii_lowercase();
                            session.set_last_cmd(&last_cmd);
                        }
                    }
                    only_probe_cmds = false;
                }
                BatchOrSingle::Single(frame) => {
                    let args = match frame.extract_command_args() {
                        Ok(a) => a,
                        Err(err) => {
                            ctx.metrics.inc_requests();
                            ctx.metrics.inc_errors();
                            let err_val = RespValue::error(err.to_redis_error());
                            encode_reply_respecting_mode(
                                &mut session,
                                &err_val,
                                &codec,
                                &mut write_buf,
                            );
                            ctx.metrics.inc_responses();
                            continue 'frame_loop;
                        }
                    };

                    ctx.metrics.inc_requests();
                    let cmd_lower = String::from_utf8_lossy(&args[0]).to_ascii_lowercase();
                    session.set_last_cmd(&cmd_lower);
                    if cmd_lower != "ping" && cmd_lower != "quit" {
                        only_probe_cmds = false;
                    }

                    match dispatch_command(
                        &ctx,
                        &mut session,
                        &cmd_lower,
                        args,
                        &mut stream,
                        &mut read_buf,
                        &mut write_buf,
                        &codec,
                        &mut shutdown_rx,
                    )
                    .await
                    {
                        Ok(DispatchOutcome::Reply(reply)) => {
                            if reply.is_error() {
                                let is_silent_probe_noauth = cmd_lower == "ping"
                                    && ctx.logger.is_probe_silenced(&peer_addr)
                                    && matches!(
                                        &reply,
                                        RespValue::SimpleError(e) | RespValue::BlobError(e)
                                            if e.len() >= 6 && e[..6].eq_ignore_ascii_case(b"NOAUTH")
                                    );
                                if !is_silent_probe_noauth {
                                    ctx.metrics.inc_errors();
                                }
                            }
                            encode_reply_respecting_mode(
                                &mut session,
                                &reply,
                                &codec,
                                &mut write_buf,
                            );
                            ctx.metrics.inc_responses();
                        }
                        Ok(DispatchOutcome::Quit) => {
                            let ok = RespValue::ok();
                            encode_reply_respecting_mode(
                                &mut session,
                                &ok,
                                &codec,
                                &mut write_buf,
                            );
                            ctx.metrics.inc_responses();
                            let _ = flush_write_buf(&mut stream, &mut write_buf, &ctx).await;
                            close_reason = Some("客户端发送 QUIT 断开".to_string());
                            break 'session_loop;
                        }
                        Ok(DispatchOutcome::Reset) => {
                            let reset = RespValue::simple("RESET");
                            encode_reply_respecting_mode(
                                &mut session,
                                &reset,
                                &codec,
                                &mut write_buf,
                            );
                            ctx.metrics.inc_responses();
                        }
                        Ok(DispatchOutcome::PubSubEndedClean) => {
                            session.mode = SessionMode::Pooled;
                        }
                        Ok(DispatchOutcome::CloseSession(reason)) => {
                            close_reason = Some(reason);
                            break 'session_loop;
                        }
                        Err(err) => {
                            let is_silent_probe_noauth = cmd_lower == "ping"
                                && ctx.logger.is_probe_silenced(&peer_addr)
                                && matches!(&err, ProxyError::Auth(msg) if msg.to_ascii_uppercase().starts_with("NOAUTH"));
                            if !is_silent_probe_noauth {
                                ctx.metrics.inc_errors();
                            }
                            let err_val = RespValue::error(err.to_redis_error());
                            encode_reply_respecting_mode(
                                &mut session,
                                &err_val,
                                &codec,
                                &mut write_buf,
                            );
                            ctx.metrics.inc_responses();
                        }
                    }
                }
            }

            if decode_err.is_some() {
                break 'frame_loop;
            }
        }

        // 3. Flush batched pipeline responses before blocking on next read or reporting decode error.
        if let Err(io_err) = flush_write_buf(&mut stream, &mut write_buf, &ctx).await {
            had_error = true;
            close_reason = Some(format!("向客户端写回响应失败: {}", io_err));
            ctx.logger
                .log_client_error(&peer_addr, &format!("写入失败: {}", io_err), "");
            break;
        }

        if let Some(proto_err) = decode_err {
            had_error = true;
            ctx.metrics.inc_errors();
            let err_val = RespValue::error(proto_err.to_redis_error());
            codec.encode(&err_val, session.resp_version, &mut write_buf);
            let _ = flush_write_buf(&mut stream, &mut write_buf, &ctx).await;
            let detail = format!("RESP 协议解析失败: {}", proto_err);
            ctx.logger.log_client_error(&peer_addr, &detail, "");
            close_reason = Some(detail);
            break;
        }

        if *shutdown_rx.borrow() {
            close_reason = Some("代理服务优雅停机".to_string());
            break;
        }

        if read_buf.len() >= MAX_CLIENT_READ_BUF {
            had_error = true;
            let detail = "客户端请求缓冲区超过 64 MiB 安全上限".to_string();
            ctx.logger.log_client_error(&peer_addr, &detail, "");
            close_reason = Some(detail);
            break;
        }

        // 4. Wait for more client data, idle timeout, or shutdown signal.
        let idle_timeout = ctx.runtime_cfg.client_timeout();
        let read_result = if !idle_timeout.is_zero() {
            tokio::select! {
                res = stream.read_buf(&mut read_buf) => Some(res),
                _ = tokio::time::sleep(idle_timeout) => None,
                _ = shutdown_rx.changed() => {
                    close_reason = Some("代理服务优雅停机".to_string());
                    break;
                }
            }
        } else {
            tokio::select! {
                res = stream.read_buf(&mut read_buf) => Some(res),
                _ = shutdown_rx.changed() => {
                    close_reason = Some("代理服务优雅停机".to_string());
                    break;
                }
            }
        };

        match read_result {
            None => {
                close_reason = Some(format!(
                    "客户端空闲超过 ClientTimeout ({}s) 自动断开",
                    idle_timeout.as_secs()
                ));
                break;
            }
            Some(Ok(0)) => {
                if !read_buf.is_empty() {
                    had_error = true;
                    let detail = "客户端在 RESP 请求未完成时异常断开 (半包 EOF)".to_string();
                    ctx.logger.log_client_error(&peer_addr, &detail, "");
                    close_reason = Some(detail);
                } else {
                    close_reason = Some("客户端主动断开".to_string());
                }
                break;
            }
            Some(Ok(n)) => {
                ctx.metrics.add_recv_client_bytes(n as u64);
            }
            Some(Err(io_err)) => {
                had_error = true;
                let detail = format!("读取客户端数据失败: {}", io_err);
                ctx.logger.log_client_error(&peer_addr, &detail, "");
                close_reason = Some(detail);
                break;
            }
        }
    }

    // Ensure any dedicated transaction backend connection is dropped cleanly (never returned to pool).
    session.mode = SessionMode::Pooled;

    let elapsed_ms = session.created_at.elapsed().as_millis() as u64;
    if !had_error && only_probe_cmds && ctx.logger.is_probe_silenced(&peer_addr) {
        return;
    }
    ctx.logger
        .log_client_disconnected(&peer_addr, elapsed_ms, close_reason.as_deref());
}

fn encode_reply_respecting_mode(
    session: &mut ClientSession,
    reply: &RespValue,
    codec: &RespCodec,
    write_buf: &mut BytesMut,
) {
    match session.reply_mode {
        ReplyMode::Normal => {
            codec.encode(reply, session.resp_version, write_buf);
        }
        ReplyMode::Off => {}
        ReplyMode::Skip => {
            session.reply_mode = ReplyMode::Normal;
        }
    }
}

async fn flush_write_buf<S: AsyncWrite + Unpin>(
    stream: &mut S,
    write_buf: &mut BytesMut,
    ctx: &ProxyContext,
) -> std::io::Result<()> {
    if write_buf.is_empty() {
        return Ok(());
    }
    let len = write_buf.len() as u64;
    stream.write_all(write_buf).await?;
    stream.flush().await?;
    write_buf.clear();
    ctx.metrics.add_send_client_bytes(len);
    Ok(())
}

enum BatchOrSingle {
    Single(RespValue),
    Concurrent(Vec<RespValue>),
}

/// Checks if a single frame is eligible for concurrent pipeline execution, updating `touched_keys`.
fn check_batchable_frame(
    ctx: &ProxyContext,
    rule: &AuthRule,
    frame: &RespValue,
    touched_keys: &mut HashMap<Bytes, bool>,
) -> bool {
    let Ok(args) = frame.extract_command_args() else {
        return false;
    };
    let Some(spec) = ctx.commands.lookup(&args[0]) else {
        return false;
    };
    if spec.category != CommandCategory::Normal
        || !spec.is_read()
        || matches!(spec.name.as_str(), "randomkey" | "keys" | "scan" | "dbsize")
        || ctx.commands.is_blocking_call(spec, &args)
    {
        return false;
    }
    let Ok(keys) = ctx.commands.extract_keys(spec, &args) else {
        return false;
    };
    if Authority::check_permission(rule, required_auth_mode(spec.access), &keys).is_err() {
        return false;
    }
    if keys.len() > 1 && ensure_same_shard(ctx.pool.as_ref(), &keys).is_err() {
        return false;
    }

    let is_write = spec.is_write();
    for &k in &keys {
        if let Some(&prev_write) = touched_keys.get(k) {
            if is_write || prev_write {
                return false;
            }
        }
    }
    for &k in &keys {
        let entry = touched_keys.entry(Bytes::copy_from_slice(k)).or_insert(false);
        *entry |= is_write;
    }
    true
}

/// Collects >= 2 consecutive non-conflicting `Normal` frames when `read_buf` contains more frames,
/// without consuming non-batchable trailing frames past the first conflict/mode-change.
fn collect_batch_or_single(
    ctx: &ProxyContext,
    session: &ClientSession,
    first_frame: RespValue,
    codec: &RespCodec,
    read_buf: &mut BytesMut,
    lookahead: &mut Option<RespValue>,
    decode_err: &mut Option<ProxyError>,
) -> BatchOrSingle {
    if read_buf.is_empty()
        || !matches!(session.mode, SessionMode::Pooled)
        || session.reply_mode != ReplyMode::Normal
    {
        return BatchOrSingle::Single(first_frame);
    }
    let Some(rule) = session.auth_rule.as_ref() else {
        return BatchOrSingle::Single(first_frame);
    };

    let mut touched_keys: HashMap<Bytes, bool> = HashMap::new();
    if !check_batchable_frame(ctx, rule, &first_frame, &mut touched_keys) {
        return BatchOrSingle::Single(first_frame);
    }

    const MAX_CONCURRENT_READ_BATCH: usize = 16;
    let mut batch = vec![first_frame];
    while batch.len() < MAX_CONCURRENT_READ_BATCH {
        match codec.decode(read_buf) {
            Ok(Some(next_frame)) => {
                if check_batchable_frame(ctx, rule, &next_frame, &mut touched_keys) {
                    batch.push(next_frame);
                } else {
                    *lookahead = Some(next_frame);
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                *decode_err = Some(e);
                break;
            }
        }
    }

    if batch.len() >= 2 {
        BatchOrSingle::Concurrent(batch)
    } else {
        BatchOrSingle::Single(batch.pop().expect("batch has at least 1 frame"))
    }
}

async fn execute_concurrent_batch(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    frames: &[RespValue],
) -> Vec<Result<RespValue, ProxyError>> {
    let futs = frames.iter().map(|frame| {
        let ctx = Arc::clone(ctx);
        let db = session.db;
        let resp_version = session.resp_version;
        async move {
            ctx.metrics.inc_requests();
            let args = frame.extract_command_args()?;
            let spec = ctx
                .commands
                .lookup(&args[0])
                .ok_or_else(|| ProxyError::UnknownCommand(String::from_utf8_lossy(&args[0]).into_owned()))?;
            let keys = ctx.commands.extract_keys(spec, &args)?;
            let preview = format_key_preview(&keys);
            execute_single_backend_params(
                &ctx,
                db,
                resp_version,
                &spec.name,
                &args,
                keys.first().copied(),
                spec.is_read(),
                &preview,
            )
            .await
        }
    });
    join_all(futs).await
}

enum DispatchOutcome {
    Reply(RespValue),
    Quit,
    Reset,
    PubSubEndedClean,
    CloseSession(String),
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_command<S>(
    ctx: &Arc<ProxyContext>,
    session: &mut ClientSession,
    cmd_lower: &str,
    args: Vec<Bytes>,
    stream: &mut S,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    codec: &RespCodec,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<DispatchOutcome, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if matches!(session.mode, SessionMode::Transaction { .. }) {
        return handle_in_transaction(
            ctx,
            session,
            cmd_lower,
            args,
            stream,
            read_buf,
            write_buf,
            codec,
            shutdown_rx,
        )
        .await;
    }

    let spec = ctx
        .commands
        .lookup(cmd_lower.as_bytes())
        .ok_or_else(|| ProxyError::UnknownCommand(cmd_lower.to_string()))?
        .clone();

    spec.validate_arity(args.len())?;

    if spec.category == CommandCategory::LocalAdmin
        && !matches!(spec.name.as_str(), "dbsize" | "flushdb" | "flushall")
        || matches!(spec.category, CommandCategory::Cluster | CommandCategory::Sentinel)
    {
        let res = handle_local_admin(ctx, session, cmd_lower, &args).await?;
        session.sync_resp_track();
        return Ok(match res {
            AdminOutcome::Reply(v) => DispatchOutcome::Reply(v),
            AdminOutcome::Quit => DispatchOutcome::Quit,
            AdminOutcome::Reset => DispatchOutcome::Reset,
        });
    }

    let rule = session
        .auth_rule
        .as_ref()
        .ok_or_else(|| ProxyError::Auth("NOAUTH Authentication required.".to_string()))?
        .clone();

    let keys = ctx.commands.extract_keys(&spec, &args)?;
    Authority::check_permission(&rule, required_auth_mode(spec.access), &keys)?;

    if spec.category == CommandCategory::Transaction {
        return enter_or_reject_transaction(ctx, session, &spec, args).await;
    }

    if spec.category == CommandCategory::PubSub
        && matches!(
            spec.name.as_str(),
            "subscribe" | "psubscribe" | "ssubscribe" | "unsubscribe" | "punsubscribe" | "sunsubscribe"
        )
    {
        if matches!(
            spec.name.as_str(),
            "unsubscribe" | "punsubscribe" | "sunsubscribe"
        ) {
            let kind = spec.name.as_str();
            let ch = args
                .get(1)
                .map(|b| RespValue::BulkString(b.clone()))
                .unwrap_or(RespValue::Null);
            return Ok(DispatchOutcome::Reply(RespValue::Array(vec![
                RespValue::bulk(kind),
                ch,
                RespValue::Integer(0),
            ])));
        }
        return enter_pubsub_session(
            ctx,
            session,
            &spec,
            &args,
            &keys,
            stream,
            read_buf,
            write_buf,
            codec,
            shutdown_rx,
        )
        .await;
    }

    if ctx.commands.is_blocking_call(&spec, &args) {
        return execute_blocking_command(
            ctx,
            session,
            &spec,
            &args,
            &keys,
            stream,
            read_buf,
            write_buf,
            shutdown_rx,
        )
        .await;
    }

    if matches!(
        spec.category,
        CommandCategory::Script | CommandCategory::Function
    ) {
        let reply = handle_script_or_function(ctx, session, &spec, &args).await?;
        return Ok(DispatchOutcome::Reply(reply));
    }

    let reply = handle_routed_command(ctx, session, &spec, &args).await?;
    Ok(DispatchOutcome::Reply(reply))
}

async fn enter_or_reject_transaction(
    ctx: &Arc<ProxyContext>,
    session: &mut ClientSession,
    spec: &CommandSpec,
    args: Vec<Bytes>,
) -> Result<DispatchOutcome, ProxyError> {
    if !ctx.pool.supports_transaction() {
        return Err(ProxyError::ForbidTransaction);
    }

    match spec.name.as_str() {
        "exec" => Ok(DispatchOutcome::Reply(RespValue::error(
            "ERR EXEC without MULTI",
        ))),
        "discard" => Ok(DispatchOutcome::Reply(RespValue::error(
            "ERR DISCARD without MULTI",
        ))),
        "unwatch" => Ok(DispatchOutcome::Reply(RespValue::ok())),
        "multi" | "watch" => {
            let is_multi = spec.name == "multi";
            let target = ctx.pool.select_node_for_group(0, false)?;
            let mut conn = target
                .node
                .checkout_dedicated(session.db, session.resp_version, false, None)
                .await
                .inspect_err(|e| {
                    target.node.record_failure(&e.to_string(), &ctx.logger);
                })?;
            conn.set_state(ConnState::InTransaction);
            match conn.send_request(&args, target.node.io_timeout()).await {
                Ok(reply) => {
                    target.node.record_success();
                    if reply.is_error() {
                        drop(conn);
                        return Ok(DispatchOutcome::Reply(reply));
                    }
                    session.mode = SessionMode::Transaction {
                        conn,
                        node: target.node,
                        in_multi: is_multi,
                        dirty: false,
                        db_changed: false,
                    };
                    Ok(DispatchOutcome::Reply(reply))
                }
                Err(err) => {
                    drop(conn);
                    target.node.record_failure(&err.to_string(), &ctx.logger);
                    Err(err)
                }
            }
        }
        _ => Err(ProxyError::Internal(format!(
            "未知事务命令 '{}'",
            spec.name
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_in_transaction<S>(
    ctx: &Arc<ProxyContext>,
    session: &mut ClientSession,
    cmd_lower: &str,
    args: Vec<Bytes>,
    stream: &mut S,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    codec: &RespCodec,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<DispatchOutcome, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match cmd_lower {
        "quit" => {
            session.mode = SessionMode::Pooled;
            return Ok(DispatchOutcome::Quit);
        }
        "reset" => {
            session.reset(ctx.authority.default_rule().cloned());
            return Ok(DispatchOutcome::Reset);
        }
        _ => {}
    }

    let SessionMode::Transaction {
        mut conn,
        node,
        mut in_multi,
        mut dirty,
        mut db_changed,
    } = std::mem::replace(&mut session.mode, SessionMode::Pooled)
    else {
        return Err(ProxyError::Internal("expected Transaction state".to_string()));
    };

    match cmd_lower {
        "exec" => {
            if !in_multi {
                session.mode = SessionMode::Transaction {
                    conn,
                    node,
                    in_multi,
                    dirty,
                    db_changed,
                };
                return Ok(DispatchOutcome::Reply(RespValue::error(
                    "ERR EXEC without MULTI",
                )));
            }
            if dirty {
                let discard_args = [Bytes::from_static(b"DISCARD")];
                if let Ok(r) = conn.send_request(&discard_args, node.io_timeout()).await {
                    if !r.is_error() && !db_changed {
                        conn.set_state(ConnState::Idle);
                        node.checkin(conn);
                    }
                }
                return Ok(DispatchOutcome::Reply(RespValue::error(
                    "EXECABORT Transaction discarded because of previous errors.",
                )));
            }
            match conn.send_request(&args, node.io_timeout()).await {
                Ok(reply) => {
                    node.record_success();
                    if !db_changed {
                        conn.set_state(ConnState::Idle);
                        node.checkin(conn);
                    }
                    Ok(DispatchOutcome::Reply(reply))
                }
                Err(err) => {
                    drop(conn);
                    node.record_failure(&err.to_string(), &ctx.logger);
                    Err(err)
                }
            }
        }
        "discard" => {
            if !in_multi {
                session.mode = SessionMode::Transaction {
                    conn,
                    node,
                    in_multi,
                    dirty,
                    db_changed,
                };
                return Ok(DispatchOutcome::Reply(RespValue::error(
                    "ERR DISCARD without MULTI",
                )));
            }
            match conn.send_request(&args, node.io_timeout()).await {
                Ok(reply) => {
                    node.record_success();
                    if !db_changed {
                        conn.set_state(ConnState::Idle);
                        node.checkin(conn);
                    }
                    Ok(DispatchOutcome::Reply(reply))
                }
                Err(err) => {
                    drop(conn);
                    node.record_failure(&err.to_string(), &ctx.logger);
                    Err(err)
                }
            }
        }
        "unwatch" if !in_multi => match conn.send_request(&args, node.io_timeout()).await {
            Ok(reply) => {
                node.record_success();
                if !db_changed {
                    conn.set_state(ConnState::Idle);
                    node.checkin(conn);
                }
                Ok(DispatchOutcome::Reply(reply))
            }
            Err(err) => {
                drop(conn);
                node.record_failure(&err.to_string(), &ctx.logger);
                Err(err)
            }
        },
        _ => {
            let spec = match ctx.commands.lookup(cmd_lower.as_bytes()) {
                Some(s) => s.clone(),
                None => {
                    if in_multi {
                        dirty = true;
                    }
                    session.mode = SessionMode::Transaction {
                        conn,
                        node,
                        in_multi,
                        dirty,
                        db_changed,
                    };
                    return Err(ProxyError::UnknownCommand(cmd_lower.to_string()));
                }
            };

            if let Err(err) = spec.validate_arity(args.len()) {
                if in_multi {
                    dirty = true;
                }
                session.mode = SessionMode::Transaction {
                    conn,
                    node,
                    in_multi,
                    dirty,
                    db_changed,
                };
                return Err(err);
            }

            let rule = match session.auth_rule.as_ref() {
                Some(r) => r.clone(),
                None => {
                    if in_multi {
                        dirty = true;
                    }
                    session.mode = SessionMode::Transaction {
                        conn,
                        node,
                        in_multi,
                        dirty,
                        db_changed,
                    };
                    return Err(ProxyError::Auth(
                        "NOAUTH Authentication required.".to_string(),
                    ));
                }
            };

            let keys = match ctx.commands.extract_keys(&spec, &args) {
                Ok(k) => k,
                Err(err) => {
                    if in_multi {
                        dirty = true;
                    }
                    session.mode = SessionMode::Transaction {
                        conn,
                        node,
                        in_multi,
                        dirty,
                        db_changed,
                    };
                    return Err(err);
                }
            };

            if let Err(err) =
                Authority::check_permission(&rule, required_auth_mode(spec.access), &keys)
            {
                if in_multi {
                    dirty = true;
                }
                session.mode = SessionMode::Transaction {
                    conn,
                    node,
                    in_multi,
                    dirty,
                    db_changed,
                };
                return Err(err);
            }

            if spec.category == CommandCategory::PubSub
                && matches!(
                    spec.name.as_str(),
                    "subscribe" | "psubscribe" | "ssubscribe"
                )
            {
                if in_multi {
                    dirty = true;
                    session.mode = SessionMode::Transaction {
                        conn,
                        node,
                        in_multi,
                        dirty,
                        db_changed,
                    };
                    return Ok(DispatchOutcome::Reply(RespValue::error(
                        "ERR Command not allowed inside a transaction",
                    )));
                }
                // Drop WATCH connection before entering PubSub
                drop(conn);
                return enter_pubsub_session(
                    ctx,
                    session,
                    &spec,
                    &args,
                    &keys,
                    stream,
                    read_buf,
                    write_buf,
                    codec,
                    shutdown_rx,
                )
                .await;
            }

            if spec.name == "select" {
                let db_idx = std::str::from_utf8(&args[1])
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(-1);
                if db_idx < 0 || (db_idx as usize) >= ctx.pool.db_num() {
                    if in_multi {
                        dirty = true;
                    }
                    session.mode = SessionMode::Transaction {
                        conn,
                        node,
                        in_multi,
                        dirty,
                        db_changed,
                    };
                    return Err(ProxyError::InvalidDb(db_idx));
                }
                if in_multi {
                    db_changed = true;
                }
            }

            match conn.send_request(&args, node.io_timeout()).await {
                Ok(reply) => {
                    node.record_success();
                    if cmd_lower == "multi" && !in_multi && !reply.is_error() {
                        in_multi = true;
                    } else if spec.name == "select" && !in_multi && !reply.is_error() {
                        if let Some(new_db) = std::str::from_utf8(&args[1])
                            .ok()
                            .and_then(|s| s.parse::<usize>().ok())
                        {
                            session.set_db(new_db);
                            db_changed = true;
                        }
                    }
                    session.mode = SessionMode::Transaction {
                        conn,
                        node,
                        in_multi,
                        dirty,
                        db_changed,
                    };
                    Ok(DispatchOutcome::Reply(reply))
                }
                Err(err) => {
                    drop(conn);
                    node.record_failure(&err.to_string(), &ctx.logger);
                    Err(err)
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_blocking_command<S>(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    spec: &CommandSpec,
    args: &[Bytes],
    keys: &[&[u8]],
    stream: &mut S,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<DispatchOutcome, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if keys.len() > 1 {
        ensure_same_shard(ctx.pool.as_ref(), keys)?;
    }

    // Flush any prior pipelined replies to client before entering blocking wait.
    flush_write_buf(stream, write_buf, ctx)
        .await
        .map_err(ProxyError::Io)?;

    let route_key = keys.first().copied();
    let is_read = spec.is_read();
    let started = Instant::now();

    let initial = ctx.pool.select_node(route_key, is_read)?;
    let mut current_node = initial.node;
    let mut use_asking = false;
    let mut use_readonly = initial.is_cluster_slave;

    for attempt in 0..=MAX_REDIRECTS {
        let mut conn = match current_node
            .checkout_dedicated(session.db, session.resp_version, use_readonly, None)
            .await
        {
            Ok(c) => c,
            Err(err) => {
                current_node.record_failure(&err.to_string(), &ctx.logger);
                return Err(err);
            }
        };

        conn.set_state(ConnState::Blocked);
        let write_res = if use_asking {
            let ask_reply = conn
                .send_request(&[Bytes::from_static(b"ASKING")], current_node.io_timeout())
                .await;
            match ask_reply {
                Ok(r) if r.is_error() => Ok(r),
                Ok(_) => {
                    conn.write_command(args, current_node.io_timeout()).await?;
                    tokio::select! {
                        reply_res = conn.read_reply_skip_push(Duration::ZERO) => reply_res,
                        close_reason = wait_client_disconnect_while_blocked(stream, read_buf, ctx) => {
                            drop(conn);
                            return Ok(DispatchOutcome::CloseSession(close_reason));
                        }
                        _ = shutdown_rx.changed() => {
                            drop(conn);
                            return Ok(DispatchOutcome::CloseSession("代理服务优雅停机".to_string()));
                        }
                    }
                }
                Err(e) => Err(e),
            }
        } else {
            conn.write_command(args, current_node.io_timeout()).await?;
            tokio::select! {
                reply_res = conn.read_reply_skip_push(Duration::ZERO) => reply_res,
                close_reason = wait_client_disconnect_while_blocked(stream, read_buf, ctx) => {
                    drop(conn);
                    return Ok(DispatchOutcome::CloseSession(close_reason));
                }
                _ = shutdown_rx.changed() => {
                    drop(conn);
                    return Ok(DispatchOutcome::CloseSession("代理服务优雅停机".to_string()));
                }
            }
        };

        match write_res {
            Ok(reply) => {
                current_node.record_success();
                let node_addr = current_node.addr.clone();
                conn.set_state(ConnState::Idle);
                current_node.checkin(conn);

                if attempt < MAX_REDIRECTS {
                    if let Some((kind, slot, target_addr)) =
                        parse_cluster_redirect(&reply, &node_addr)
                    {
                        ctx.pool.on_cluster_redirect(kind, slot, &target_addr);
                        if let Some(next_node) = ctx.pool.node_by_addr(&target_addr) {
                            current_node = next_node;
                            use_asking = kind == "ASK";
                            use_readonly = false;
                            continue;
                        }
                    }

                    if is_readonly_reply(&reply) {
                        ctx.pool.on_readonly_error(&node_addr);
                        if let Ok(new_master) = ctx.pool.select_master_for_key(route_key) {
                            if new_master.node.addr != node_addr || use_readonly {
                                current_node = new_master.node;
                                use_asking = false;
                                use_readonly = false;
                                continue;
                            }
                        }
                    }
                }

                let elapsed_us = started.elapsed().as_micros() as u64;
                ctx.metrics.latency.record(&spec.name, elapsed_us);
                return Ok(DispatchOutcome::Reply(reply));
            }
            Err(err) => {
                drop(conn);
                current_node.record_failure(&err.to_string(), &ctx.logger);
                return Err(err);
            }
        }
    }

    Err(ProxyError::NoServerAvailable(
        "阻塞命令重定向次数超过最大限制".to_string(),
    ))
}

async fn wait_client_disconnect_while_blocked<S: AsyncRead + Unpin>(
    stream: &mut S,
    read_buf: &mut BytesMut,
    ctx: &ProxyContext,
) -> String {
    loop {
        if read_buf.len() >= MAX_CLIENT_READ_BUF {
            return "阻塞等待期间客户端请求缓冲区超限".to_string();
        }
        match stream.read_buf(read_buf).await {
            Ok(0) => return "阻塞等待期间客户端断开连接".to_string(),
            Ok(n) => ctx.metrics.add_recv_client_bytes(n as u64),
            Err(e) => return format!("阻塞等待期间客户端连接异常: {}", e),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn enter_pubsub_session<S>(
    ctx: &Arc<ProxyContext>,
    session: &mut ClientSession,
    spec: &CommandSpec,
    args: &[Bytes],
    keys: &[&[u8]],
    stream: &mut S,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    codec: &RespCodec,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<DispatchOutcome, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let is_sharded = spec.name == "ssubscribe";
    if is_sharded && keys.len() > 1 {
        ensure_same_shard(ctx.pool.as_ref(), keys)?;
    }

    let route_key = if is_sharded {
        keys.first().copied()
    } else {
        None
    };

    let target = ctx.pool.select_master_for_key(route_key)?;
    let io_timeout = target.node.io_timeout();
    let mut conn = target
        .node
        .checkout_dedicated(session.db, session.resp_version, false, None)
        .await
        .inspect_err(|e| {
            target.node.record_failure(&e.to_string(), &ctx.logger);
        })?;

    if let Err(err) = conn.send_raw_args(args, io_timeout).await {
        drop(conn);
        target.node.record_failure(&err.to_string(), &ctx.logger);
        return Err(err);
    }
    conn.set_state(ConnState::PubSub);
    let node = target.node;
    let (mut backend_read, mut backend_write) = conn.into_split();

    flush_write_buf(stream, write_buf, ctx)
        .await
        .map_err(ProxyError::Io)?;

    let mut active_subs: Option<i64> = None;

    loop {
        // Drain any already-buffered client commands before waiting in `select!`
        loop {
            let frame = match codec.decode(read_buf) {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(proto_err) => {
                    ctx.metrics.inc_errors();
                    let err_val = RespValue::error(proto_err.to_redis_error());
                    codec.encode(&err_val, session.resp_version, write_buf);
                    let _ = flush_write_buf(stream, write_buf, ctx).await;
                    return Ok(DispatchOutcome::CloseSession(format!(
                        "PubSub RESP 协议解析失败: {}",
                        proto_err
                    )));
                }
            };
            match handle_pubsub_client_frame(
                ctx,
                session,
                &frame,
                is_sharded,
                &mut backend_write,
                io_timeout,
                stream,
                write_buf,
                codec,
            )
            .await
            {
                PubSubClientStep::Continue => {}
                PubSubClientStep::Reset => {
                    session.reset(ctx.authority.default_rule().cloned());
                    let reset_val = RespValue::simple("RESET");
                    codec.encode(&reset_val, session.resp_version, write_buf);
                    ctx.metrics.inc_responses();
                    let _ = flush_write_buf(stream, write_buf, ctx).await;
                    return Ok(DispatchOutcome::PubSubEndedClean);
                }
                PubSubClientStep::Quit => {
                    return Ok(DispatchOutcome::Quit);
                }
                PubSubClientStep::BackendError(msg) => {
                    node.record_failure(&msg, &ctx.logger);
                    let err_val = RespValue::error(format!("ERR {}", msg));
                    codec.encode(&err_val, session.resp_version, write_buf);
                    let _ = flush_write_buf(stream, write_buf, ctx).await;
                    return Ok(DispatchOutcome::CloseSession(msg));
                }
            }
        }
        flush_write_buf(stream, write_buf, ctx)
            .await
            .map_err(ProxyError::Io)?;

        if active_subs == Some(0) && read_buf.is_empty() {
            return Ok(DispatchOutcome::PubSubEndedClean);
        }

        tokio::select! {
            backend_res = backend_read.read_next_frame(None) => {
                match backend_res {
                    Ok(Some(frame)) => {
                        if let Some(cnt) = extract_pubsub_sub_count(&frame) {
                            active_subs = Some(cnt);
                        }
                        codec.encode(&frame, session.resp_version, write_buf);
                        ctx.metrics.inc_responses();
                        if let Err(io_err) = flush_write_buf(stream, write_buf, ctx).await {
                            return Ok(DispatchOutcome::CloseSession(format!("PubSub 写回客户端失败: {}", io_err)));
                        }
                        if active_subs == Some(0) && read_buf.is_empty() {
                            return Ok(DispatchOutcome::PubSubEndedClean);
                        }
                    }
                    Ok(None) => {
                        let msg = format!("后端节点 {} 关闭了 PubSub 连接", node.addr);
                        node.record_failure(&msg, &ctx.logger);
                        let err_val = RespValue::error("ERR server connection close");
                        codec.encode(&err_val, session.resp_version, write_buf);
                        let _ = flush_write_buf(stream, write_buf, ctx).await;
                        return Ok(DispatchOutcome::CloseSession(msg));
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        node.record_failure(&msg, &ctx.logger);
                        let err_val = RespValue::error(err.to_redis_error());
                        codec.encode(&err_val, session.resp_version, write_buf);
                        let _ = flush_write_buf(stream, write_buf, ctx).await;
                        return Ok(DispatchOutcome::CloseSession(msg));
                    }
                }
            }
            client_res = stream.read_buf(read_buf) => {
                match client_res {
                    Ok(0) => {
                        return Ok(DispatchOutcome::CloseSession("PubSub 客户端断开连接".to_string()));
                    }
                    Ok(n) => {
                        ctx.metrics.add_recv_client_bytes(n as u64);
                        if read_buf.len() >= MAX_CLIENT_READ_BUF {
                            return Ok(DispatchOutcome::CloseSession("PubSub 客户端缓冲区超限".to_string()));
                        }
                    }
                    Err(io_err) => {
                        return Ok(DispatchOutcome::CloseSession(format!("PubSub 读取客户端失败: {}", io_err)));
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Ok(DispatchOutcome::CloseSession("代理服务优雅停机".to_string()));
                }
            }
        }
    }
}

enum PubSubClientStep {
    Continue,
    Reset,
    Quit,
    BackendError(String),
}

#[allow(clippy::too_many_arguments)]
async fn handle_pubsub_client_frame<S: AsyncWrite + Unpin>(
    ctx: &ProxyContext,
    session: &ClientSession,
    frame: &RespValue,
    is_sharded: bool,
    backend_write: &mut crate::pool::BackendWriteHalf,
    io_timeout: Duration,
    stream: &mut S,
    write_buf: &mut BytesMut,
    codec: &RespCodec,
) -> PubSubClientStep {
    let args = match frame.extract_command_args() {
        Ok(a) => a,
        Err(err) => {
            ctx.metrics.inc_errors();
            let err_val = RespValue::error(err.to_redis_error());
            codec.encode(&err_val, session.resp_version, write_buf);
            ctx.metrics.inc_responses();
            let _ = flush_write_buf(stream, write_buf, ctx).await;
            return PubSubClientStep::Continue;
        }
    };

    ctx.metrics.inc_requests();
    let cmd = String::from_utf8_lossy(&args[0]).to_ascii_lowercase();
    match cmd.as_str() {
        "quit" => PubSubClientStep::Quit,
        "reset" => PubSubClientStep::Reset,
        "subscribe" | "unsubscribe" | "psubscribe" | "punsubscribe" | "ssubscribe"
        | "sunsubscribe" | "ping" => {
            if let Some(spec) = ctx.commands.lookup(cmd.as_bytes()) {
                if let Err(err) = spec.validate_arity(args.len()) {
                    ctx.metrics.inc_errors();
                    let err_val = RespValue::error(err.to_redis_error());
                    codec.encode(&err_val, session.resp_version, write_buf);
                    ctx.metrics.inc_responses();
                    return PubSubClientStep::Continue;
                }
                if let Some(rule) = session.auth_rule.as_ref() {
                    if let Ok(keys) = ctx.commands.extract_keys(spec, &args) {
                        if let Err(err) =
                            Authority::check_permission(rule, required_auth_mode(spec.access), &keys)
                        {
                            ctx.metrics.inc_errors();
                            let err_val = RespValue::error(err.to_redis_error());
                            codec.encode(&err_val, session.resp_version, write_buf);
                            ctx.metrics.inc_responses();
                            return PubSubClientStep::Continue;
                        }
                        if is_sharded && keys.len() > 1 && ensure_same_shard(ctx.pool.as_ref(), &keys).is_err() {
                            ctx.metrics.inc_errors();
                            let err_val = RespValue::error("CROSSSLOT Keys in request don't hash to the same slot");
                            codec.encode(&err_val, session.resp_version, write_buf);
                            ctx.metrics.inc_responses();
                            return PubSubClientStep::Continue;
                        }
                    }
                }
            }
            if let Err(err) = backend_write.send_raw_args(&args, io_timeout).await {
                return PubSubClientStep::BackendError(err.to_string());
            }
            PubSubClientStep::Continue
        }
        other => {
            ctx.metrics.inc_errors();
            let err_val = RespValue::error(format!(
                "ERR Can't execute '{}': only (P|S)SUBSCRIBE / (P|S)UNSUBSCRIBE / PING / QUIT / RESET are allowed in this context",
                other
            ));
            codec.encode(&err_val, session.resp_version, write_buf);
            ctx.metrics.inc_responses();
            PubSubClientStep::Continue
        }
    }
}

fn extract_pubsub_sub_count(frame: &RespValue) -> Option<i64> {
    match frame {
        RespValue::Array(items) if items.len() >= 3 => {
            let kind = items[0].as_str()?;
            if is_sub_count_kind(kind) {
                items.last().and_then(|v| v.as_integer())
            } else {
                None
            }
        }
        RespValue::Push { kind, items } => {
            let kind_str = std::str::from_utf8(kind).ok()?;
            if kind_str.eq_ignore_ascii_case("pubsub") && items.len() >= 3 {
                let sub_kind = items[0].as_str()?;
                if is_sub_count_kind(sub_kind) {
                    items.last().and_then(|v| v.as_integer())
                } else {
                    None
                }
            } else if is_sub_count_kind(kind_str) && items.len() >= 2 {
                items.last().and_then(|v| v.as_integer())
            } else {
                None
            }
        }
        RespValue::Attributed { value, .. } => extract_pubsub_sub_count(value),
        _ => None,
    }
}

fn is_sub_count_kind(s: &str) -> bool {
    s.eq_ignore_ascii_case("subscribe")
        || s.eq_ignore_ascii_case("unsubscribe")
        || s.eq_ignore_ascii_case("psubscribe")
        || s.eq_ignore_ascii_case("punsubscribe")
        || s.eq_ignore_ascii_case("ssubscribe")
        || s.eq_ignore_ascii_case("sunsubscribe")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as StdHashMap;
    use tokio::net::TcpStream;

    use crate::config::model::{
        AuthRuleConf, AuthorityConf, ClusterPoolConf, CommonPoolConf, DistributionMode,
        HashAlgorithm, LatencyMonitorConf, ProxyConfig, RefreshMethod, ServerGroupConf,
        ServerNodeConf, ServerPoolConf, StandalonePoolConf, CommandFilterRule,
    };
    use crate::observability::latency::LatencyTracker;
    use crate::pool::build_server_pool;
    use crate::protocol::hash::key_slot;

    #[derive(Default)]
    struct MockShardState {
        kv: StdHashMap<Bytes, Bytes>,
        scripts: StdHashMap<String, Bytes>,
        scan_pages: Vec<(u64, Vec<Bytes>)>,
        scan_call: usize,
        last_asking: bool,
    }

    async fn spawn_mock_redis(
        version: &'static str,
        initial_kv: Vec<(&'static str, &'static str)>,
        scan_pages: Vec<(u64, Vec<&'static str>)>,
        redirect_target: Option<String>,
        readonly_err: bool,
        blocking_delay_ms: u64,
    ) -> (String, Arc<Mutex<MockShardState>>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let state = Arc::new(Mutex::new(MockShardState {
            kv: initial_kv
                .into_iter()
                .map(|(k, v)| (Bytes::from_static(k.as_bytes()), Bytes::from_static(v.as_bytes())))
                .collect(),
            scan_pages: scan_pages
                .into_iter()
                .map(|(c, ks)| {
                    (
                        c,
                        ks.into_iter()
                            .map(|k| Bytes::from_static(k.as_bytes()))
                            .collect(),
                    )
                })
                .collect(),
            ..Default::default()
        }));

        let state_bg = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&state_bg);
                let redir = redirect_target.clone();
                tokio::spawn(async move {
                    let codec = RespCodec::new();
                    let mut buf = BytesMut::with_capacity(4096);
                    let mut ver = RespVersion::Resp2;
                    let mut in_multi = false;
                    let mut queued: Vec<Vec<Bytes>> = Vec::new();
                    let mut asking_armed = false;

                    loop {
                        let Ok(n) = stream.read_buf(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        while let Ok(Some(frame)) = codec.decode(&mut buf) {
                            let Ok(args) = frame.extract_command_args() else {
                                break;
                            };
                            let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                            let mut out = BytesMut::new();

                            if in_multi && cmd != "EXEC" && cmd != "DISCARD" {
                                queued.push(args);
                                RespValue::simple("QUEUED").encode(ver, &mut out);
                                if stream.write_all(&out).await.is_err() {
                                    return;
                                }
                                continue;
                            }

                            let resp = match cmd.as_str() {
                                "HELLO" => {
                                    if args.get(1).map(|b| b.as_ref()) == Some(b"3") {
                                        ver = RespVersion::Resp3;
                                        RespValue::Map(vec![
                                            (RespValue::bulk("server"), RespValue::bulk("redis")),
                                            (RespValue::bulk("proto"), RespValue::Integer(3)),
                                        ])
                                    } else {
                                        RespValue::Array(vec![
                                            RespValue::bulk("server"),
                                            RespValue::bulk("redis"),
                                        ])
                                    }
                                }
                                "SELECT" => RespValue::ok(),
                                "PING" => RespValue::pong(),
                                "ASKING" => {
                                    asking_armed = true;
                                    st.lock().last_asking = true;
                                    RespValue::ok()
                                }
                                "INFO" => {
                                    let sec = args.get(1).map(|b| String::from_utf8_lossy(b).to_ascii_lowercase()).unwrap_or_default();
                                    if sec == "keyspace" {
                                        let len = st.lock().kv.len();
                                        RespValue::bulk(format!("# Keyspace\r\ndb0:keys={},expires=0,avg_ttl=0\r\n", len))
                                    } else {
                                        RespValue::bulk(format!(
                                            "# Server\r\nredis_version:{}\r\nredis_mode:standalone\r\nos:Linux\r\narch_bits:64\r\n",
                                            version
                                        ))
                                    }
                                }
                                "BLPOP" => {
                                    if blocking_delay_ms > 0 {
                                        tokio::time::sleep(Duration::from_millis(blocking_delay_ms)).await;
                                    }
                                    RespValue::Array(vec![
                                        RespValue::BulkString(args[1].clone()),
                                        RespValue::bulk("popped-item"),
                                    ])
                                }
                                "SUBSCRIBE" => {
                                    for (i, ch) in args[1..].iter().enumerate() {
                                        let ack = RespValue::Array(vec![
                                            RespValue::bulk("subscribe"),
                                            RespValue::BulkString(ch.clone()),
                                            RespValue::Integer((i + 1) as i64),
                                        ]);
                                        ack.encode(ver, &mut out);
                                    }
                                    let msg = RespValue::Array(vec![
                                        RespValue::bulk("message"),
                                        RespValue::BulkString(args[1].clone()),
                                        RespValue::bulk("hello-msg"),
                                    ]);
                                    msg.encode(ver, &mut out);
                                    if stream.write_all(&out).await.is_err() {
                                        return;
                                    }
                                    continue;
                                }
                                "UNSUBSCRIBE" => {
                                    let ch = args.get(1).cloned().unwrap_or_else(|| Bytes::from_static(b"ch1"));
                                    RespValue::Array(vec![
                                        RespValue::bulk("unsubscribe"),
                                        RespValue::BulkString(ch),
                                        RespValue::Integer(0),
                                    ])
                                }
                                _ if readonly_err && cmd == "SET" => {
                                    RespValue::error("READONLY You can't write against a read only replica.")
                                }
                                _ if redir.is_some() && !asking_armed && (cmd == "GET" || cmd == "SET") => {
                                    let target = redir.as_ref().unwrap();
                                    let slot = key_slot(&args[1]);
                                    if cmd == "GET" {
                                        RespValue::error(format!("ASK {} {}", slot, target))
                                    } else {
                                        RespValue::error(format!("MOVED {} {}", slot, target))
                                    }
                                }
                                _ => {
                                    asking_armed = false;
                                    execute_mock_cmd(&st, &cmd, &args, &mut in_multi, &mut queued)
                                }
                            };
                            resp.encode(ver, &mut out);
                            if stream.write_all(&out).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });

        (addr, state, handle)
    }

    fn execute_mock_cmd(
        st: &Arc<Mutex<MockShardState>>,
        cmd: &str,
        args: &[Bytes],
        in_multi: &mut bool,
        queued: &mut Vec<Vec<Bytes>>,
    ) -> RespValue {
        let mut g = st.lock();
        match cmd {
            "MULTI" => {
                *in_multi = true;
                queued.clear();
                RespValue::ok()
            }
            "DISCARD" => {
                *in_multi = false;
                queued.clear();
                RespValue::ok()
            }
            "EXEC" => {
                *in_multi = false;
                let batch = std::mem::take(queued);
                let mut results = Vec::with_capacity(batch.len());
                for item in batch {
                    let sub_cmd = String::from_utf8_lossy(&item[0]).to_ascii_uppercase();
                    results.push(execute_mock_single(&mut g, &sub_cmd, &item));
                }
                RespValue::Array(results)
            }
            "WATCH" | "UNWATCH" => RespValue::ok(),
            other => execute_mock_single(&mut g, other, args),
        }
    }

    fn execute_mock_single(g: &mut MockShardState, cmd: &str, args: &[Bytes]) -> RespValue {
        match cmd {
            "SET" => {
                g.kv.insert(args[1].clone(), args[2].clone());
                RespValue::ok()
            }
            "GET" => match g.kv.get(&args[1]) {
                Some(v) => RespValue::BulkString(v.clone()),
                None => RespValue::Null,
            },
            "MSET" => {
                for pair in args[1..].chunks_exact(2) {
                    g.kv.insert(pair[0].clone(), pair[1].clone());
                }
                RespValue::ok()
            }
            "MSETNX" => {
                let any_exists = args[1..].chunks_exact(2).any(|p| g.kv.contains_key(&p[0]));
                if any_exists {
                    RespValue::Integer(0)
                } else {
                    for pair in args[1..].chunks_exact(2) {
                        g.kv.insert(pair[0].clone(), pair[1].clone());
                    }
                    RespValue::Integer(1)
                }
            }
            "MGET" => {
                let vals = args[1..]
                    .iter()
                    .map(|k| match g.kv.get(k) {
                        Some(v) => RespValue::BulkString(v.clone()),
                        None => RespValue::Null,
                    })
                    .collect();
                RespValue::Array(vals)
            }
            "DEL" | "UNLINK" => {
                let mut cnt = 0i64;
                for k in &args[1..] {
                    if g.kv.remove(k).is_some() {
                        cnt += 1;
                    }
                }
                RespValue::Integer(cnt)
            }
            "EXISTS" => {
                let cnt = args[1..].iter().filter(|k| g.kv.contains_key(*k)).count() as i64;
                RespValue::Integer(cnt)
            }
            "DBSIZE" => RespValue::Integer(g.kv.len() as i64),
            "KEYS" => {
                let items = g.kv.keys().cloned().map(RespValue::BulkString).collect();
                RespValue::Array(items)
            }
            "FLUSHDB" | "FLUSHALL" => {
                g.kv.clear();
                RespValue::ok()
            }
            "SCAN" => {
                if g.scan_pages.is_empty() {
                    RespValue::Array(vec![RespValue::bulk("0"), RespValue::Array(Vec::new())])
                } else {
                    let idx = g.scan_call.min(g.scan_pages.len() - 1);
                    g.scan_call += 1;
                    let (next_cur, ref keys) = g.scan_pages[idx];
                    RespValue::Array(vec![
                        RespValue::bulk(next_cur.to_string()),
                        RespValue::Array(keys.iter().cloned().map(RespValue::BulkString).collect()),
                    ])
                }
            }
            "EVAL" | "EVAL_RO" => RespValue::Integer(args.len() as i64),
            "FCALL" | "FCALL_RO" => RespValue::bulk("fcall-ok"),
            "SCRIPT" => {
                let sub = String::from_utf8_lossy(&args[1]).to_ascii_uppercase();
                match sub.as_str() {
                    "LOAD" => {
                        g.scripts.insert("deadbeef".to_string(), args[2].clone());
                        RespValue::bulk("deadbeef")
                    }
                    "EXISTS" => RespValue::Array(
                        args[2..]
                            .iter()
                            .map(|s| {
                                let k = String::from_utf8_lossy(s).into_owned();
                                RespValue::Integer(i64::from(g.scripts.contains_key(&k)))
                            })
                            .collect(),
                    ),
                    _ => RespValue::ok(),
                }
            }
            "FUNCTION" => {
                let sub = String::from_utf8_lossy(&args[1]).to_ascii_uppercase();
                match sub.as_str() {
                    "LOAD" => RespValue::bulk("mylib"),
                    "LIST" => RespValue::Array(Vec::new()),
                    _ => RespValue::ok(),
                }
            }
            _ => RespValue::ok(),
        }
    }

    async fn send_client_cmd(
        stream: &mut TcpStream,
        read_buf: &mut BytesMut,
        ver: RespVersion,
        args: &[&[u8]],
    ) -> RespValue {
        let mut out = BytesMut::new();
        RespValue::command(args).encode(ver, &mut out);
        stream.write_all(&out).await.unwrap();
        stream.flush().await.unwrap();
        read_one_client_reply(stream, read_buf).await
    }

    async fn read_one_client_reply(stream: &mut TcpStream, read_buf: &mut BytesMut) -> RespValue {
        let codec = RespCodec::new();
        loop {
            if let Some(frame) = codec.decode_resp(read_buf).unwrap() {
                return frame;
            }
            let n = stream.read_buf(read_buf).await.unwrap();
            assert!(n > 0, "proxy closed connection unexpectedly");
        }
    }

    async fn start_proxy_with_cfg(
        cfg: ProxyConfig,
    ) -> (
        String,
        Arc<ProxyContext>,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<Result<(), ProxyError>>,
    ) {
        let logger = Arc::new(OpsLogger::stdout_default());
        let metrics = Arc::new(ProxyMetrics::new(LatencyTracker::from_configs(
            &cfg.latency_monitors,
        )));
        let pool = build_server_pool(&cfg, Arc::clone(&logger), Arc::clone(&metrics))
            .await
            .unwrap();
        let authority = Arc::new(Authority::from_config(&cfg.authority));
        let commands = Arc::new(CommandTable::new());
        let ctx = Arc::new(ProxyContext::new(
            Arc::new(cfg),
            pool,
            authority,
            commands,
            logger,
            metrics,
        ));

        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let ctx_srv = Arc::clone(&ctx);
        let handle = tokio::spawn(async move {
            serve_until(ctx_srv, async move {
                let _ = rx.await;
            })
            .await
        });

        // Wait briefly for ephemeral port assignment
        for _ in 0..50 {
            let p = ctx.listen_port();
            if p != 0 {
                return (format!("127.0.0.1:{}", p), ctx, tx, handle);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("proxy failed to bind in time");
    }

    #[tokio::test]
    async fn admin_redis7_handshake_navicat_and_auth_acls() {
        let (backend_addr, _, backend_handle) =
            spawn_mock_redis("7.4.11", vec![("k1", "v1")], vec![], None, false, 0).await;

        let mut cfg = ProxyConfig::default();
        cfg.bind = "127.0.0.1:0".to_string();
        cfg.authority = AuthorityConf {
            rules: vec![
                AuthRuleConf {
                    password: Some("writer-pwd".to_string()),
                    mode: AuthMode::Write,
                    key_prefix: vec!["app:".to_string()],
                    read_key_prefix: vec![],
                    write_key_prefix: vec![],
                },
                AuthRuleConf {
                    password: Some("admin-pwd".to_string()),
                    mode: AuthMode::Admin,
                    key_prefix: vec![],
                    read_key_prefix: vec![],
                    write_key_prefix: vec![],
                },
            ],
        };
        cfg.server_pool = ServerPoolConf::Standalone(StandalonePoolConf {
            common: CommonPoolConf {
                databases: 16,
                ..CommonPoolConf::default()
            },
            refresh_method: RefreshMethod::Fixed,
            groups: vec![ServerGroupConf {
                name: "g0".to_string(),
                servers: vec![ServerNodeConf {
                    password: None,
                    addr: backend_addr,
                }],
            }],
            ..StandalonePoolConf::default()
        });
        cfg.latency_monitors = vec![LatencyMonitorConf {
            name: "all".to_string(),
            command_rules: vec![CommandFilterRule::IncludeAll],
            time_spans_us: vec![100, 1000],
        }];

        let (proxy_addr, ctx, shutdown_tx, srv_handle) = start_proxy_with_cfg(cfg).await;
        let mut client = TcpStream::connect(&proxy_addr).await.unwrap();
        let mut buf = BytesMut::new();

        // Unauthenticated PING -> NOAUTH
        let r = send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"PING"]).await;
        assert!(r.as_str().unwrap().starts_with("NOAUTH"));

        // Invalid HELLO version -> NOPROTO
        let r = send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"HELLO", b"4"]).await;
        assert_eq!(r.as_str().unwrap(), "NOPROTO unsupported protocol version");

        // Wrong HELLO AUTH -> WRONGPASS
        let r = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp2,
            &[b"HELLO", b"3", b"AUTH", b"default", b"badpwd"],
        )
        .await;
        assert!(r.as_str().unwrap().starts_with("WRONGPASS"));
        assert_eq!(ctx.metrics.auth_failures_total.load(Ordering::Relaxed), 1);

        // Valid HELLO 3 AUTH default writer-pwd SETNAME navicat
        let r = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp2,
            &[b"HELLO", b"3", b"AUTH", b"default", b"writer-pwd", b"SETNAME", b"navicat"],
        )
        .await;
        let RespValue::Map(pairs) = r else {
            panic!("HELLO 3 must return RESP3 Map, got {:?}", r);
        };
        let ver_entry = pairs.iter().find(|(k, _)| k.as_str() == Some("version")).unwrap();
        assert_eq!(ver_entry.1.as_str(), Some("7.4.11"));

        // CLIENT SETINFO & CONFIG GET databases permitted for write/read clients
        assert_eq!(
            send_client_cmd(
                &mut client,
                &mut buf,
                RespVersion::Resp3,
                &[b"CLIENT", b"SETINFO", b"LIB-NAME", b"go-redis"],
            )
            .await,
            RespValue::ok()
        );
        let db_cfg = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp3,
            &[b"CONFIG", b"GET", b"databases"],
        )
        .await;
        assert!(matches!(db_cfg, RespValue::Map(_)));

        // Non-databases CONFIG denied for write user
        let denied = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp3,
            &[b"CONFIG", b"SET", b"SlowLogThresholdMs", b"50"],
        )
        .await;
        assert!(denied.is_error());

        // Upgrade with 2-arg AUTH default admin-pwd
        assert_eq!(
            send_client_cmd(
                &mut client,
                &mut buf,
                RespVersion::Resp3,
                &[b"AUTH", b"default", b"admin-pwd"],
            )
            .await,
            RespValue::ok()
        );
        assert_eq!(
            send_client_cmd(
                &mut client,
                &mut buf,
                RespVersion::Resp3,
                &[b"CONFIG", b"SET", b"SlowLogThresholdMs", b"50"],
            )
            .await,
            RespValue::ok()
        );

        // INFO puts # Server with 7.4.11 first, INFO keyspace forwards to master
        let info = send_client_cmd(&mut client, &mut buf, RespVersion::Resp3, &[b"INFO"]).await;
        let info_str = info.as_str().unwrap();
        assert!(info_str.starts_with("# Server\r\nredis_version:7.4.11\r\n"));
        assert!(info_str.contains("# Proxy\r\n"));
        assert!(info_str.contains("# Stats\r\n"));
        assert!(info_str.contains("# Servers\r\n"));

        let ks = send_client_cmd(&mut client, &mut buf, RespVersion::Resp3, &[b"INFO", b"keyspace"]).await;
        assert!(ks.as_str().unwrap().contains("db0:keys=1"));

        // COMMAND & COMMAND COUNT
        let cnt = send_client_cmd(&mut client, &mut buf, RespVersion::Resp3, &[b"COMMAND", b"COUNT"]).await;
        assert!(cnt.as_integer().unwrap() >= 200);
        let cmd_info = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp3,
            &[b"COMMAND", b"INFO", b"GET"],
        )
        .await;
        assert!(matches!(cmd_info, RespValue::Array(items) if items.len() == 1 && !items[0].is_null()));

        // HELLO 2 downgrade returns flattened array
        let h2 = send_client_cmd(&mut client, &mut buf, RespVersion::Resp3, &[b"HELLO", b"2"]).await;
        assert!(matches!(h2, RespValue::Array(items) if items.len() == 14));

        // QUIT closes cleanly
        assert_eq!(
            send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"QUIT"]).await,
            RespValue::ok()
        );

        let _ = shutdown_tx.send(());
        srv_handle.await.unwrap().unwrap();
        backend_handle.abort();
    }

    #[tokio::test]
    async fn multi_shard_split_merge_scan_and_script_broadcast() {
        let (addr0, state0, h0) = spawn_mock_redis(
            "7.4.11",
            vec![],
            vec![(10, vec!["k0a"]), (0, vec!["k0b"])],
            None,
            false,
            0,
        )
        .await;
        let (addr1, state1, h1) =
            spawn_mock_redis("7.4.11", vec![], vec![(0, vec!["k1a"])], None, false, 0).await;

        let mut cfg = ProxyConfig::default();
        cfg.bind = "127.0.0.1:0".to_string();
        cfg.server_pool = ServerPoolConf::Standalone(StandalonePoolConf {
            common: CommonPoolConf::default(),
            refresh_method: RefreshMethod::Fixed,
            hash: Some(HashAlgorithm::Atol),
            hash_tag: Some("{}".to_string()),
            distribution: Some(DistributionMode::Modula),
            sentinel_password: None,
            sentinels: vec![],
            groups: vec![
                ServerGroupConf {
                    name: "g0".to_string(),
                    servers: vec![ServerNodeConf {
                        password: None,
                        addr: addr0,
                    }],
                },
                ServerGroupConf {
                    name: "g1".to_string(),
                    servers: vec![ServerNodeConf {
                        password: None,
                        addr: addr1,
                    }],
                },
            ],
        });

        let (proxy_addr, _, shutdown_tx, srv_handle) = start_proxy_with_cfg(cfg).await;
        let mut client = TcpStream::connect(&proxy_addr).await.unwrap();
        let mut buf = BytesMut::new();

        // With Atol + Modula(2): key "10" -> group 0, key "11" -> group 1, key "12" -> group 0
        let mset = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp2,
            &[b"MSET", b"10", b"v10", b"11", b"v11", b"12", b"v12"],
        )
        .await;
        assert_eq!(mset, RespValue::ok());
        assert_eq!(state0.lock().kv.len(), 2);
        assert_eq!(state1.lock().kv.len(), 1);

        // MGET across shards preserves original argument order
        let mget = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp2,
            &[b"MGET", b"11", b"10", b"missing", b"12"],
        )
        .await;
        assert_eq!(
            mget,
            RespValue::Array(vec![
                RespValue::bulk("v11"),
                RespValue::bulk("v10"),
                RespValue::Null,
                RespValue::bulk("v12"),
            ])
        );

        // MSETNX across shards returns CROSSSLOT
        let msetnx = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp2,
            &[b"MSETNX", b"10", b"x", b"11", b"y"],
        )
        .await;
        assert!(msetnx.as_str().unwrap().starts_with("CROSSSLOT"));

        // DBSIZE sums across both shards
        assert_eq!(
            send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"DBSIZE"]).await,
            RespValue::Integer(3)
        );

        // 128-bit SCAN: group 0 page1 -> cur 10, group 0 page2 -> (1 << 112), group 1 -> "0"
        let s1 = send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"SCAN", b"0"]).await;
        let RespValue::Array(p1) = s1 else { panic!() };
        assert_eq!(p1[0].as_str(), Some("10"));

        let s2 = send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"SCAN", b"10"]).await;
        let RespValue::Array(p2) = s2 else { panic!() };
        let expected_g1 = (1u128 << 112).to_string();
        assert_eq!(p2[0].as_str(), Some(expected_g1.as_str()));

        let s3 = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp2,
            &[b"SCAN", expected_g1.as_bytes()],
        )
        .await;
        let RespValue::Array(p3) = s3 else { panic!() };
        assert_eq!(p3[0].as_str(), Some("0"));

        // SCRIPT LOAD broadcasts to all masters; EVAL checks same shard
        let sha = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp2,
            &[b"SCRIPT", b"LOAD", b"return 1"],
        )
        .await;
        assert_eq!(sha.as_str(), Some("deadbeef"));
        assert!(state0.lock().scripts.contains_key("deadbeef"));
        assert!(state1.lock().scripts.contains_key("deadbeef"));

        let eval_cross = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp2,
            &[b"EVAL", b"return 1", b"2", b"10", b"11"],
        )
        .await;
        assert!(eval_cross.as_str().unwrap().starts_with("CROSSSLOT"));

        let eval_same = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp2,
            &[b"EVAL", b"return 1", b"2", b"10", b"12"],
        )
        .await;
        assert_eq!(eval_same, RespValue::Integer(5));

        // DEL splits and sums across shards
        assert_eq!(
            send_client_cmd(
                &mut client,
                &mut buf,
                RespVersion::Resp2,
                &[b"DEL", b"10", b"11", b"12"],
            )
            .await,
            RespValue::Integer(3)
        );

        let _ = shutdown_tx.send(());
        srv_handle.await.unwrap().unwrap();
        h0.abort();
        h1.abort();
    }

    #[tokio::test]
    async fn transaction_pubsub_blocking_and_pipelining() {
        let (backend_addr, _, backend_handle) =
            spawn_mock_redis("7.4.11", vec![], vec![], None, false, 150).await;

        let mut cfg = ProxyConfig::default();
        cfg.bind = "127.0.0.1:0".to_string();
        cfg.server_pool = ServerPoolConf::Standalone(StandalonePoolConf {
            common: CommonPoolConf {
                server_timeout: Duration::from_millis(50),
                ..CommonPoolConf::default()
            },
            refresh_method: RefreshMethod::Fixed,
            groups: vec![ServerGroupConf {
                name: "g0".to_string(),
                servers: vec![ServerNodeConf {
                    password: None,
                    addr: backend_addr,
                }],
            }],
            ..StandalonePoolConf::default()
        });

        let (proxy_addr, _, shutdown_tx, srv_handle) = start_proxy_with_cfg(cfg).await;
        let mut client = TcpStream::connect(&proxy_addr).await.unwrap();
        let mut buf = BytesMut::new();

        // Pipelined SET + GET on distinct & same keys
        let mut pipe = BytesMut::new();
        RespValue::command(&[b"SET", b"p1", b"v1"]).encode(RespVersion::Resp2, &mut pipe);
        RespValue::command(&[b"SET", b"p2", b"v2"]).encode(RespVersion::Resp2, &mut pipe);
        RespValue::command(&[b"GET", b"p1"]).encode(RespVersion::Resp2, &mut pipe);
        client.write_all(&pipe).await.unwrap();
        client.flush().await.unwrap();
        assert_eq!(read_one_client_reply(&mut client, &mut buf).await, RespValue::ok());
        assert_eq!(read_one_client_reply(&mut client, &mut buf).await, RespValue::ok());
        assert_eq!(
            read_one_client_reply(&mut client, &mut buf).await,
            RespValue::bulk("v1")
        );

        // Transaction: MULTI -> SET -> GET -> EXEC
        assert_eq!(
            send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"MULTI"]).await,
            RespValue::ok()
        );
        assert_eq!(
            send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"SET", b"tx", b"99"]).await,
            RespValue::simple("QUEUED")
        );
        assert_eq!(
            send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"GET", b"tx"]).await,
            RespValue::simple("QUEUED")
        );
        assert_eq!(
            send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"EXEC"]).await,
            RespValue::Array(vec![RespValue::ok(), RespValue::bulk("99")])
        );

        // Blocking command exceeds ServerTimeout (50ms) without timing out (backend waits 150ms)
        let blpop = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp2,
            &[b"BLPOP", b"mylist", b"5"],
        )
        .await;
        assert_eq!(
            blpop,
            RespValue::Array(vec![RespValue::bulk("mylist"), RespValue::bulk("popped-item")])
        );

        // PubSub: SUBSCRIBE -> receives subscribe + message -> UNSUBSCRIBE -> returns to Pooled
        let mut sub_out = BytesMut::new();
        RespValue::command(&[b"SUBSCRIBE", b"ch1"]).encode(RespVersion::Resp2, &mut sub_out);
        client.write_all(&sub_out).await.unwrap();
        client.flush().await.unwrap();

        let sub_ack = read_one_client_reply(&mut client, &mut buf).await;
        assert_eq!(
            sub_ack,
            RespValue::Array(vec![
                RespValue::bulk("subscribe"),
                RespValue::bulk("ch1"),
                RespValue::Integer(1),
            ])
        );
        let pub_msg = read_one_client_reply(&mut client, &mut buf).await;
        assert_eq!(
            pub_msg,
            RespValue::Array(vec![
                RespValue::bulk("message"),
                RespValue::bulk("ch1"),
                RespValue::bulk("hello-msg"),
            ])
        );

        let unsub = send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"UNSUBSCRIBE", b"ch1"]).await;
        assert_eq!(
            unsub,
            RespValue::Array(vec![
                RespValue::bulk("unsubscribe"),
                RespValue::bulk("ch1"),
                RespValue::Integer(0),
            ])
        );

        // Back in Pooled mode!
        assert_eq!(
            send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"PING"]).await,
            RespValue::pong()
        );

        let _ = shutdown_tx.send(());
        srv_handle.await.unwrap().unwrap();
        backend_handle.abort();
    }

    #[tokio::test]
    async fn cluster_moved_and_ask_transparent_redirects() {
        let (addr_b, state_b, hb) =
            spawn_mock_redis("7.4.11", vec![("foo", "from-b")], vec![], None, false, 0).await;
        let (addr_a, _, ha) =
            spawn_mock_redis("7.4.11", vec![], vec![], Some(addr_b.clone()), false, 0).await;

        let logger = Arc::new(OpsLogger::stdout_default());
        let metrics = Arc::new(ProxyMetrics::default());
        let mut cfg = ProxyConfig::default();
        cfg.bind = "127.0.0.1:0".to_string();
        cfg.server_pool = ServerPoolConf::Cluster(ClusterPoolConf {
            common: CommonPoolConf::default(),
            servers: vec![ServerNodeConf {
                password: None,
                addr: addr_a.clone(),
            }],
        });

        let pool = crate::pool::ClusterServerPool::from_config(
            match &cfg.server_pool {
                ServerPoolConf::Cluster(c) => c,
                _ => unreachable!(),
            },
            Arc::new(crate::pool::DataCenterRouter::default()),
            Arc::clone(&logger),
            Arc::clone(&metrics),
        )
        .unwrap();

        // Manually point all slots to node A so node A redirects to node B
        use crate::pool::ParsedClusterNode;
        pool.apply_parsed_topology(&[ParsedClusterNode {
            id: "node-a".to_string(),
            addr: addr_a,
            is_myself: true,
            is_master: true,
            is_slave: false,
            is_failed: false,
            is_unusable: false,
            link_connected: true,
            master_id: None,
            slot_ranges: vec![(0, 16383)],
        }]);

        let ctx = Arc::new(ProxyContext::new(
            Arc::new(cfg),
            Arc::new(pool),
            Arc::new(Authority::allow_all()),
            Arc::new(CommandTable::new()),
            logger,
            Arc::clone(&metrics),
        ));

        let (tx, rx) = tokio::sync::oneshot::channel();
        let ctx_srv = Arc::clone(&ctx);
        let srv_handle = tokio::spawn(async move {
            serve_until(ctx_srv, async move {
                let _ = rx.await;
            })
            .await
        });

        for _ in 0..50 {
            if ctx.listen_port() != 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let proxy_addr = format!("127.0.0.1:{}", ctx.listen_port());
        let mut client = TcpStream::connect(&proxy_addr).await.unwrap();
        let mut buf = BytesMut::new();

        // GET foo triggers ASK -> ASKING + GET on node B
        let r = send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"GET", b"foo"]).await;
        assert_eq!(r, RespValue::bulk("from-b"));
        assert!(state_b.lock().last_asking);

        // SET foo bar triggers MOVED -> updates slot map and writes to node B
        let w = send_client_cmd(&mut client, &mut buf, RespVersion::Resp2, &[b"SET", b"foo", b"bar"]).await;
        assert_eq!(w, RespValue::ok());
        assert_eq!(
            state_b.lock().kv.get(&Bytes::from_static(b"foo")),
            Some(&Bytes::from_static(b"bar"))
        );
        assert!(metrics.cluster_redirects_total.load(Ordering::Relaxed) >= 2);

        let _ = tx.send(());
        srv_handle.await.unwrap().unwrap();
        ha.abort();
        hb.abort();
    }

    #[tokio::test]
    async fn readonly_error_triggers_refresh_and_master_retry() {
        let (addr_new_master, state_new, h_new) =
            spawn_mock_redis("7.4.11", vec![], vec![], None, false, 0).await;
        let (addr_old_master, _, h_old) =
            spawn_mock_redis("7.4.11", vec![], vec![], None, true, 0).await;

        let logger = Arc::new(OpsLogger::stdout_default());
        let metrics = Arc::new(ProxyMetrics::default());
        let mut cfg = ProxyConfig::default();
        cfg.bind = "127.0.0.1:0".to_string();
        cfg.server_pool = ServerPoolConf::Cluster(ClusterPoolConf {
            common: CommonPoolConf::default(),
            servers: vec![ServerNodeConf {
                password: None,
                addr: addr_old_master.clone(),
            }],
        });

        let pool = Arc::new(
            crate::pool::ClusterServerPool::from_config(
                match &cfg.server_pool {
                    ServerPoolConf::Cluster(c) => c,
                    _ => unreachable!(),
                },
                Arc::new(crate::pool::DataCenterRouter::default()),
                Arc::clone(&logger),
                Arc::clone(&metrics),
            )
            .unwrap(),
        );

        use crate::pool::ParsedClusterNode;
        pool.apply_parsed_topology(&[ParsedClusterNode {
            id: "old-m".to_string(),
            addr: addr_old_master,
            is_myself: true,
            is_master: true,
            is_slave: false,
            is_failed: false,
            is_unusable: false,
            link_connected: true,
            master_id: None,
            slot_ranges: vec![(0, 16383)],
        }]);

        let pool_dyn: Arc<dyn ServerPool> = Arc::clone(&pool) as Arc<dyn ServerPool>;
        let ctx = Arc::new(ProxyContext::new(
            Arc::new(cfg),
            pool_dyn,
            Arc::new(Authority::allow_all()),
            Arc::new(CommandTable::new()),
            logger,
            metrics,
        ));

        let (tx, rx) = tokio::sync::oneshot::channel();
        let ctx_srv = Arc::clone(&ctx);
        let srv_handle = tokio::spawn(async move {
            serve_until(ctx_srv, async move {
                let _ = rx.await;
            })
            .await
        });

        for _ in 0..50 {
            if ctx.listen_port() != 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let proxy_addr = format!("127.0.0.1:{}", ctx.listen_port());

        // Simulate topology updating to new master right as -READONLY hits
        let pool_flip = Arc::clone(&pool);
        let addr_new_clone = addr_new_master.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            pool_flip.apply_parsed_topology(&[ParsedClusterNode {
                id: "new-m".to_string(),
                addr: addr_new_clone,
                is_myself: true,
                is_master: true,
                is_slave: false,
                is_failed: false,
                is_unusable: false,
                link_connected: true,
                master_id: None,
                slot_ranges: vec![(0, 16383)],
            }]);
        });

        let mut client = TcpStream::connect(&proxy_addr).await.unwrap();
        let mut buf = BytesMut::new();
        let w = send_client_cmd(
            &mut client,
            &mut buf,
            RespVersion::Resp2,
            &[b"SET", b"ro-k", b"ro-v"],
        )
        .await;
        assert_eq!(w, RespValue::ok());
        assert_eq!(
            state_new.lock().kv.get(&Bytes::from_static(b"ro-k")),
            Some(&Bytes::from_static(b"ro-v"))
        );

        let _ = tx.send(());
        srv_handle.await.unwrap().unwrap();
        h_old.abort();
        h_new.abort();
    }
}
