use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Local, Timelike};
use parking_lot::Mutex;

use crate::config::model::{LogRotateConfig, ProxyConfig};
use crate::error::ProxyError;

/// Standard operational Chinese log category constants.
pub mod category {
    pub const STARTUP: &str = "启动";
    pub const CONFIG: &str = "配置";
    pub const AUTH: &str = "鉴权";
    pub const BACKEND_CONN: &str = "后端连接";
    pub const BACKEND_FAILURE: &str = "后端故障";
    pub const BACKEND_RECOVERY: &str = "后端恢复";
    pub const SENTINEL: &str = "哨兵";
    pub const SENTINEL_SWITCH: &str = "哨兵切换";
    pub const CLUSTER: &str = "集群";
    pub const CLUSTER_SLOT: &str = "集群槽位";
    pub const CLIENT: &str = "客户端";
    pub const STATUS: &str = "运行状态";
    pub const CONN_ERROR: &str = "连接异常";
    pub const SLOW_QUERY: &str = "慢查询";
    pub const CONFIG_CHANGE: &str = "配置变更";
    pub const OPS_HINT: &str = "运维提示";
    pub const SHUTDOWN: &str = "关停";
}

/// Log severity levels matching Predixy runtime sampling controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    Verb = 0,
    Debug = 1,
    Info = 2,
    Notice = 3,
    Warn = 4,
    Error = 5,
}

impl LogLevel {
    pub fn index(self) -> usize {
        self as usize
    }

    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Verb => "VERB",
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Notice => "NOTICE",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        }
    }

    /// Parses a Predixy `CONFIG` sample key such as `LogVerbSample` or `LogInfoSample`.
    pub fn from_sample_config_key(key: &str) -> Option<Self> {
        if key.eq_ignore_ascii_case("LogVerbSample") {
            Some(LogLevel::Verb)
        } else if key.eq_ignore_ascii_case("LogDebugSample") {
            Some(LogLevel::Debug)
        } else if key.eq_ignore_ascii_case("LogInfoSample") {
            Some(LogLevel::Info)
        } else if key.eq_ignore_ascii_case("LogNoticeSample") {
            Some(LogLevel::Notice)
        } else if key.eq_ignore_ascii_case("LogWarnSample") {
            Some(LogLevel::Warn)
        } else if key.eq_ignore_ascii_case("LogErrorSample") {
            Some(LogLevel::Error)
        } else {
            None
        }
    }
}

struct RotatingFileSink {
    base_path: PathBuf,
    stem: String,
    rotate: Option<LogRotateConfig>,
    file: File,
    current_path: PathBuf,
    current_bytes: u64,
    last_rotate_bucket: i64,
    same_sec_seq: u32,
}

impl RotatingFileSink {
    fn open(path: &Path, rotate: Option<LogRotateConfig>) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let path_str = path.to_string_lossy().into_owned();
        let stem = if rotate.is_some()
            && path_str.len() > 4
            && path_str
                .get(path_str.len() - 4..)
                .is_some_and(|ext| ext.eq_ignore_ascii_case(".log"))
        {
            path_str[..path_str.len() - 4].to_string()
        } else {
            path_str
        };

        let now = Local::now();
        let bucket = Self::compute_bucket(now, rotate.as_ref());
        let target_path = Self::format_target_path(path, &stem, rotate.as_ref(), now, 0);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target_path)?;
        let current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);

        Ok(Self {
            base_path: path.to_path_buf(),
            stem,
            rotate,
            file,
            current_path: target_path,
            current_bytes,
            last_rotate_bucket: bucket,
            same_sec_seq: 0,
        })
    }

    fn compute_bucket(now: DateTime<Local>, rotate: Option<&LogRotateConfig>) -> i64 {
        let Some(rot) = rotate else {
            return 0;
        };
        let Some(interval) = rot.interval else {
            return 0;
        };
        let secs = interval.as_secs() as i64;
        if secs <= 0 {
            return 0;
        }
        let ts = now.timestamp();
        let midnight = ts - (now.num_seconds_from_midnight() as i64);
        midnight + ((ts - midnight) / secs) * secs
    }

    fn format_target_path(
        base_path: &Path,
        stem: &str,
        rotate: Option<&LogRotateConfig>,
        now: DateTime<Local>,
        seq: u32,
    ) -> PathBuf {
        let Some(rot) = rotate else {
            return base_path.to_path_buf();
        };

        let fmt = if rot.max_bytes.is_some() {
            "%Y%m%d%H%M%S"
        } else if let Some(interval) = rot.interval {
            let secs = interval.as_secs();
            if secs >= 86_400 {
                "%Y%m%d"
            } else if secs >= 3_600 {
                "%Y%m%d%H"
            } else {
                "%Y%m%d%H%M"
            }
        } else {
            return base_path.to_path_buf();
        };

        let ts_part = now.format(fmt).to_string();
        if seq == 0 {
            PathBuf::from(format!("{}.{}.log", stem, ts_part))
        } else {
            PathBuf::from(format!("{}.{}.{}.log", stem, ts_part, seq))
        }
    }

    fn maybe_rotate(&mut self, now: DateTime<Local>) -> io::Result<()> {
        let Some(rot) = &self.rotate else {
            return Ok(());
        };

        let size_exceeded = rot
            .max_bytes
            .is_some_and(|limit| limit > 0 && self.current_bytes >= limit);
        let current_bucket = Self::compute_bucket(now, Some(rot));
        let time_elapsed = rot.interval.is_some() && current_bucket > self.last_rotate_bucket;

        if !size_exceeded && !time_elapsed {
            return Ok(());
        }

        let mut candidate = Self::format_target_path(
            &self.base_path,
            &self.stem,
            Some(rot),
            now,
            0,
        );
        if candidate == self.current_path {
            self.same_sec_seq = self.same_sec_seq.saturating_add(1);
            candidate = Self::format_target_path(
                &self.base_path,
                &self.stem,
                Some(rot),
                now,
                self.same_sec_seq,
            );
        } else {
            self.same_sec_seq = 0;
        }

        let new_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&candidate)?;
        let new_bytes = new_file.metadata().map(|m| m.len()).unwrap_or(0);
        let _ = self.file.flush();
        self.file = new_file;
        self.current_path = candidate;
        self.current_bytes = new_bytes;
        self.last_rotate_bucket = current_bucket;
        Ok(())
    }

    fn write_line(&mut self, line: &str, now: DateTime<Local>) -> io::Result<()> {
        self.maybe_rotate(now)?;
        let bytes = line.as_bytes();
        self.file.write_all(bytes)?;
        self.file.flush()?;
        self.current_bytes = self.current_bytes.saturating_add(bytes.len() as u64);
        Ok(())
    }
}

enum LogSink {
    Stdout,
    File(RotatingFileSink),
    Memory(Arc<Mutex<Vec<String>>>),
}

impl LogSink {
    fn write_line(&mut self, line: &str, now: DateTime<Local>) {
        match self {
            LogSink::Stdout => {
                let mut stdout = io::stdout().lock();
                let _ = stdout.write_all(line.as_bytes());
                let _ = stdout.flush();
            }
            LogSink::File(f) => {
                if let Err(err) = f.write_line(line, now) {
                    let mut stderr = io::stderr().lock();
                    let _ = writeln!(stderr, "写入日志文件失败: {}", err);
                }
            }
            LogSink::Memory(buf) => {
                buf.lock().push(line.to_string());
            }
        }
    }

    fn current_file_path(&self) -> Option<PathBuf> {
        match self {
            LogSink::File(f) => Some(f.current_path.clone()),
            _ => None,
        }
    }
}

/// Operations-friendly structured text logger with lock-free atomic sampling,
/// contention-safe `AllowMissLog`, time/size log rotation, and loopback probe silencing.
pub struct OpsLogger {
    pub verb_sample: AtomicU64,
    pub debug_sample: AtomicU64,
    pub info_sample: AtomicU64,
    pub notice_sample: AtomicU64,
    pub warn_sample: AtomicU64,
    pub error_sample: AtomicU64,
    pub allow_miss_log: AtomicBool,
    pub probe_silent: AtomicBool,
    counters: [AtomicU64; 6],
    miss_logs: AtomicU64,
    sink: Mutex<LogSink>,
}

impl OpsLogger {
    /// Creates a stdout-backed logger using `ProxyConfig` sampling, rotation, and probe settings.
    pub fn from_config(cfg: &ProxyConfig) -> Result<Self, ProxyError> {
        let sink = match &cfg.log {
            Some(path) if !path.trim().is_empty() => {
                let rotating = RotatingFileSink::open(Path::new(path), cfg.log_rotate.clone())
                    .map_err(|e| {
                        ProxyError::Config(format!(
                            "无法打开或创建日志文件 '{}': {}（请检查目录权限与磁盘空间）",
                            path, e
                        ))
                    })?;
                LogSink::File(rotating)
            }
            _ => LogSink::Stdout,
        };

        Ok(Self {
            verb_sample: AtomicU64::new(cfg.log_verb_sample),
            debug_sample: AtomicU64::new(cfg.log_debug_sample),
            info_sample: AtomicU64::new(cfg.log_info_sample),
            notice_sample: AtomicU64::new(cfg.log_notice_sample),
            warn_sample: AtomicU64::new(cfg.log_warn_sample),
            error_sample: AtomicU64::new(cfg.log_error_sample),
            allow_miss_log: AtomicBool::new(cfg.allow_miss_log),
            probe_silent: AtomicBool::new(cfg.probe_silent),
            counters: Default::default(),
            miss_logs: AtomicU64::new(0),
            sink: Mutex::new(sink),
        })
    }

    /// Creates a default stdout logger with `Notice/Warn/Error/Info` enabled at sample 1.
    pub fn stdout_default() -> Self {
        Self::with_sink(LogSink::Stdout)
    }

    /// Creates an in-memory logger returning both the logger and its captured line buffer.
    pub fn new_memory() -> (Self, Arc<Mutex<Vec<String>>>) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let logger = Self::with_sink(LogSink::Memory(Arc::clone(&buf)));
        (logger, buf)
    }

    fn with_sink(sink: LogSink) -> Self {
        Self {
            verb_sample: AtomicU64::new(0),
            debug_sample: AtomicU64::new(0),
            info_sample: AtomicU64::new(1),
            notice_sample: AtomicU64::new(1),
            warn_sample: AtomicU64::new(1),
            error_sample: AtomicU64::new(1),
            allow_miss_log: AtomicBool::new(true),
            probe_silent: AtomicBool::new(true),
            counters: Default::default(),
            miss_logs: AtomicU64::new(0),
            sink: Mutex::new(sink),
        }
    }

    fn sample_atom(&self, level: LogLevel) -> &AtomicU64 {
        match level {
            LogLevel::Verb => &self.verb_sample,
            LogLevel::Debug => &self.debug_sample,
            LogLevel::Info => &self.info_sample,
            LogLevel::Notice => &self.notice_sample,
            LogLevel::Warn => &self.warn_sample,
            LogLevel::Error => &self.error_sample,
        }
    }

    /// Returns the runtime sample interval for `level` (`0` = disabled, `1` = every event, `N` = 1 in N).
    pub fn log_sample(&self, level: LogLevel) -> u64 {
        self.sample_atom(level).load(Ordering::Relaxed)
    }

    /// Atomically updates the runtime sample interval for `level` (for `CONFIG SET LogXXXSample`).
    pub fn set_log_sample(&self, level: LogLevel, value: u64) {
        self.sample_atom(level).store(value, Ordering::Relaxed);
    }

    pub fn allow_miss_log(&self) -> bool {
        self.allow_miss_log.load(Ordering::Relaxed)
    }

    pub fn set_allow_miss_log(&self, allow: bool) {
        self.allow_miss_log.store(allow, Ordering::Relaxed);
    }

    pub fn probe_silent(&self) -> bool {
        self.probe_silent.load(Ordering::Relaxed)
    }

    pub fn set_probe_silent(&self, silent: bool) {
        self.probe_silent.store(silent, Ordering::Relaxed);
    }

    pub fn miss_log_count(&self) -> u64 {
        self.miss_logs.load(Ordering::Relaxed)
    }

    /// Returns the active log file path when logging to a file.
    pub fn current_log_file(&self) -> Option<PathBuf> {
        self.sink.lock().current_file_path()
    }

    /// Returns `true` if `addr` represents a local loopback probe (`127.0.0.1`, `::1`, `localhost`).
    pub fn is_loopback_addr(addr: &str) -> bool {
        let trimmed = addr.trim();
        if let Ok(sa) = trimmed.parse::<SocketAddr>() {
            return sa.ip().is_loopback();
        }
        let host = if let Some(rest) = trimmed.strip_prefix('[') {
            rest.split(']').next().unwrap_or(trimmed)
        } else if let Some((h, _port)) = trimmed.rsplit_once(':') {
            if h.contains(':') {
                trimmed
            } else {
                h
            }
        } else {
            trimmed
        };
        host == "127.0.0.1"
            || host == "::1"
            || host.starts_with("127.")
            || host.eq_ignore_ascii_case("localhost")
    }

    /// Returns `true` if routine connect/disconnect logs for `client_addr` should be silenced.
    pub fn is_probe_silenced(&self, client_addr: &str) -> bool {
        self.probe_silent.load(Ordering::Relaxed) && Self::is_loopback_addr(client_addr)
    }

    /// Evaluates atomic sampling without any risk of division by zero.
    fn should_emit(&self, level: LogLevel) -> bool {
        let sample = self.sample_atom(level).load(Ordering::Relaxed);
        if sample == 0 {
            return false;
        }
        if sample == 1 {
            self.counters[level.index()].fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let prev = self.counters[level.index()].fetch_add(1, Ordering::Relaxed);
        let seq = prev.wrapping_add(1);
        seq % sample == 0
    }

    /// Formats and writes an operational log entry if allowed by atomic level sampling.
    pub fn log(&self, level: LogLevel, cat: &str, message: &str, hint: Option<&str>) {
        if !self.should_emit(level) {
            return;
        }

        let now = Local::now();
        let ts = now.format("%Y-%m-%d %H:%M:%S%.3f");
        let line = match hint {
            Some(h) if !h.trim().is_empty() => format!(
                "{} [{}] [{}] {} | 排查建议: {}\n",
                ts,
                level.as_str(),
                cat,
                message,
                h.trim()
            ),
            _ => format!("{} [{}] [{}] {}\n", ts, level.as_str(), cat, message),
        };

        let mut guard = if self.allow_miss_log.load(Ordering::Relaxed) {
            match self.sink.try_lock() {
                Some(g) => g,
                None => {
                    self.miss_logs.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
        } else {
            self.sink.lock()
        };

        let missed = self.miss_logs.swap(0, Ordering::Relaxed);
        if missed > 0 {
            let miss_line = format!(
                "{} [{}] [{}] 高并发日志写入竞争，已跳过 {} 条采样日志（可通过 CONFIG SET AllowMissLog false 关闭丢弃）\n",
                ts,
                LogLevel::Notice.as_str(),
                category::OPS_HINT,
                missed
            );
            guard.write_line(&miss_line, now);
        }

        guard.write_line(&line, now);
    }

    pub fn log_startup(
        &self,
        name: &str,
        bind: &str,
        worker_threads: usize,
        pool_desc: &str,
        metrics_bind: Option<&str>,
    ) {
        let service_name = if name.is_empty() { "predixy-rs" } else { name };
        let metrics_part = match metrics_bind {
            Some(addr) => format!(", 监控指标端点: http://{}", addr),
            None => String::new(),
        };
        let msg = format!(
            "服务 '{}' 启动就绪，监听地址: {}，工作线程: {}，后端架构: {}{}",
            service_name, bind, worker_threads, pool_desc, metrics_part
        );
        self.log(LogLevel::Notice, category::STARTUP, &msg, None);
    }

    pub fn log_shutdown(&self, reason: &str) {
        let msg = format!("代理服务正在优雅关停: {}", reason);
        self.log(LogLevel::Notice, category::SHUTDOWN, &msg, None);
    }

    pub fn log_config_loaded(&self, summary: &str) {
        self.log(LogLevel::Notice, category::CONFIG, summary, None);
    }

    pub fn log_sentinel_status(&self, msg: &str) {
        self.log(LogLevel::Notice, category::SENTINEL, msg, None);
    }

    pub fn log_sentinel_warn(&self, msg: &str, hint: &str) {
        self.log(LogLevel::Warn, category::SENTINEL, msg, Some(hint));
    }

    pub fn log_cluster_status(&self, msg: &str) {
        self.log(LogLevel::Notice, category::CLUSTER, msg, None);
    }

    pub fn log_cluster_warn(&self, msg: &str, hint: &str) {
        self.log(LogLevel::Warn, category::CLUSTER, msg, Some(hint));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_runtime_status(
        &self,
        active_clients: u64,
        up_backends: usize,
        total_backends: usize,
        masters_desc: &str,
        requests_total: u64,
        requests_delta: u64,
        avg_qps: f64,
        errors_total: u64,
        auth_failures_total: u64,
        sentinel_failovers: u64,
    ) {
        let masters = if masters_desc.trim().is_empty() {
            "无"
        } else {
            masters_desc
        };
        let msg = format!(
            "活跃客户端: {} | 健康后端: {}/{} (主: {}) | 累计请求: {} (本周期新增: {}, 均值 QPS: {:.1}) | 异常/鉴权拒绝: {}/{} | 哨兵切换: {}",
            active_clients,
            up_backends,
            total_backends,
            masters,
            requests_total,
            requests_delta,
            avg_qps,
            errors_total,
            auth_failures_total,
            sentinel_failovers
        );
        self.log(LogLevel::Notice, category::STATUS, &msg, None);
    }

    pub fn log_backend_connected(
        &self,
        group: &str,
        role_cn: &str,
        addr: &str,
        version_desc: &str,
        dc: &str,
    ) {
        let dc_part = if dc.is_empty() {
            String::new()
        } else {
            format!(" | 机房: {}", dc)
        };
        let msg = format!(
            "分组 '{}' | [{}] {} | 状态: 连通正常 | {}{}",
            group, role_cn, addr, version_desc, dc_part
        );
        self.log(LogLevel::Notice, category::BACKEND_CONN, &msg, None);
    }

    pub fn log_backend_connect_warn(&self, group: &str, role_cn: &str, addr: &str, reason: &str) {
        let msg = format!(
            "分组 '{}' | [{}] {} | 状态: 暂未连通 ({})",
            group, role_cn, addr, reason
        );
        self.log(
            LogLevel::Warn,
            category::BACKEND_CONN,
            &msg,
            Some("请检查该 Redis 节点是否已启动、网络端口是否放通及后端密码配置"),
        );
    }

    fn log_client_auth_event(
        &self,
        level: LogLevel,
        client_addr: &str,
        action: &str,
        proto: &str,
        auth_mode: &str,
        client_name: Option<&str>,
    ) {
        if self.is_probe_silenced(client_addr) {
            return;
        }
        let name_part = match client_name {
            Some(n) if !n.is_empty() => format!(" | 客户端名: {}", n),
            _ => String::new(),
        };
        let msg = format!(
            "客户端 {} {} | 协议: {} | 权限: {}{}",
            client_addr, action, proto, auth_mode, name_part
        );
        self.log(level, category::CLIENT, &msg, None);
    }

    /// Logs explicit GUI/modern client `HELLO` handshake at `Notice` (non-loopback when `ProbeSilent`).
    pub fn log_client_handshake(
        &self,
        client_addr: &str,
        proto: &str,
        auth_mode: &str,
        client_name: Option<&str>,
    ) {
        self.log_client_auth_event(
            LogLevel::Notice,
            client_addr,
            "握手认证成功",
            proto,
            auth_mode,
            client_name,
        );
    }

    /// Logs routine `AUTH` authentication at `Info` so high-QPS short connections obey `LogInfoSample`.
    pub fn log_client_auth(
        &self,
        client_addr: &str,
        proto: &str,
        auth_mode: &str,
        client_name: Option<&str>,
    ) {
        self.log_client_auth_event(
            LogLevel::Info,
            client_addr,
            "AUTH 认证成功",
            proto,
            auth_mode,
            client_name,
        );
    }

    pub fn log_config_change(&self, key: &str, old_val: &str, new_val: &str) {
        let msg = format!("运行时配置 '{}' 已更新: '{}' -> '{}'", key, old_val, new_val);
        self.log(LogLevel::Notice, category::CONFIG_CHANGE, &msg, None);
    }

    pub fn log_auth_failed(&self, client_addr: &str, reason: &str) {
        let msg = format!("客户端 {} 鉴权或权限校验未通过: {}", client_addr, reason);
        self.log(
            LogLevel::Warn,
            category::AUTH,
            &msg,
            Some("请核对客户端 AUTH 密码及 Authority 中的 Mode / KeyPrefix 权限配置"),
        );
    }

    pub fn log_backend_failed(
        &self,
        addr: &str,
        role: &str,
        group: &str,
        reason: &str,
        fail_count: usize,
    ) {
        let msg = format!(
            "后端节点 {} (角色: {}, 分组: {}) 异常 (连续失败 {} 次): {}",
            addr, role, group, fail_count, reason
        );
        self.log(
            LogLevel::Error,
            category::BACKEND_FAILURE,
            &msg,
            Some("请检查该 Redis 实例存活状态、网络连通性、认证密码及 ServerTimeout / ServerFailureLimit 配置"),
        );
    }

    pub fn log_backend_recovered(&self, addr: &str, role: &str, group: &str, elapsed_ms: u64) {
        let msg = format!(
            "后端节点 {} (角色: {}, 分组: {}) 已恢复健康，故障持续 {} ms",
            addr, role, group, elapsed_ms
        );
        self.log(LogLevel::Notice, category::BACKEND_RECOVERY, &msg, None);
    }

    pub fn log_sentinel_switch(&self, group: &str, old_master: &str, new_master: &str) {
        let msg = format!(
            "分组 {} 哨兵主从切换完成: 原主节点 {} -> 新主节点 {}",
            group, old_master, new_master
        );
        self.log(
            LogLevel::Notice,
            category::SENTINEL_SWITCH,
            &msg,
            Some("请确认 Sentinel 故障转移状态及原主节点异常原因，关注业务读写流量切换情况"),
        );
    }

    pub fn log_cluster_redirect(&self, slot: u16, from_addr: &str, to_addr: &str, kind: &str) {
        let msg = format!(
            "集群槽位 {} 触发 {} 重定向: {} -> {}（代理将自动刷新槽位拓扑并重试）",
            slot, kind, from_addr, to_addr
        );
        self.log(LogLevel::Info, category::CLUSTER_SLOT, &msg, None);
    }

    pub fn log_client_connected(&self, client_addr: &str) {
        if self.is_probe_silenced(client_addr) {
            return;
        }
        let msg = format!("客户端 {} 已建立连接", client_addr);
        self.log(LogLevel::Info, category::OPS_HINT, &msg, None);
    }

    pub fn log_client_disconnected(
        &self,
        client_addr: &str,
        duration_ms: u64,
        reason: Option<&str>,
    ) {
        if self.is_probe_silenced(client_addr) {
            return;
        }
        let detail = reason.unwrap_or("客户端主动断开");
        let msg = format!(
            "客户端 {} 已断开连接（持续 {} ms，原因: {}）",
            client_addr, duration_ms, detail
        );
        self.log(LogLevel::Info, category::OPS_HINT, &msg, None);
    }

    pub fn log_client_error(&self, client_addr: &str, detail: &str, hint: &str) {
        let msg = format!("客户端 {} 连接/请求异常: {}", client_addr, detail);
        let effective_hint = if hint.trim().is_empty() {
            "请检查客户端 RESP 协议格式、空闲超时 (ClientTimeout) 及网络状态"
        } else {
            hint
        };
        self.log(
            LogLevel::Warn,
            category::CONN_ERROR,
            &msg,
            Some(effective_hint),
        );
    }

    pub fn log_slow_query(
        &self,
        cmd: &str,
        key_preview: &str,
        elapsed_ms: u64,
        threshold_ms: u64,
        backend_addr: &str,
    ) {
        let msg = format!(
            "慢查询告警: 命令 {} (key={}) 耗时 {} ms 超过阈值 {} ms，后端节点: {}",
            cmd, key_preview, elapsed_ms, threshold_ms, backend_addr
        );
        self.log(
            LogLevel::Warn,
            category::SLOW_QUERY,
            &msg,
            Some("请检查是否存在大 Key、O(N) 高复杂度命令或对应后端 Redis CPU/网络抖动"),
        );
    }

    pub fn log_ops_hint(&self, message: &str, hint: &str) {
        self.log(LogLevel::Notice, category::OPS_HINT, message, Some(hint));
    }
}

impl Default for OpsLogger {
    fn default() -> Self {
        Self::stdout_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tempfile::tempdir;

    #[test]
    fn format_and_semantic_helpers_match_spec() {
        let (logger, buf) = OpsLogger::new_memory();
        logger.log_startup(
            "PredixyDemo",
            "0.0.0.0:7617",
            4,
            "Sentinel(2 shards)",
            Some("0.0.0.0:9121"),
        );
        logger.log_auth_failed("10.0.0.5:51234", "密码错误");
        logger.log_backend_failed(
            "10.0.1.8:6379",
            "master",
            "shard001",
            "连接超时",
            3,
        );
        logger.log_backend_recovered("10.0.1.8:6379", "master", "shard001", 2450);
        logger.log_sentinel_switch("shard001", "10.0.1.8:6379", "10.0.1.9:6379");
        logger.log_cluster_redirect(1234, "10.0.2.1:7000", "10.0.2.2:7000", "MOVED");
        logger.log_slow_query("KEYS", "user:*", 250, 100, "10.0.1.8:6379");

        let lines = buf.lock();
        assert_eq!(lines.len(), 7);
        assert!(lines[0].contains("[NOTICE] [启动]"));
        assert!(!lines[0].contains("排查建议:"));
        assert!(lines[1].contains("[WARN] [鉴权]"));
        assert!(lines[1].contains("| 排查建议:"));
        assert!(lines[2].contains("[ERROR] [后端故障]"));
        assert!(lines[3].contains("[NOTICE] [后端恢复]"));
        assert!(lines[4].contains("[NOTICE] [哨兵切换]"));
        assert!(lines[5].contains("[INFO] [集群槽位]"));
        assert!(!lines[5].contains("排查建议:"));
        assert!(lines[6].contains("[WARN] [慢查询]"));
        assert!(lines[6].contains("| 排查建议:"));
    }

    #[test]
    fn sampling_zero_is_safe_and_n_samples_accurately() {
        let (logger, buf) = OpsLogger::new_memory();
        logger.set_log_sample(LogLevel::Info, 0);
        for _ in 0..10 {
            logger.log(LogLevel::Info, category::OPS_HINT, "ignored", None);
        }
        assert_eq!(buf.lock().len(), 0);

        logger.set_log_sample(LogLevel::Info, 3);
        for i in 1..=9 {
            logger.log(
                LogLevel::Info,
                category::OPS_HINT,
                &format!("msg-{}", i),
                None,
            );
        }
        let lines = buf.lock();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("msg-3"));
        assert!(lines[1].contains("msg-6"));
        assert!(lines[2].contains("msg-9"));
    }

    #[test]
    fn probe_silent_mutes_loopback_connect_disconnect_only() {
        let (logger, buf) = OpsLogger::new_memory();
        assert!(OpsLogger::is_loopback_addr("127.0.0.1:54321"));
        assert!(OpsLogger::is_loopback_addr("[::1]:54321"));
        assert!(!OpsLogger::is_loopback_addr("10.1.2.3:54321"));

        logger.log_client_connected("127.0.0.1:54321");
        logger.log_client_disconnected("127.0.0.1:54321", 2, None);
        assert_eq!(buf.lock().len(), 0);

        logger.log_client_connected("10.1.2.3:54321");
        assert_eq!(buf.lock().len(), 1);

        logger.set_probe_silent(false);
        logger.log_client_connected("127.0.0.1:54322");
        assert_eq!(buf.lock().len(), 2);
    }

    #[test]
    fn size_based_log_rotation_creates_new_file() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("predixy.log");
        let mut cfg = ProxyConfig::default();
        cfg.log = Some(log_path.to_string_lossy().into_owned());
        cfg.log_rotate = Some(LogRotateConfig {
            interval: Some(Duration::from_secs(3600)),
            max_bytes: Some(120),
        });

        let logger = OpsLogger::from_config(&cfg).unwrap();
        let first_path = logger.current_log_file().unwrap();
        logger.log(LogLevel::Notice, category::STARTUP, &"A".repeat(130), None);
        logger.log(LogLevel::Notice, category::STARTUP, &"B".repeat(50), None);
        let second_path = logger.current_log_file().unwrap();
        assert_ne!(first_path, second_path);
        assert!(first_path.exists());
        assert!(second_path.exists());
    }

    #[test]
    fn startup_and_status_bypass_info_sample_while_auth_obeys_sampling() {
        let (logger, buf) = OpsLogger::new_memory();
        logger.set_log_sample(LogLevel::Info, 10_000);

        logger.log_config_loaded("已加载配置");
        logger.log_sentinel_status("哨兵初始化");
        logger.log_cluster_status("集群初始化");
        logger.log_backend_connected("g0", "主节点 Master", "10.0.0.1:6379", "Redis 7.4.11 (standalone)", "");
        logger.log_startup("demo", "0.0.0.0:7617", 4, "健康后端: 1/1", None);
        logger.log_runtime_status(3, 1, 1, "10.0.0.1:6379", 500, 120, 2.0, 0, 0, 0);

        // Routine AUTH from non-loopback client obeys LogInfoSample 10000 (not emitted on 1..50 calls)
        for _ in 0..50 {
            logger.log_client_auth("10.1.2.3:50000", "RESP2", "write", None);
        }
        // Explicit HELLO from non-loopback client emits at Notice, while loopback is silenced
        logger.log_client_handshake("127.0.0.1:50001", "RESP3", "admin", Some("probe"));
        logger.log_client_handshake("10.1.2.3:50002", "RESP3", "admin", Some("navicat"));

        let lines = buf.lock();
        assert_eq!(lines.len(), 7);
        assert!(lines[0].contains("[NOTICE] [配置]"));
        assert!(lines[1].contains("[NOTICE] [哨兵]"));
        assert!(lines[2].contains("[NOTICE] [集群]"));
        assert!(lines[3].contains("[NOTICE] [后端连接]"));
        assert!(lines[4].contains("[NOTICE] [启动]"));
        assert!(lines[5].contains("[NOTICE] [运行状态]"));
        assert!(lines[5].contains("活跃客户端: 3 | 健康后端: 1/1 (主: 10.0.0.1:6379)"));
        assert!(lines[6].contains("[NOTICE] [客户端]"));
        assert!(lines[6].contains("navicat"));
    }
}
