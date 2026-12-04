use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use clap::Parser;
use tracing_subscriber::EnvFilter;

use predixy_rs::auth::Authority;
use predixy_rs::config::{KeyPosition, ProxyConfig, ServerPoolConf};
use predixy_rs::error::ProxyError;
use predixy_rs::handler::{self, ProxyContext};
use predixy_rs::observability::{
    spawn_metrics_server, BackendStateProvider, LatencyTracker, OpsLogger, ProxyMetrics,
};
use predixy_rs::pool::{
    build_any_server_pool_sync, build_server_pool, encode_command_args, ServerNodePool, ServerRole,
};
use predixy_rs::protocol::{CommandTable, RespCodec, RespValue};
use predixy_rs::PREDIXY_RS_VERSION;

#[derive(Parser, Debug)]
#[command(
    name = "predixy-rs",
    version = PREDIXY_RS_VERSION,
    about = "高性能 Redis 7 (RESP2/RESP3) 代理服务，兼容 Predixy 配置"
)]
struct Cli {
    /// 配置文件路径（启动代理服务）
    #[arg(
        value_name = "CONFIG_PATH",
        required_unless_present_any = ["check_config", "healthcheck"]
    )]
    config: Option<PathBuf>,

    /// 仅校验指定配置文件并输出中文摘要（不启动服务）
    #[arg(
        long = "check-config",
        value_name = "CONFIG_PATH",
        conflicts_with_all = ["config", "healthcheck"]
    )]
    check_config: Option<PathBuf>,

    /// 内置轻量 Redis 健康探针目标地址（例如 127.0.0.1:7617）
    #[arg(
        long = "healthcheck",
        value_name = "ADDR",
        conflicts_with_all = ["config", "check_config"]
    )]
    healthcheck: Option<String>,

    /// 健康探针可选 AUTH 密码（优先通过环境变量 PREDIXY_HEALTHCHECK_PASSWORD 传入，避免 ps 暴露）
    #[arg(long = "password", value_name = "PASSWORD", requires = "healthcheck")]
    password: Option<String>,

    /// 健康探针超时时间（毫秒，默认 2000）
    #[arg(long = "timeout-ms", value_name = "MS", default_value_t = 2000)]
    timeout_ms: u64,
}

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_target(false)
        .try_init();

    let cli = Cli::parse();

    if let Some(addr) = cli.healthcheck.as_deref() {
        let env_pwd = std::env::var("PREDIXY_HEALTHCHECK_PASSWORD")
            .ok()
            .filter(|s| !s.is_empty());
        let pwd = cli.password.as_deref().or(env_pwd.as_deref());
        return match run_healthcheck(addr, pwd, cli.timeout_ms) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("healthcheck 失败 ({}): {}", addr, err);
                ExitCode::from(1)
            }
        };
    }

    if let Some(path) = cli.check_config.as_deref() {
        return match run_check_config(path) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("配置校验失败: {}", err);
                ExitCode::from(1)
            }
        };
    }

    let Some(config_path) = cli.config.as_deref() else {
        eprintln!("请提供配置文件路径，或使用 --check-config / --healthcheck");
        return ExitCode::from(1);
    };

    match run_proxy(config_path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("predixy-rs 运行失败: {}", err);
            ExitCode::from(1)
        }
    }
}

fn build_command_table(cfg: &ProxyConfig) -> Result<CommandTable, ProxyError> {
    let mut table = CommandTable::new();
    for cc in &cfg.custom_commands {
        let pos_flag = match cc.key_pos {
            KeyPosition::KeyAt1 => "keyAt1",
            KeyPosition::KeyAt2 => "keyAt2",
            KeyPosition::KeyAt3 => "keyAt3",
        };
        let flags = format!("{}|{}", cc.mode.as_str(), pos_flag);
        table.register_custom(&cc.name, &flags, cc.min_args, cc.max_args)?;
    }
    Ok(table)
}

fn format_duration_human(dur: Duration) -> String {
    if dur.is_zero() {
        return "0s".to_string();
    }
    let millis = dur.as_millis();
    if millis < 1000 || millis % 1000 != 0 {
        format!("{}ms", millis)
    } else {
        format!("{}s", dur.as_secs())
    }
}

fn format_status_interval(dur: Duration) -> String {
    if dur.is_zero() {
        "关闭(0)".to_string()
    } else {
        format_duration_human(dur)
    }
}

fn role_sort_rank(role: ServerRole) -> u8 {
    match role {
        ServerRole::Master => 0,
        ServerRole::StaticSlave => 1,
        ServerRole::DynamicSlave => 2,
        ServerRole::Unknown => 3,
    }
}

fn format_masters_summary(masters: &[Arc<ServerNodePool>]) -> String {
    if masters.is_empty() {
        return "无".to_string();
    }
    let formatted: Vec<String> = masters
        .iter()
        .take(6)
        .map(|m| {
            if m.is_failed() || m.is_startup_unhealthy() {
                format!("{}(异常)", m.addr)
            } else {
                m.addr.clone()
            }
        })
        .collect();
    if masters.len() > 6 {
        format!("{} 等共{}台", formatted.join(", "), masters.len())
    } else {
        formatted.join(", ")
    }
}

fn emit_runtime_status_snapshot(
    ctx: &ProxyContext,
    prev_requests: &mut u64,
    last_tick: &mut Instant,
) {
    let elapsed_secs = last_tick.elapsed().as_secs_f64().max(0.001);
    *last_tick = Instant::now();

    let active_clients = ctx.metrics.client_connections.load(Ordering::Relaxed);
    let requests_total = ctx.metrics.requests_total.load(Ordering::Relaxed);
    let delta = requests_total.saturating_sub(*prev_requests);
    *prev_requests = requests_total;
    let avg_qps = delta as f64 / elapsed_secs;
    let errors_total = ctx.metrics.errors_total.load(Ordering::Relaxed);
    let auth_failures = ctx.metrics.auth_failures_total.load(Ordering::Relaxed);
    let failovers = ctx.metrics.sentinel_failovers_total.load(Ordering::Relaxed);

    let servers = ctx.pool.all_servers();
    let total_backends = servers.len();
    let up_backends = servers
        .iter()
        .filter(|n| !n.is_failed() && !n.is_startup_unhealthy())
        .count();

    let masters = ctx.pool.all_masters();
    let masters_desc = format_masters_summary(&masters);

    ctx.logger.log_runtime_status(
        active_clients,
        up_backends,
        total_backends,
        &masters_desc,
        requests_total,
        delta,
        avg_qps,
        errors_total,
        auth_failures,
        failovers,
    );
}

async fn run_status_heartbeat_loop(ctx: Arc<ProxyContext>) {
    let mut prev_requests = ctx.metrics.requests_total.load(Ordering::Relaxed);
    let mut last_tick = Instant::now();

    loop {
        let interval = ctx.runtime_cfg.status_log_interval();
        if interval.is_zero() {
            ctx.runtime_cfg.status_log_notify.notified().await;
            prev_requests = ctx.metrics.requests_total.load(Ordering::Relaxed);
            last_tick = Instant::now();
            continue;
        }

        let wait_dur = interval.max(Duration::from_millis(50));
        tokio::select! {
            _ = tokio::time::sleep(wait_dur) => {
                emit_runtime_status_snapshot(&ctx, &mut prev_requests, &mut last_tick);
            }
            _ = ctx.runtime_cfg.status_log_notify.notified() => {
                prev_requests = ctx.metrics.requests_total.load(Ordering::Relaxed);
                last_tick = Instant::now();
            }
        }
    }
}

fn describe_server_pool(cfg: &ProxyConfig) -> String {
    match &cfg.server_pool {
        ServerPoolConf::Standalone(p) => {
            format!(
                "StandaloneServerPool({} 分组, RefreshMethod={})",
                p.groups.len(),
                p.refresh_method
            )
        }
        ServerPoolConf::Sentinel(p) => {
            format!(
                "SentinelServerPool({} 分组, {} 哨兵节点)",
                p.groups.len(),
                p.sentinels.len()
            )
        }
        ServerPoolConf::Cluster(p) => {
            format!("ClusterServerPool({} 种子节点)", p.servers.len())
        }
    }
}

fn run_check_config(path: &Path) -> Result<(), ProxyError> {
    let cfg = ProxyConfig::from_file(path)?;
    let cmd_table = build_command_table(&cfg)?;
    let _authority = Authority::from_config(&cfg.authority);
    let logger = Arc::new(OpsLogger::stdout_default());
    let metrics = Arc::new(ProxyMetrics::new(LatencyTracker::from_configs(
        &cfg.latency_monitors,
    )));
    let _pool_check = build_any_server_pool_sync(&cfg, logger, metrics)?;

    let service_name = if cfg.name.is_empty() {
        "predixy-rs"
    } else {
        cfg.name.as_str()
    };
    let pool_desc = describe_server_pool(&cfg);
    let dbs = cfg.server_pool.common().databases;
    let metrics_desc = cfg.metrics_bind.as_deref().unwrap_or("未启用");
    let log_desc = cfg.log.as_deref().unwrap_or("stdout");

    println!("配置文件校验通过: {}", path.display());
    println!("  服务版本:     predixy-rs {}", PREDIXY_RS_VERSION);
    println!("  服务名称:     {}", service_name);
    println!("  监听地址:     {}", cfg.bind);
    println!("  工作线程:     {}", cfg.worker_threads);
    println!("  后端架构:     {} (Databases={})", pool_desc, dbs);
    println!("  鉴权规则数:   {}", cfg.authority.rules.len());
    println!(
        "  支持命令总数: {} (含自定义命令 {} 个)",
        cmd_table.len(),
        cfg.custom_commands.len()
    );
    println!("  延迟监控器:   {} 个", cfg.latency_monitors.len());
    println!("  慢查询阈值:   {} ms", cfg.slow_log_threshold_ms);
    println!(
        "  日志输出:     {} (ProbeSilent={}, StatusLogInterval={})",
        log_desc,
        cfg.probe_silent,
        format_status_interval(cfg.status_log_interval)
    );
    println!("  监控指标端点: {} ({})", metrics_desc, cfg.metrics_path);

    Ok(())
}

fn run_proxy(path: &Path) -> Result<(), ProxyError> {
    let cfg = Arc::new(ProxyConfig::from_file(path)?);
    let logger = Arc::new(OpsLogger::from_config(&cfg)?);
    let commands = Arc::new(build_command_table(&cfg)?);
    let authority = Arc::new(Authority::from_config(&cfg.authority));
    let latency = LatencyTracker::from_configs(&cfg.latency_monitors);
    let metrics = Arc::new(ProxyMetrics::new(latency));

    let worker_threads = cfg.worker_threads.max(1);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .thread_name("predixy-worker")
        .enable_all()
        .build()
        .map_err(ProxyError::Io)?;

    runtime.block_on(async move {
        let common = cfg.server_pool.common();
        let pool_desc = describe_server_pool(&cfg);
        logger.log_config_loaded(&format!(
            "已加载配置文件 '{}' | 命令表: {} 条 | 鉴权规则: {} 条 | 延迟监控器: {} 个 | 探针静默: {} | 状态心跳: {}",
            path.display(),
            commands.len(),
            cfg.authority.rules.len(),
            cfg.latency_monitors.len(),
            cfg.probe_silent,
            format_status_interval(cfg.status_log_interval)
        ));
        logger.log_config_loaded(&format!(
            "后端策略: {} | 数据库: 0~{} ({}个) | 读优先级: 主={}, 静态从={}, 动态从={} | 熔断阈值: 连续失败 {} 次 / 恢复重试 {}",
            pool_desc,
            common.databases.saturating_sub(1),
            common.databases,
            common.master_read_priority,
            common.static_slave_read_priority,
            common.dynamic_slave_read_priority,
            common.server_failure_limit,
            format_duration_human(common.server_retry_timeout)
        ));

        let pool = build_server_pool(&cfg, Arc::clone(&logger), Arc::clone(&metrics)).await?;
        let mut servers = pool.all_servers();
        servers.sort_by(|a, b| {
            a.group
                .cmp(&b.group)
                .then_with(|| role_sort_rank(a.role()).cmp(&role_sort_rank(b.role())))
                .then_with(|| a.addr.cmp(&b.addr))
        });

        let mut healthy_count = 0usize;
        for node in &servers {
            if node.log_startup_connectivity(&logger) {
                healthy_count += 1;
            }
        }

        let bg_handles = Arc::clone(&pool).spawn_background_tasks();

        let mut metrics_handle = None;
        let mut metrics_bound_desc: Option<String> = None;

        if let Some(ref metrics_bind) = cfg.metrics_bind {
            let pool_for_metrics = Arc::clone(&pool);
            let backend_provider: BackendStateProvider = Arc::new(move || {
                pool_for_metrics
                    .all_servers()
                    .into_iter()
                    .map(|n| {
                        (
                            n.addr.clone(),
                            n.role().as_str().to_string(),
                            !n.is_failed() && !n.is_startup_unhealthy(),
                            n.active_connections(),
                        )
                    })
                    .collect()
            });
            let (bound_addr, handle) = spawn_metrics_server(
                metrics_bind.clone(),
                cfg.metrics_path.clone(),
                Arc::clone(&metrics),
                backend_provider,
            )
            .await?;
            metrics_bound_desc = Some(format!("{}{}", bound_addr, cfg.metrics_path));
            metrics_handle = Some(handle);
        }

        let ctx = Arc::new(ProxyContext::new(
            Arc::clone(&cfg),
            pool,
            authority,
            commands,
            Arc::clone(&logger),
            Arc::clone(&metrics),
        ));

        let status_handle = tokio::spawn(run_status_heartbeat_loop(Arc::clone(&ctx)));

        let ready_desc = format!("{} | 健康后端: {}/{}", pool_desc, healthy_count, servers.len());
        logger.log_startup(
            &cfg.name,
            &cfg.bind,
            worker_threads,
            &ready_desc,
            metrics_bound_desc.as_deref(),
        );

        let serve_res = handler::serve(ctx).await;

        status_handle.abort();
        for handle in bg_handles {
            handle.abort();
        }
        if let Some(handle) = metrics_handle {
            handle.abort();
        }

        serve_res
    })
}

fn run_healthcheck(addr: &str, password: Option<&str>, timeout_ms: u64) -> Result<(), String> {
    let total_timeout = Duration::from_millis(timeout_ms.max(1));
    let deadline = Instant::now() + total_timeout;

    let addrs: Vec<_> = addr
        .to_socket_addrs()
        .map_err(|e| format!("无法解析地址: {}", e))?
        .collect();
    if addrs.is_empty() {
        return Err("地址解析结果为空".to_string());
    }

    let mut stream_opt = None;
    let mut last_err = None;
    for sa in addrs {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        if rem.is_zero() {
            return Err("连接超时".to_string());
        }
        match TcpStream::connect_timeout(&sa, rem) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }

    let mut stream = stream_opt.ok_or_else(|| {
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "TCP 连接失败".to_string())
    })?;

    let _ = stream.set_nodelay(true);
    let codec = RespCodec::new();
    let mut read_buf = BytesMut::with_capacity(256);

    let has_password = password.filter(|p| !p.is_empty()).is_some();
    if let Some(pwd) = password.filter(|p| !p.is_empty()) {
        let auth_args = [
            Bytes::from_static(b"AUTH"),
            Bytes::copy_from_slice(pwd.as_bytes()),
        ];
        let reply = send_sync_resp(&mut stream, &codec, &mut read_buf, &auth_args, deadline)?;
        match reply.into_inner() {
            RespValue::SimpleString(s) if s.eq_ignore_ascii_case(b"OK") => {}
            RespValue::SimpleError(e) | RespValue::BlobError(e) => {
                return Err(format!("AUTH 被拒绝: {}", String::from_utf8_lossy(&e)));
            }
            other => {
                return Err(format!("AUTH 返回非预期响应: {:?}", other));
            }
        }
    }

    let ping_args = [Bytes::from_static(b"PING")];
    let reply = send_sync_resp(&mut stream, &codec, &mut read_buf, &ping_args, deadline)?;
    match reply.into_inner() {
        RespValue::SimpleString(s) | RespValue::BulkString(s) if s.eq_ignore_ascii_case(b"PONG") => {
            Ok(())
        }
        RespValue::SimpleError(e) | RespValue::BlobError(e) => {
            let msg = String::from_utf8_lossy(&e);
            if !has_password && msg.to_ascii_uppercase().starts_with("NOAUTH") {
                Ok(())
            } else {
                Err(format!("PING 返回错误: {}", msg))
            }
        }
        other => Err(format!("PING 返回非预期响应: {:?}", other)),
    }
}

fn send_sync_resp(
    stream: &mut TcpStream,
    codec: &RespCodec,
    read_buf: &mut BytesMut,
    args: &[Bytes],
    deadline: Instant,
) -> Result<RespValue, String> {
    let rem = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| "操作超时".to_string())?;
    stream
        .set_write_timeout(Some(rem))
        .map_err(|e| format!("设置写超时失败: {}", e))?;

    let mut out = BytesMut::with_capacity(64);
    encode_command_args(args, &mut out);
    stream
        .write_all(&out)
        .map_err(|e| format!("写入探针请求失败: {}", e))?;

    let mut chunk = [0u8; 512];
    loop {
        if let Some(frame) = codec
            .decode_resp(read_buf)
            .map_err(|e| format!("解析响应失败: {}", e))?
        {
            return Ok(frame);
        }

        let rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| "等待响应超时".to_string())?;
        stream
            .set_read_timeout(Some(rem))
            .map_err(|e| format!("设置读超时失败: {}", e))?;

        match stream.read(&mut chunk) {
            Ok(0) => return Err("服务端关闭连接".to_string()),
            Ok(n) => read_buf.extend_from_slice(&chunk[..n]),
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("读取响应失败: {}", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use predixy_rs::config::{CommonPoolConf, ServerGroupConf, ServerNodeConf, StandalonePoolConf};
    use predixy_rs::protocol::CommandTable;

    #[test]
    fn duration_and_status_snapshot_format_cleanly() {
        assert_eq!(format_duration_human(Duration::ZERO), "0s");
        assert_eq!(format_duration_human(Duration::from_millis(500)), "500ms");
        assert_eq!(format_duration_human(Duration::from_secs(300)), "300s");
        assert_eq!(format_status_interval(Duration::ZERO), "关闭(0)");
        assert_eq!(format_status_interval(Duration::from_secs(300)), "300s");

        let cfg = ProxyConfig {
            server_pool: ServerPoolConf::Standalone(StandalonePoolConf {
                common: CommonPoolConf::default(),
                groups: vec![ServerGroupConf {
                    name: "g0".to_string(),
                    servers: vec![ServerNodeConf {
                        password: None,
                        addr: "127.0.0.1:6379".to_string(),
                    }],
                }],
                ..StandalonePoolConf::default()
            }),
            ..ProxyConfig::default()
        };

        let (logger, buf) = OpsLogger::new_memory();
        let logger = Arc::new(logger);
        let metrics = Arc::new(ProxyMetrics::default());
        metrics.inc_client_connections();
        metrics.add_requests(150);
        metrics.inc_errors();
        metrics.inc_auth_failures();
        metrics.inc_sentinel_failovers();

        let pool = build_any_server_pool_sync(&cfg, Arc::clone(&logger), Arc::clone(&metrics))
            .unwrap()
            .into_dyn();
        let ctx = ProxyContext::new(
            Arc::new(cfg),
            pool,
            Arc::new(Authority::allow_all()),
            Arc::new(CommandTable::new()),
            logger,
            metrics,
        );

        let mut prev_req = 50;
        let mut last_tick = Instant::now() - Duration::from_secs(10);
        emit_runtime_status_snapshot(&ctx, &mut prev_req, &mut last_tick);
        assert_eq!(prev_req, 150);

        let lines = buf.lock();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("[NOTICE] [运行状态]"));
        assert!(lines[0].contains("活跃客户端: 1"));
        assert!(lines[0].contains("健康后端: 1/1 (主: 127.0.0.1:6379)"));
        assert!(lines[0].contains("累计请求: 150 (本周期新增: 100"));
        assert!(lines[0].contains("异常/鉴权拒绝: 1/1 | 哨兵切换: 1"));
    }
}
