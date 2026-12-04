use std::fmt::Write as _;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;

use crate::auth::{AuthMode, Authority};
use crate::config::parser::{parse_duration, parse_size};
use crate::error::ProxyError;
use crate::observability::logger::LogLevel;
use crate::pool::PoolType;
use crate::protocol::command::{CommandAccess, CommandCategory, CommandSpec, KeySpec};
use crate::protocol::hash::key_slot;
use crate::protocol::resp::{RespValue, RespVersion};
use crate::PREDIXY_RS_VERSION;

use super::router::{execute_broadcast_sum_i64, execute_on_group, execute_on_node};
use super::{ClientSession, ProxyContext, ReplyMode};

/// Outcome of executing a local/administrative command.
pub enum AdminOutcome {
    Reply(RespValue),
    Quit,
    Reset,
}

/// Dispatches local, handshake, introspection, and administrative Redis commands.
pub async fn handle_local_admin(
    ctx: &Arc<ProxyContext>,
    session: &mut ClientSession,
    cmd_lower: &str,
    args: &[Bytes],
) -> Result<AdminOutcome, ProxyError> {
    match cmd_lower {
        "hello" => handle_hello(ctx, session, args),
        "auth" => handle_auth(ctx, session, args),
        "quit" => Ok(AdminOutcome::Quit),
        "reset" => {
            session.reset(ctx.authority.default_rule().cloned());
            Ok(AdminOutcome::Reset)
        }
        "ping" => {
            require_authenticated(session)?;
            if args.len() > 2 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'ping' command".to_string(),
                ));
            }
            if let Some(msg) = args.get(1) {
                Ok(AdminOutcome::Reply(RespValue::BulkString(msg.clone())))
            } else {
                Ok(AdminOutcome::Reply(RespValue::pong()))
            }
        }
        "echo" => {
            require_authenticated(session)?;
            if args.len() != 2 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'echo' command".to_string(),
                ));
            }
            Ok(AdminOutcome::Reply(RespValue::BulkString(args[1].clone())))
        }
        "select" => handle_select(ctx, session, args),
        "info" => handle_info(ctx, session, args).await,
        "command" => {
            require_authenticated(session)?;
            handle_command(ctx, session, args)
        }
        "client" => handle_client(ctx, session, args),
        "config" => handle_config(ctx, session, args),
        "time" => {
            require_authenticated(session)?;
            if args.len() != 1 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'time' command".to_string(),
                ));
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let secs = now.as_secs().to_string();
            let micros = now.subsec_micros().to_string();
            Ok(AdminOutcome::Reply(RespValue::Array(vec![
                RespValue::bulk(secs),
                RespValue::bulk(micros),
            ])))
        }
        "role" => {
            require_authenticated(session)?;
            if ctx.pool.group_count() == 1 && ctx.pool.pool_type() != PoolType::Cluster {
                if let Ok(target) = ctx.pool.select_node_for_group(0, false) {
                    if let Ok(reply) = execute_on_node(
                        ctx,
                        target.node,
                        false,
                        session.db,
                        session.resp_version,
                        cmd_lower,
                        args,
                        "-",
                    )
                    .await
                    {
                        return Ok(AdminOutcome::Reply(reply));
                    }
                }
            }
            Ok(AdminOutcome::Reply(RespValue::Array(vec![
                RespValue::bulk("master"),
                RespValue::Integer(0),
                RespValue::Array(Vec::new()),
            ])))
        }
        "lastsave" => {
            require_authenticated(session)?;
            if ctx.pool.group_count() == 1 && ctx.pool.pool_type() != PoolType::Cluster {
                if let Ok(target) = ctx.pool.select_node_for_group(0, false) {
                    if let Ok(reply) = execute_on_node(
                        ctx,
                        target.node,
                        false,
                        session.db,
                        session.resp_version,
                        cmd_lower,
                        args,
                        "-",
                    )
                    .await
                    {
                        return Ok(AdminOutcome::Reply(reply));
                    }
                }
            }
            Ok(AdminOutcome::Reply(RespValue::Integer(ctx.start_epoch_secs)))
        }
        "lolwut" => {
            require_authenticated(session)?;
            Ok(AdminOutcome::Reply(RespValue::bulk(format!(
                "predixy-rs ver. {}\n",
                PREDIXY_RS_VERSION
            ))))
        }
        "acl" => {
            let rule = require_authenticated(session)?;
            let sub = args.get(1).and_then(|b| std::str::from_utf8(b).ok()).unwrap_or("");
            if sub.eq_ignore_ascii_case("WHOAMI") && args.len() == 2 {
                Authority::check_permission(rule, AuthMode::Read, &[])?;
                return Ok(AdminOutcome::Reply(RespValue::bulk("default")));
            }
            Authority::check_permission(rule, AuthMode::Admin, &[])?;
            if ctx.pool.group_count() == 1 && ctx.pool.pool_type() != PoolType::Cluster {
                let reply = execute_on_group(ctx, session, 0, false, cmd_lower, args).await?;
                return Ok(AdminOutcome::Reply(reply));
            }
            Ok(AdminOutcome::Reply(RespValue::error(
                "ERR ACL subcommand is not supported in multi-shard proxy mode",
            )))
        }
        "slowlog" | "latency" | "module" | "save" | "bgsave" | "bgrewriteaof" | "wait"
        | "waitaof" => {
            let rule = require_authenticated(session)?;
            let required = if matches!(cmd_lower, "wait" | "waitaof") {
                AuthMode::Read
            } else {
                AuthMode::Admin
            };
            Authority::check_permission(rule, required, &[])?;
            if ctx.pool.group_count() == 1 && ctx.pool.pool_type() != PoolType::Cluster {
                let reply = execute_on_group(ctx, session, 0, false, cmd_lower, args).await?;
                Ok(AdminOutcome::Reply(reply))
            } else if (cmd_lower == "module"
                && args
                    .get(1)
                    .is_some_and(|s| s.eq_ignore_ascii_case(b"LIST")))
                || (cmd_lower == "slowlog"
                    && args
                        .get(1)
                        .is_some_and(|s| s.eq_ignore_ascii_case(b"GET")))
            {
                Ok(AdminOutcome::Reply(RespValue::Array(Vec::new())))
            } else if cmd_lower == "slowlog"
                && args
                    .get(1)
                    .is_some_and(|s| s.eq_ignore_ascii_case(b"LEN"))
            {
                Ok(AdminOutcome::Reply(RespValue::Integer(0)))
            } else {
                Ok(AdminOutcome::Reply(RespValue::error(format!(
                    "ERR '{}' is not supported in multi-shard proxy mode",
                    cmd_lower
                ))))
            }
        }
        "readonly" | "readwrite" | "asking" => {
            require_authenticated(session)?;
            Ok(AdminOutcome::Reply(RespValue::ok()))
        }
        "cluster" => handle_cluster_admin(ctx, session, args).await,
        "sentinel" => {
            let rule = require_authenticated(session)?;
            Authority::check_permission(rule, AuthMode::Admin, &[])?;
            Ok(AdminOutcome::Reply(RespValue::error(
                "ERR SENTINEL command is not supported directly by proxy",
            )))
        }
        "shutdown" | "slaveof" | "replicaof" | "swapdb" | "monitor" | "debug" | "failover" => {
            let rule = require_authenticated(session)?;
            Authority::check_permission(rule, AuthMode::Admin, &[])?;
            Ok(AdminOutcome::Reply(RespValue::error(format!(
                "ERR command '{}' is not supported by predixy-rs proxy",
                cmd_lower
            ))))
        }
        _ => Err(ProxyError::UnknownCommand(cmd_lower.to_string())),
    }
}

fn require_authenticated(session: &ClientSession) -> Result<&crate::auth::AuthRule, ProxyError> {
    session.auth_rule.as_ref().ok_or_else(|| {
        ProxyError::Auth("NOAUTH Authentication required.".to_string())
    })
}

fn backend_meta(ctx: &ProxyContext) -> (String, &'static str, String, String) {
    let info = ctx.pool.backend_server_info();
    let version = info
        .as_ref()
        .map(|i| i.redis_version.as_str())
        .filter(|v| !v.is_empty())
        .unwrap_or("7.4.0")
        .to_string();
    let mode = match ctx.pool.pool_type() {
        PoolType::Cluster => "cluster",
        PoolType::Standalone | PoolType::Sentinel => "standalone",
    };
    let os = info
        .as_ref()
        .map(|i| i.os.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Linux")
        .to_string();
    let arch_bits = info
        .as_ref()
        .map(|i| i.arch_bits.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("64")
        .to_string();
    (version, mode, os, arch_bits)
}

fn handle_hello(
    ctx: &Arc<ProxyContext>,
    session: &mut ClientSession,
    args: &[Bytes],
) -> Result<AdminOutcome, ProxyError> {
    let target_proto = if args.len() >= 2 {
        let Ok(raw_proto) = std::str::from_utf8(&args[1]) else {
            return Ok(AdminOutcome::Reply(RespValue::error(
                "ERR Protocol version is not an integer or out of range",
            )));
        };
        let Ok(ver_num) = raw_proto.parse::<i64>() else {
            return Ok(AdminOutcome::Reply(RespValue::error(
                "ERR Protocol version is not an integer or out of range",
            )));
        };
        match ver_num {
            2 => RespVersion::Resp2,
            3 => RespVersion::Resp3,
            _ => {
                return Ok(AdminOutcome::Reply(RespValue::error(
                    "NOPROTO unsupported protocol version",
                )));
            }
        }
    } else {
        session.resp_version
    };

    let mut pending_auth: Option<Bytes> = None;
    let mut pending_setname: Option<String> = None;

    let mut idx = 2usize;
    while idx < args.len() {
        let opt = &args[idx];
        if opt.eq_ignore_ascii_case(b"AUTH") {
            let rest = &args[idx + 1..];
            if rest.is_empty() {
                return Ok(AdminOutcome::Reply(RespValue::error(
                    "ERR Syntax error in HELLO option 'AUTH'",
                )));
            }
            if rest.len() == 1 || (rest.len() >= 3 && rest[1].eq_ignore_ascii_case(b"SETNAME")) {
                pending_auth = Some(rest[0].clone());
                idx += 2;
            } else {
                pending_auth = Some(rest[1].clone());
                idx += 3;
            }
        } else if opt.eq_ignore_ascii_case(b"SETNAME") {
            if idx + 1 >= args.len() {
                return Ok(AdminOutcome::Reply(RespValue::error(
                    "ERR Syntax error in HELLO option 'SETNAME'",
                )));
            }
            let name_bytes = &args[idx + 1];
            if name_bytes.iter().any(|&b| b.is_ascii_whitespace()) {
                return Ok(AdminOutcome::Reply(RespValue::error(
                    "ERR Client names cannot contain spaces, newlines or special characters.",
                )));
            }
            pending_setname = Some(String::from_utf8_lossy(name_bytes).into_owned());
            idx += 2;
        } else {
            let opt_str = String::from_utf8_lossy(opt);
            return Ok(AdminOutcome::Reply(RespValue::error(format!(
                "ERR Syntax error in HELLO option '{}'",
                opt_str
            ))));
        }
    }

    if let Some(pwd_bytes) = pending_auth {
        let pwd_str = std::str::from_utf8(&pwd_bytes).unwrap_or("");
        if let Some(rule) = ctx.authority.authenticate(pwd_str) {
            session.auth_rule = Some(rule.clone());
        } else {
            ctx.metrics.inc_auth_failures();
            ctx.logger
                .log_auth_failed(&session.peer_addr, "HELLO AUTH 密码校验失败");
            return Ok(AdminOutcome::Reply(RespValue::error(
                "WRONGPASS invalid username-password pair or user is disabled.",
            )));
        }
    } else if session.auth_rule.is_none() {
        return Ok(AdminOutcome::Reply(RespValue::error(
            "NOAUTH Authentication required.",
        )));
    }

    session.resp_version = target_proto;
    if let Some(name) = pending_setname {
        session.set_name(if name.is_empty() { None } else { Some(name) });
    }

    let proto_label = match target_proto {
        RespVersion::Resp2 => "RESP2",
        RespVersion::Resp3 => "RESP3",
    };
    let mode_label = session
        .auth_rule
        .as_ref()
        .map(|r| r.mode.as_str())
        .unwrap_or("none");
    ctx.logger.log_client_handshake(
        &session.peer_addr,
        proto_label,
        mode_label,
        session.name.as_deref(),
    );

    let (version, mode, _, _) = backend_meta(ctx);
    let pairs = vec![
        (RespValue::bulk("server"), RespValue::bulk("redis")),
        (RespValue::bulk("version"), RespValue::bulk(version)),
        (
            RespValue::bulk("proto"),
            RespValue::Integer(target_proto.as_u8() as i64),
        ),
        (RespValue::bulk("id"), RespValue::Integer(session.id as i64)),
        (RespValue::bulk("mode"), RespValue::bulk(mode)),
        (RespValue::bulk("role"), RespValue::bulk("master")),
        (RespValue::bulk("modules"), RespValue::Array(Vec::new())),
    ];

    let reply = match target_proto {
        RespVersion::Resp3 => RespValue::Map(pairs),
        RespVersion::Resp2 => {
            let mut flat = Vec::with_capacity(pairs.len() * 2);
            for (k, v) in pairs {
                flat.push(k);
                flat.push(v);
            }
            RespValue::Array(flat)
        }
    };

    Ok(AdminOutcome::Reply(reply))
}

fn handle_auth(
    ctx: &Arc<ProxyContext>,
    session: &mut ClientSession,
    args: &[Bytes],
) -> Result<AdminOutcome, ProxyError> {
    if args.len() != 2 && args.len() != 3 {
        return Err(ProxyError::WrongArity(
            "wrong number of arguments for 'auth' command".to_string(),
        ));
    }
    if !ctx.authority.has_password_rules() {
        return Ok(AdminOutcome::Reply(RespValue::error(
            "ERR Client sent AUTH, but no password is set",
        )));
    }

    let pwd_bytes = if args.len() == 2 { &args[1] } else { &args[2] };
    let Ok(pwd_str) = std::str::from_utf8(pwd_bytes) else {
        ctx.metrics.inc_auth_failures();
        ctx.logger
            .log_auth_failed(&session.peer_addr, "AUTH 密码包含无效 UTF-8 字节");
        return Ok(AdminOutcome::Reply(RespValue::error(
            "WRONGPASS invalid username-password pair or user is disabled.",
        )));
    };

    if let Some(rule) = ctx.authority.authenticate(pwd_str) {
        let first_auth = session.auth_rule.is_none();
        session.auth_rule = Some(rule.clone());
        if first_auth {
            let proto_label = match session.resp_version {
                RespVersion::Resp2 => "RESP2",
                RespVersion::Resp3 => "RESP3",
            };
            ctx.logger.log_client_auth(
                &session.peer_addr,
                proto_label,
                rule.mode.as_str(),
                session.name.as_deref(),
            );
        }
        Ok(AdminOutcome::Reply(RespValue::ok()))
    } else {
        ctx.metrics.inc_auth_failures();
        ctx.logger
            .log_auth_failed(&session.peer_addr, "AUTH 密码校验失败");
        Ok(AdminOutcome::Reply(RespValue::error(
            "WRONGPASS invalid username-password pair or user is disabled.",
        )))
    }
}

fn handle_select(
    ctx: &Arc<ProxyContext>,
    session: &mut ClientSession,
    args: &[Bytes],
) -> Result<AdminOutcome, ProxyError> {
    require_authenticated(session)?;
    if args.len() != 2 {
        return Err(ProxyError::WrongArity(
            "wrong number of arguments for 'select' command".to_string(),
        ));
    }
    let raw = std::str::from_utf8(&args[1])
        .map_err(|_| ProxyError::WrongArity("value is not an integer or out of range".to_string()))?;
    let db_idx: i64 = raw
        .parse()
        .map_err(|_| ProxyError::WrongArity("value is not an integer or out of range".to_string()))?;

    if db_idx < 0 || (db_idx as usize) >= ctx.pool.db_num() {
        return Err(ProxyError::InvalidDb(db_idx));
    }
    session.set_db(db_idx as usize);
    Ok(AdminOutcome::Reply(RespValue::ok()))
}

async fn handle_info(
    ctx: &Arc<ProxyContext>,
    session: &mut ClientSession,
    args: &[Bytes],
) -> Result<AdminOutcome, ProxyError> {
    require_authenticated(session)?;

    let section = args
        .get(1)
        .map(|b| String::from_utf8_lossy(b).to_ascii_lowercase())
        .unwrap_or_default();

    let mut out = String::with_capacity(2048);

    match section.as_str() {
        "" | "default" | "all" | "everything" => {
            append_server_section(ctx, &mut out);
            append_clients_section(ctx, &mut out);
            append_memory_section(ctx, &mut out);
            append_proxy_section(ctx, &mut out);
            append_system_resource_section(ctx, &mut out);
            append_stats_section(ctx, &mut out);
            append_servers_section(ctx, &mut out);
            append_latency_section(ctx, None, &mut out);

            if ctx.pool.group_count() == 1 && ctx.pool.pool_type() != PoolType::Cluster {
                if let Ok(target) = ctx.pool.select_node_for_group(0, false) {
                    if !target.node.is_failed()
                        && (target.node.active_connections() > 0 || target.node.server_info().is_some())
                    {
                        let ks_args = [
                            Bytes::from_static(b"INFO"),
                            Bytes::from_static(b"keyspace"),
                        ];
                        if let Ok(Ok(RespValue::BulkString(ks))) = tokio::time::timeout(
                            std::time::Duration::from_millis(800),
                            execute_on_node(
                                ctx,
                                target.node,
                                false,
                                session.db,
                                session.resp_version,
                                "info",
                                &ks_args,
                                "-",
                            ),
                        )
                        .await
                        {
                            let text = String::from_utf8_lossy(&ks);
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                out.push_str(trimmed);
                                out.push_str("\r\n");
                            }
                        }
                    }
                }
            }
            Ok(AdminOutcome::Reply(RespValue::bulk(out)))
        }
        "server" => {
            append_server_section(ctx, &mut out);
            Ok(AdminOutcome::Reply(RespValue::bulk(out)))
        }
        "proxy" => {
            append_proxy_section(ctx, &mut out);
            Ok(AdminOutcome::Reply(RespValue::bulk(out)))
        }
        "systemresource" => {
            append_system_resource_section(ctx, &mut out);
            Ok(AdminOutcome::Reply(RespValue::bulk(out)))
        }
        "stats" => {
            append_stats_section(ctx, &mut out);
            Ok(AdminOutcome::Reply(RespValue::bulk(out)))
        }
        "servers" => {
            append_servers_section(ctx, &mut out);
            Ok(AdminOutcome::Reply(RespValue::bulk(out)))
        }
        "latency" => {
            let filter = args
                .get(2)
                .and_then(|b| std::str::from_utf8(b).ok());
            append_latency_section(ctx, filter, &mut out);
            Ok(AdminOutcome::Reply(RespValue::bulk(out)))
        }
        "serverlatency" => {
            let target_addr = args.get(2).and_then(|b| std::str::from_utf8(b).ok());
            let filter = args.get(3).and_then(|b| std::str::from_utf8(b).ok());
            append_server_latency_section(ctx, target_addr, filter, &mut out);
            Ok(AdminOutcome::Reply(RespValue::bulk(out)))
        }
        "keyspace" | "replication" | "cpu" | "persistence" | "modules" | "memory" | "clients"
        | "commandstats" | "errorstats" | "latencystats" | "cluster" => {
            if ctx.pool.group_count() == 1 && ctx.pool.pool_type() != PoolType::Cluster {
                if let Ok(target) = ctx.pool.select_node_for_group(0, false) {
                    if let Ok(reply) = execute_on_node(
                        ctx,
                        target.node,
                        false,
                        session.db,
                        session.resp_version,
                        "info",
                        args,
                        "-",
                    )
                    .await
                    {
                        if !reply.is_error() {
                            return Ok(AdminOutcome::Reply(reply));
                        }
                    }
                }
            }

            match section.as_str() {
                "clients" => append_clients_section(ctx, &mut out),
                "memory" => append_memory_section(ctx, &mut out),
                "cluster" => {
                    let enabled = usize::from(ctx.pool.pool_type() == PoolType::Cluster);
                    let _ = write!(out, "# Cluster\r\ncluster_enabled:{}\r\n", enabled);
                }
                "replication" => {
                    out.push_str("# Replication\r\nrole:master\r\nconnected_slaves:0\r\n");
                }
                "keyspace" => {
                    out.push_str("# Keyspace\r\n");
                    if let Ok(total_keys) = execute_broadcast_sum_i64(
                        ctx,
                        session,
                        "dbsize",
                        &[Bytes::from_static(b"DBSIZE")],
                    )
                    .await
                    {
                        if total_keys > 0 {
                            let _ = write!(
                                out,
                                "db0:keys={},expires=0,avg_ttl=0\r\n",
                                total_keys
                            );
                        }
                    }
                }
                other => {
                    let mut chars = other.chars();
                    let title = match chars.next() {
                        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                        None => "Info".to_string(),
                    };
                    let _ = write!(out, "# {}\r\n", title);
                }
            }
            Ok(AdminOutcome::Reply(RespValue::bulk(out)))
        }
        _ => Ok(AdminOutcome::Reply(RespValue::bulk(""))),
    }
}

fn append_server_section(ctx: &ProxyContext, out: &mut String) {
    let (version, mode, os, arch_bits) = backend_meta(ctx);
    let port = ctx.listen_port();
    let uptime = ctx.start_time.elapsed().as_secs();
    let uptime_days = uptime / 86_400;

    let _ = write!(
        out,
        "# Server\r\n\
         redis_version:{version}\r\n\
         redis_mode:{mode}\r\n\
         os:{os}\r\n\
         arch_bits:{arch_bits}\r\n\
         tcp_port:{port}\r\n\
         uptime_in_seconds:{uptime}\r\n\
         uptime_in_days:{uptime_days}\r\n\
         predixy_version:{predixy_ver}\r\n",
        version = version,
        mode = mode,
        os = os,
        arch_bits = arch_bits,
        port = port,
        uptime = uptime,
        uptime_days = uptime_days,
        predixy_ver = PREDIXY_RS_VERSION,
    );
}

fn append_clients_section(ctx: &ProxyContext, out: &mut String) {
    let connected = ctx.metrics.client_connections.load(Ordering::Relaxed);
    let _ = write!(
        out,
        "# Clients\r\nconnected_clients:{}\r\nblocked_clients:0\r\n",
        connected
    );
}

fn append_memory_section(ctx: &ProxyContext, out: &mut String) {
    let rss = read_process_rss_bytes().unwrap_or(0);
    let max_mem = ctx.runtime_cfg.max_memory_bytes.load(Ordering::Relaxed);
    let _ = write!(
        out,
        "# Memory\r\nused_memory:{}\r\nused_memory_rss:{}\r\nmaxmemory:{}\r\n",
        rss, rss, max_mem
    );
}

fn append_proxy_section(ctx: &ProxyContext, out: &mut String) {
    let name = if ctx.config.name.is_empty() {
        "predixy-rs"
    } else {
        ctx.config.name.as_str()
    };
    let uptime = ctx.start_time.elapsed().as_secs();
    let _ = write!(
        out,
        "# Proxy\r\n\
         Version:{}\r\n\
         Name:{}\r\n\
         Bind:{}\r\n\
         WorkerThreads:{}\r\n\
         PoolType:{}\r\n\
         GroupCount:{}\r\n\
         Databases:{}\r\n\
         Uptime:{}\r\n\
         StartTime:{}\r\n",
        PREDIXY_RS_VERSION,
        name,
        ctx.config.bind,
        ctx.config.worker_threads,
        ctx.pool.pool_type(),
        ctx.pool.group_count(),
        ctx.pool.db_num(),
        uptime,
        ctx.start_epoch_secs
    );
}

fn append_system_resource_section(ctx: &ProxyContext, out: &mut String) {
    let rss = read_process_rss_bytes().unwrap_or(0);
    let max_mem = ctx.runtime_cfg.max_memory_bytes.load(Ordering::Relaxed);
    let _ = write!(
        out,
        "# SystemResource\r\nUsedMemory:{}\r\nMaxMemory:{}\r\nWorkerThreads:{}\r\n",
        rss, max_mem, ctx.config.worker_threads
    );
}

fn append_stats_section(ctx: &ProxyContext, out: &mut String) {
    let m = &ctx.metrics;
    let _ = write!(
        out,
        "# Stats\r\n\
         Accept:{}\r\n\
         ClientConnections:{}\r\n\
         TotalRequests:{}\r\n\
         TotalResponses:{}\r\n\
         TotalErrors:{}\r\n\
         RecvClientBytes:{}\r\n\
         SendClientBytes:{}\r\n\
         RecvServerBytes:{}\r\n\
         SendServerBytes:{}\r\n\
         SentinelFailovers:{}\r\n\
         ClusterRedirects:{}\r\n\
         AuthFailures:{}\r\n\
         MissLogs:{}\r\n",
        m.accept_total.load(Ordering::Relaxed),
        m.client_connections.load(Ordering::Relaxed),
        m.requests_total.load(Ordering::Relaxed),
        m.responses_total.load(Ordering::Relaxed),
        m.errors_total.load(Ordering::Relaxed),
        m.recv_client_bytes.load(Ordering::Relaxed),
        m.send_client_bytes.load(Ordering::Relaxed),
        m.recv_server_bytes.load(Ordering::Relaxed),
        m.send_server_bytes.load(Ordering::Relaxed),
        m.sentinel_failovers_total.load(Ordering::Relaxed),
        m.cluster_redirects_total.load(Ordering::Relaxed),
        m.auth_failures_total.load(Ordering::Relaxed),
        ctx.logger.miss_log_count()
    );
}

fn append_servers_section(ctx: &ProxyContext, out: &mut String) {
    out.push_str("# Servers\r\n");
    for node in ctx.pool.all_servers() {
        let ver = node
            .server_info()
            .map(|i| i.redis_version)
            .unwrap_or_else(|| "unknown".to_string());
        let _ = write!(
            out,
            "Server:{}\r\n\
             Group:{}\r\n\
             DC:{}\r\n\
             Role:{}\r\n\
             IsFailed:{}\r\n\
             ActiveConnections:{}\r\n\
             IdleConnections:{}\r\n\
             PendingRequests:{}\r\n\
             TotalConnects:{}\r\n\
             TotalRequests:{}\r\n\
             TotalResponses:{}\r\n\
             SendBytes:{}\r\n\
             RecvBytes:{}\r\n\
             RedisVersion:{}\r\n\r\n",
            node.addr,
            node.group,
            if node.dc.is_empty() { "-" } else { node.dc.as_str() },
            node.role(),
            node.is_failed(),
            node.active_connections(),
            node.idle_connections(),
            node.pending_requests(),
            node.total_connects.load(Ordering::Relaxed),
            node.total_requests.load(Ordering::Relaxed),
            node.total_responses.load(Ordering::Relaxed),
            node.send_bytes.load(Ordering::Relaxed),
            node.recv_bytes.load(Ordering::Relaxed),
            ver
        );
    }
}

fn append_latency_section(ctx: &ProxyContext, filter: Option<&str>, out: &mut String) {
    out.push_str("# LatencyMonitor\r\n");
    let raw = ctx.metrics.latency.format_info(filter);
    for line in raw.lines() {
        out.push_str(line);
        out.push_str("\r\n");
    }
}

fn append_server_latency_section(
    ctx: &ProxyContext,
    target_addr: Option<&str>,
    filter: Option<&str>,
    out: &mut String,
) {
    out.push_str("# ServerLatency\r\n");
    let servers = ctx.pool.all_servers();
    for node in servers {
        if let Some(target) = target_addr {
            if node.addr != target {
                continue;
            }
        }
        let _ = write!(
            out,
            "Server:{}\r\nRole:{}\r\nGroup:{}\r\nIsFailed:{}\r\nTotalRequests:{}\r\nTotalResponses:{}\r\n",
            node.addr,
            node.role(),
            node.group,
            node.is_failed(),
            node.total_requests.load(Ordering::Relaxed),
            node.total_responses.load(Ordering::Relaxed),
        );
    }
    let raw = ctx.metrics.latency.format_info(filter);
    for line in raw.lines() {
        out.push_str(line);
        out.push_str("\r\n");
    }
}

fn read_process_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
            return Some(pages.saturating_mul(4096));
        }
    }
    None
}

fn handle_command(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    args: &[Bytes],
) -> Result<AdminOutcome, ProxyError> {
    if args.len() == 1 {
        let items = ctx
            .commands
            .all_commands()
            .into_iter()
            .map(command_spec_to_resp)
            .collect();
        return Ok(AdminOutcome::Reply(RespValue::Array(items)));
    }

    let sub = String::from_utf8_lossy(&args[1]).to_ascii_uppercase();
    match sub.as_str() {
        "COUNT" => {
            if args.len() != 2 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'command|count' command".to_string(),
                ));
            }
            Ok(AdminOutcome::Reply(RespValue::Integer(
                ctx.commands.len() as i64
            )))
        }
        "INFO" => {
            let items = if args.len() == 2 {
                ctx.commands
                    .all_commands()
                    .into_iter()
                    .map(command_spec_to_resp)
                    .collect()
            } else {
                args[2..]
                    .iter()
                    .map(|name| {
                        ctx.commands
                            .lookup(name)
                            .map(command_spec_to_resp)
                            .unwrap_or(RespValue::Null)
                    })
                    .collect()
            };
            Ok(AdminOutcome::Reply(RespValue::Array(items)))
        }
        "LIST" => {
            let items = ctx
                .commands
                .all_commands()
                .into_iter()
                .map(|spec| RespValue::bulk(&spec.name))
                .collect();
            Ok(AdminOutcome::Reply(RespValue::Array(items)))
        }
        "DOCS" => {
            let mut pairs = Vec::new();
            if args.len() == 2 {
                for spec in ctx.commands.all_commands() {
                    pairs.push((RespValue::bulk(&spec.name), command_doc_entry(spec)));
                }
            } else {
                for name in &args[2..] {
                    if let Some(spec) = ctx.commands.lookup(name) {
                        pairs.push((RespValue::bulk(&spec.name), command_doc_entry(spec)));
                    }
                }
            }
            let reply = match session.resp_version {
                RespVersion::Resp3 => RespValue::Map(pairs),
                RespVersion::Resp2 => {
                    let mut flat = Vec::with_capacity(pairs.len() * 2);
                    for (k, v) in pairs {
                        flat.push(k);
                        flat.push(v);
                    }
                    RespValue::Array(flat)
                }
            };
            Ok(AdminOutcome::Reply(reply))
        }
        "GETKEYS" => {
            if args.len() < 3 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'command|getkeys' command".to_string(),
                ));
            }
            let target_spec = ctx.commands.lookup(&args[2]).ok_or_else(|| {
                ProxyError::WrongArity("Invalid command specified".to_string())
            })?;
            let keys = ctx.commands.extract_keys(target_spec, &args[2..])?;
            let resp_keys = keys.into_iter().map(RespValue::bulk).collect();
            Ok(AdminOutcome::Reply(RespValue::Array(resp_keys)))
        }
        _ => Ok(AdminOutcome::Reply(RespValue::error(format!(
            "ERR unknown subcommand '{}'. Try COMMAND HELP.",
            sub
        )))),
    }
}

fn command_doc_entry(spec: &CommandSpec) -> RespValue {
    let group = match spec.access {
        CommandAccess::Read => "read",
        CommandAccess::Write => "write",
        CommandAccess::Admin => "admin",
    };
    RespValue::Map(vec![
        (
            RespValue::bulk("summary"),
            RespValue::bulk(format!("Redis command {}", spec.name)),
        ),
        (RespValue::bulk("since"), RespValue::bulk("1.0.0")),
        (RespValue::bulk("group"), RespValue::bulk(group)),
    ])
}

fn command_spec_to_resp(spec: &CommandSpec) -> RespValue {
    let mut flags = Vec::new();
    match spec.access {
        CommandAccess::Read => flags.push(RespValue::simple("readonly")),
        CommandAccess::Write => flags.push(RespValue::simple("write")),
        CommandAccess::Admin => {
            flags.push(RespValue::simple("admin"));
            flags.push(RespValue::simple("noscript"));
        }
    }
    match spec.category {
        CommandCategory::Blocking => flags.push(RespValue::simple("blocking")),
        CommandCategory::PubSub => {
            flags.push(RespValue::simple("pubsub"));
            flags.push(RespValue::simple("noscript"));
        }
        CommandCategory::Transaction => flags.push(RespValue::simple("noscript")),
        _ => {}
    }

    let (first_key, last_key, step) = match spec.key_spec {
        KeySpec::None => (0, 0, 0),
        KeySpec::First => (1, 1, 1),
        KeySpec::At(pos) => (pos as i64, pos as i64, 1),
        KeySpec::AllFrom(start) => (start as i64, -1, 1),
        KeySpec::PairsFrom(start) => (start as i64, -1, 2),
        KeySpec::Range { start, .. } => (start as i64, -1, 1),
        KeySpec::Fixed { start, count } => {
            let last = start + count.saturating_sub(1);
            (start as i64, last as i64, 1)
        }
        KeySpec::NumKeysAt(_) | KeySpec::DestAndNumKeys { .. } | KeySpec::StreamsKeyword => {
            (1, -1, 1)
        }
    };

    RespValue::Array(vec![
        RespValue::bulk(&spec.name),
        RespValue::Integer(spec.redis_arity()),
        RespValue::Array(flags),
        RespValue::Integer(first_key),
        RespValue::Integer(last_key),
        RespValue::Integer(step),
    ])
}

fn handle_client(
    ctx: &Arc<ProxyContext>,
    session: &mut ClientSession,
    args: &[Bytes],
) -> Result<AdminOutcome, ProxyError> {
    let rule = require_authenticated(session)?;
    let sub = String::from_utf8_lossy(&args[1]).to_ascii_uppercase();

    match sub.as_str() {
        "SETNAME" => {
            Authority::check_permission(rule, AuthMode::Read, &[])?;
            if args.len() != 3 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'client|setname' command".to_string(),
                ));
            }
            if args[2].iter().any(|&b| b.is_ascii_whitespace()) {
                return Ok(AdminOutcome::Reply(RespValue::error(
                    "ERR Client names cannot contain spaces, newlines or special characters.",
                )));
            }
            let name = String::from_utf8_lossy(&args[2]).into_owned();
            session.set_name(if name.is_empty() { None } else { Some(name) });
            Ok(AdminOutcome::Reply(RespValue::ok()))
        }
        "GETNAME" => {
            Authority::check_permission(rule, AuthMode::Read, &[])?;
            if args.len() != 2 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'client|getname' command".to_string(),
                ));
            }
            match session.name.as_deref() {
                Some(n) => Ok(AdminOutcome::Reply(RespValue::bulk(n))),
                None => Ok(AdminOutcome::Reply(RespValue::Null)),
            }
        }
        "ID" => {
            Authority::check_permission(rule, AuthMode::Read, &[])?;
            if args.len() != 2 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'client|id' command".to_string(),
                ));
            }
            Ok(AdminOutcome::Reply(RespValue::Integer(session.id as i64)))
        }
        "SETINFO" => {
            Authority::check_permission(rule, AuthMode::Read, &[])?;
            if args.len() != 4 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'client|setinfo' command".to_string(),
                ));
            }
            let attr = String::from_utf8_lossy(&args[2]).to_ascii_uppercase();
            let val = String::from_utf8_lossy(&args[3]).into_owned();
            match attr.as_str() {
                "LIB-NAME" => {
                    session.lib_name = if val.is_empty() { None } else { Some(val) };
                    Ok(AdminOutcome::Reply(RespValue::ok()))
                }
                "LIB-VER" => {
                    session.lib_ver = if val.is_empty() { None } else { Some(val) };
                    Ok(AdminOutcome::Reply(RespValue::ok()))
                }
                _ => Ok(AdminOutcome::Reply(RespValue::error(format!(
                    "ERR Unrecognized option '{}'",
                    attr
                )))),
            }
        }
        "INFO" => {
            Authority::check_permission(rule, AuthMode::Read, &[])?;
            if args.len() != 2 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'client|info' command".to_string(),
                ));
            }
            let line = format_client_line(
                session.id,
                &session.peer_addr,
                session.name.as_deref(),
                session.db,
                session.created_at.elapsed().as_secs(),
                &session.last_cmd,
                session.resp_version.as_u8(),
                session.lib_name.as_deref(),
                session.lib_ver.as_deref(),
            );
            Ok(AdminOutcome::Reply(RespValue::bulk(format!("{}\n", line))))
        }
        "LIST" => {
            Authority::check_permission(rule, AuthMode::Admin, &[])?;
            let mut entries: Vec<_> = ctx.clients.iter().map(|e| e.value().clone()).collect();
            entries.sort_by_key(|c| c.id);
            let mut out = String::new();
            for c in entries {
                let name = c.name.lock().clone();
                let last_cmd = c.last_cmd.lock().clone();
                let line = format_client_line(
                    c.id,
                    &c.peer_addr,
                    name.as_deref(),
                    c.db.load(Ordering::Relaxed),
                    c.created_at.elapsed().as_secs(),
                    &last_cmd,
                    c.resp.load(Ordering::Relaxed),
                    None,
                    None,
                );
                out.push_str(&line);
                out.push('\n');
            }
            Ok(AdminOutcome::Reply(RespValue::bulk(out)))
        }
        "PING" => {
            Authority::check_permission(rule, AuthMode::Read, &[])?;
            Ok(AdminOutcome::Reply(RespValue::pong()))
        }
        "REPLY" => {
            Authority::check_permission(rule, AuthMode::Read, &[])?;
            if args.len() != 3 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'client|reply' command".to_string(),
                ));
            }
            let mode = String::from_utf8_lossy(&args[2]).to_ascii_uppercase();
            match mode.as_str() {
                "ON" => {
                    session.reply_mode = ReplyMode::Normal;
                    Ok(AdminOutcome::Reply(RespValue::ok()))
                }
                "OFF" => {
                    session.reply_mode = ReplyMode::Off;
                    Ok(AdminOutcome::Reply(RespValue::ok()))
                }
                "SKIP" => {
                    session.reply_mode = ReplyMode::Skip;
                    Ok(AdminOutcome::Reply(RespValue::ok()))
                }
                _ => Ok(AdminOutcome::Reply(RespValue::error(
                    "ERR syntax error",
                ))),
            }
        }
        _ => {
            Authority::check_permission(rule, AuthMode::Admin, &[])?;
            Ok(AdminOutcome::Reply(RespValue::error(format!(
                "ERR unknown subcommand '{}'. Try CLIENT HELP.",
                sub
            ))))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn format_client_line(
    id: u64,
    addr: &str,
    name: Option<&str>,
    db: usize,
    age: u64,
    cmd: &str,
    resp: u8,
    lib_name: Option<&str>,
    lib_ver: Option<&str>,
) -> String {
    format!(
        "id={} addr={} fd=0 name={} age={} idle=0 flags=N db={} sub=0 psub=0 ssub=0 multi=-1 qbuf=0 qbuf-free=0 obl=0 oll=0 omem=0 resp={} cmd={} lib-name={} lib-ver={}",
        id,
        addr,
        name.unwrap_or(""),
        age,
        db,
        resp,
        if cmd.is_empty() { "NULL" } else { cmd },
        lib_name.unwrap_or(""),
        lib_ver.unwrap_or("")
    )
}

fn handle_config(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    args: &[Bytes],
) -> Result<AdminOutcome, ProxyError> {
    let rule = require_authenticated(session)?;
    let sub = String::from_utf8_lossy(&args[1]).to_ascii_uppercase();

    match sub.as_str() {
        "GET" => {
            if args.len() < 3 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'config|get' command".to_string(),
                ));
            }
            let is_databases_only =
                args.len() == 3 && args[2].eq_ignore_ascii_case(b"databases");
            if is_databases_only {
                Authority::check_permission(rule, AuthMode::Read, &[])?;
            } else {
                Authority::check_permission(rule, AuthMode::Admin, &[])?;
            }

            let all_entries = collect_config_entries(ctx);
            let mut matched = Vec::new();
            for pat_bytes in &args[2..] {
                let pat = String::from_utf8_lossy(pat_bytes);
                for (k, v) in &all_entries {
                    if glob_match_ci(&pat, k) {
                        matched.push((RespValue::bulk(k), RespValue::bulk(v)));
                    }
                }
            }

            let reply = match session.resp_version {
                RespVersion::Resp3 => RespValue::Map(matched),
                RespVersion::Resp2 => {
                    let mut flat = Vec::with_capacity(matched.len() * 2);
                    for (k, v) in matched {
                        flat.push(k);
                        flat.push(v);
                    }
                    RespValue::Array(flat)
                }
            };
            Ok(AdminOutcome::Reply(reply))
        }
        "SET" => {
            Authority::check_permission(rule, AuthMode::Admin, &[])?;
            if args.len() < 4 || (args.len() - 2) % 2 != 0 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'config|set' command".to_string(),
                ));
            }
            for pair in args[2..].chunks_exact(2) {
                let key = String::from_utf8_lossy(&pair[0]);
                let val = String::from_utf8_lossy(&pair[1]);
                apply_config_set(ctx, &key, &val)?;
            }
            Ok(AdminOutcome::Reply(RespValue::ok()))
        }
        "RESETSTAT" => {
            Authority::check_permission(rule, AuthMode::Admin, &[])?;
            if args.len() != 2 {
                return Err(ProxyError::WrongArity(
                    "wrong number of arguments for 'config|resetstat' command".to_string(),
                ));
            }
            ctx.metrics.reset_stats();
            ctx.logger
                .log_ops_hint("已通过 CONFIG RESETSTAT 清零统计计数器与延迟直方图", "");
            Ok(AdminOutcome::Reply(RespValue::ok()))
        }
        _ => {
            Authority::check_permission(rule, AuthMode::Admin, &[])?;
            Ok(AdminOutcome::Reply(RespValue::error(format!(
                "ERR unknown subcommand '{}'. Try CONFIG HELP.",
                sub
            ))))
        }
    }
}

fn collect_config_entries(ctx: &ProxyContext) -> Vec<(&'static str, String)> {
    vec![
        ("databases", ctx.pool.db_num().to_string()),
        ("bind", ctx.config.bind.clone()),
        ("Name", ctx.config.name.clone()),
        ("WorkerThreads", ctx.config.worker_threads.to_string()),
        (
            "MaxMemory",
            ctx.runtime_cfg
                .max_memory_bytes
                .load(Ordering::Relaxed)
                .to_string(),
        ),
        (
            "maxmemory",
            ctx.runtime_cfg
                .max_memory_bytes
                .load(Ordering::Relaxed)
                .to_string(),
        ),
        (
            "ClientTimeout",
            ctx.runtime_cfg.client_timeout_secs().to_string(),
        ),
        ("BufSize", ctx.config.buf_size.to_string()),
        ("AllowMissLog", ctx.logger.allow_miss_log().to_string()),
        ("ProbeSilent", ctx.logger.probe_silent().to_string()),
        (
            "StatusLogInterval",
            ctx.runtime_cfg.status_log_interval_secs().to_string(),
        ),
        (
            "SlowLogThresholdMs",
            ctx.runtime_cfg
                .slow_log_threshold_ms
                .load(Ordering::Relaxed)
                .to_string(),
        ),
        (
            "LogVerbSample",
            ctx.logger.log_sample(LogLevel::Verb).to_string(),
        ),
        (
            "LogDebugSample",
            ctx.logger.log_sample(LogLevel::Debug).to_string(),
        ),
        (
            "LogInfoSample",
            ctx.logger.log_sample(LogLevel::Info).to_string(),
        ),
        (
            "LogNoticeSample",
            ctx.logger.log_sample(LogLevel::Notice).to_string(),
        ),
        (
            "LogWarnSample",
            ctx.logger.log_sample(LogLevel::Warn).to_string(),
        ),
        (
            "LogErrorSample",
            ctx.logger.log_sample(LogLevel::Error).to_string(),
        ),
        ("save", String::new()),
        ("maxclients", "10000".to_string()),
    ]
}

fn apply_config_set(ctx: &ProxyContext, key: &str, val: &str) -> Result<(), ProxyError> {
    if let Some(level) = LogLevel::from_sample_config_key(key) {
        let parsed: u64 = val.trim().parse().map_err(|_| {
            ProxyError::WrongArity(format!(
                "Invalid argument '{}' for CONFIG SET '{}'",
                val, key
            ))
        })?;
        let old = ctx.logger.log_sample(level);
        ctx.logger.set_log_sample(level, parsed);
        ctx.logger
            .log_config_change(key, &old.to_string(), &parsed.to_string());
        return Ok(());
    }

    if key.eq_ignore_ascii_case("AllowMissLog") {
        let parsed = parse_bool_arg(val).ok_or_else(|| {
            ProxyError::WrongArity(format!(
                "Invalid argument '{}' for CONFIG SET '{}'",
                val, key
            ))
        })?;
        let old = ctx.logger.allow_miss_log();
        ctx.logger.set_allow_miss_log(parsed);
        ctx.logger
            .log_config_change("AllowMissLog", &old.to_string(), &parsed.to_string());
        return Ok(());
    }

    if key.eq_ignore_ascii_case("ProbeSilent") {
        let parsed = parse_bool_arg(val).ok_or_else(|| {
            ProxyError::WrongArity(format!(
                "Invalid argument '{}' for CONFIG SET '{}'",
                val, key
            ))
        })?;
        let old = ctx.logger.probe_silent();
        ctx.logger.set_probe_silent(parsed);
        ctx.logger
            .log_config_change("ProbeSilent", &old.to_string(), &parsed.to_string());
        return Ok(());
    }

    if key.eq_ignore_ascii_case("ClientTimeout") {
        let dur = parse_duration(val).map_err(|_| {
            ProxyError::WrongArity(format!(
                "Invalid argument '{}' for CONFIG SET '{}'",
                val, key
            ))
        })?;
        let old = ctx.runtime_cfg.client_timeout_secs();
        ctx.runtime_cfg.set_client_timeout(dur);
        ctx.logger.log_config_change(
            "ClientTimeout",
            &old.to_string(),
            &dur.as_secs().to_string(),
        );
        return Ok(());
    }

    if key.eq_ignore_ascii_case("MaxMemory") {
        let bytes = parse_size(val).map_err(|_| {
            ProxyError::WrongArity(format!(
                "Invalid argument '{}' for CONFIG SET '{}'",
                val, key
            ))
        })?;
        let old = ctx
            .runtime_cfg
            .max_memory_bytes
            .swap(bytes, Ordering::Relaxed);
        ctx.logger
            .log_config_change("MaxMemory", &old.to_string(), &bytes.to_string());
        return Ok(());
    }

    if key.eq_ignore_ascii_case("StatusLogInterval") {
        let dur = parse_duration(val).map_err(|_| {
            ProxyError::WrongArity(format!(
                "Invalid argument '{}' for CONFIG SET '{}'",
                val, key
            ))
        })?;
        let old = ctx.runtime_cfg.status_log_interval_secs();
        ctx.runtime_cfg.set_status_log_interval(dur);
        ctx.logger.log_config_change(
            "StatusLogInterval",
            &old.to_string(),
            &dur.as_secs().to_string(),
        );
        return Ok(());
    }

    if key.eq_ignore_ascii_case("SlowLogThresholdMs") {
        let ms: u64 = val.trim().parse().map_err(|_| {
            ProxyError::WrongArity(format!(
                "Invalid argument '{}' for CONFIG SET '{}'",
                val, key
            ))
        })?;
        let old = ctx
            .runtime_cfg
            .slow_log_threshold_ms
            .swap(ms, Ordering::Relaxed);
        ctx.logger
            .log_config_change("SlowLogThresholdMs", &old.to_string(), &ms.to_string());
        return Ok(());
    }

    Err(ProxyError::WrongArity(format!(
        "Unsupported CONFIG parameter: {}",
        key
    )))
}

fn parse_bool_arg(raw: &str) -> Option<bool> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("true")
        || t.eq_ignore_ascii_case("yes")
        || t.eq_ignore_ascii_case("on")
        || t == "1"
    {
        Some(true)
    } else if t.eq_ignore_ascii_case("false")
        || t.eq_ignore_ascii_case("no")
        || t.eq_ignore_ascii_case("off")
        || t == "0"
    {
        Some(false)
    } else {
        None
    }
}

fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let t: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

async fn handle_cluster_admin(
    ctx: &Arc<ProxyContext>,
    session: &mut ClientSession,
    args: &[Bytes],
) -> Result<AdminOutcome, ProxyError> {
    let rule = require_authenticated(session)?;
    let sub = String::from_utf8_lossy(&args[1]).to_ascii_uppercase();

    if sub == "KEYSLOT" {
        Authority::check_permission(rule, AuthMode::Read, &[])?;
        if args.len() != 3 {
            return Err(ProxyError::WrongArity(
                "wrong number of arguments for 'cluster|keyslot' command".to_string(),
            ));
        }
        return Ok(AdminOutcome::Reply(RespValue::Integer(
            key_slot(&args[2]) as i64
        )));
    }

    if ctx.pool.pool_type() != PoolType::Cluster {
        Authority::check_permission(rule, AuthMode::Read, &[])?;
        return Ok(AdminOutcome::Reply(RespValue::error(
            "ERR This instance has cluster support disabled",
        )));
    }

    let is_readonly_sub = matches!(
        sub.as_str(),
        "INFO" | "NODES" | "SLOTS" | "SHARDS" | "COUNTKEYSINSLOT" | "GETKEYSINSLOT" | "MYID" | "HELP"
    );
    if is_readonly_sub {
        Authority::check_permission(rule, AuthMode::Read, &[])?;
        let target = ctx.pool.select_node(None, true)?;
        let reply = execute_on_node(
            ctx,
            target.node,
            target.is_cluster_slave,
            0,
            session.resp_version,
            "cluster",
            args,
            "-",
        )
        .await?;
        Ok(AdminOutcome::Reply(reply))
    } else {
        Authority::check_permission(rule, AuthMode::Admin, &[])?;
        Ok(AdminOutcome::Reply(RespValue::error(format!(
            "ERR CLUSTER {} is not permitted through proxy",
            sub
        ))))
    }
}
