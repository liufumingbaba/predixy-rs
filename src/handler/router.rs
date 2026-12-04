use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::future::join_all;

use crate::error::ProxyError;
use crate::pool::{format_host_port, normalize_addr, split_host_port, PoolType, ServerNodePool, ServerPool};
use crate::protocol::command::{CommandCategory, CommandSpec};
use crate::protocol::hash::key_slot;
use crate::protocol::resp::{RespValue, RespVersion};

use super::{ClientSession, ProxyContext};

const MAX_REDIRECTS: usize = 5;
const SCAN_CURSOR_MASK: u128 = (1u128 << 112) - 1;

/// Verifies that all extracted keys belong to the same shard/slot; otherwise returns `CrossShardNotSupported`.
pub fn ensure_same_shard(pool: &dyn ServerPool, keys: &[&[u8]]) -> Result<(), ProxyError> {
    if keys.len() <= 1 {
        return Ok(());
    }
    match pool.pool_type() {
        PoolType::Cluster => {
            let slot0 = key_slot(keys[0]);
            for k in &keys[1..] {
                if key_slot(k) != slot0 {
                    return Err(ProxyError::CrossShardNotSupported(
                        "Keys in request don't hash to the same slot".to_string(),
                    ));
                }
            }
        }
        PoolType::Standalone | PoolType::Sentinel => {
            if pool.group_count() > 1 {
                let g0 = pool.group_index_for_key(keys[0]);
                for k in &keys[1..] {
                    if pool.group_index_for_key(k) != g0 {
                        return Err(ProxyError::CrossShardNotSupported(
                            "Keys in request don't hash to the same shard".to_string(),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Formats a safe, length-bounded preview of the primary key for slow query logs.
pub fn format_key_preview(keys: &[&[u8]]) -> String {
    let Some(first) = keys.first() else {
        return "-".to_string();
    };
    let slice = &first[..first.len().min(64)];
    let s = String::from_utf8_lossy(slice);
    if first.len() > 64 {
        format!("{}...", s)
    } else {
        s.into_owned()
    }
}

/// Parses `-MOVED <slot> <addr>` or `-ASK <slot> <addr>` replies from Redis Cluster.
pub fn parse_cluster_redirect(
    reply: &RespValue,
    current_node_addr: &str,
) -> Option<(&'static str, u16, String)> {
    let raw = match reply {
        RespValue::SimpleError(b) | RespValue::BlobError(b) => std::str::from_utf8(b).ok()?,
        RespValue::Attributed { value, .. } => {
            return parse_cluster_redirect(value, current_node_addr);
        }
        _ => return None,
    };

    let mut parts = raw.split_whitespace();
    let kind_tok = parts.next()?;
    let kind: &'static str = if kind_tok.eq_ignore_ascii_case("MOVED") {
        "MOVED"
    } else if kind_tok.eq_ignore_ascii_case("ASK") {
        "ASK"
    } else {
        return None;
    };

    let slot: u16 = parts.next()?.parse().ok()?;
    let raw_addr = parts.next()?;
    let addr = if let Some(port) = raw_addr.strip_prefix(':') {
        let (host, _) = split_host_port(current_node_addr);
        format_host_port(host, port)
    } else {
        normalize_addr(raw_addr)
    };
    if addr.is_empty() {
        return None;
    }
    Some((kind, slot, addr))
}

/// Returns `true` if `reply` is a Redis `-READONLY ...` error.
pub fn is_readonly_reply(reply: &RespValue) -> bool {
    match reply {
        RespValue::SimpleError(b) | RespValue::BlobError(b) => {
            let s = String::from_utf8_lossy(b);
            let first = s.split_whitespace().next().unwrap_or("");
            first.eq_ignore_ascii_case("READONLY")
        }
        RespValue::Attributed { value, .. } => is_readonly_reply(value),
        _ => false,
    }
}

fn record_latency_and_slowlog(
    ctx: &ProxyContext,
    cmd_name: &str,
    key_preview: &str,
    backend_addr: &str,
    elapsed: Duration,
) {
    let elapsed_us = elapsed.as_micros() as u64;
    ctx.metrics.latency.record(cmd_name, elapsed_us);
    let threshold_ms = ctx.runtime_cfg.slow_log_threshold_ms.load(Ordering::Relaxed);
    let elapsed_ms = elapsed.as_millis() as u64;
    if threshold_ms > 0 && elapsed_ms >= threshold_ms {
        ctx.logger
            .log_slow_query(cmd_name, key_preview, elapsed_ms, threshold_ms, backend_addr);
    }
}

/// Executes a single command directly against a specified backend `ServerNodePool` (no redirect retry).
#[allow(clippy::too_many_arguments)]
pub async fn execute_on_node(
    ctx: &ProxyContext,
    node: Arc<ServerNodePool>,
    use_readonly: bool,
    db: usize,
    resp_version: RespVersion,
    cmd_name: &str,
    args: &[Bytes],
    key_preview: &str,
) -> Result<RespValue, ProxyError> {
    let started = Instant::now();
    let mut conn = match node
        .checkout_or_connect(db, resp_version, use_readonly, &ctx.logger)
        .await
    {
        Ok(c) => c,
        Err(err) => {
            node.record_failure(&err.to_string(), &ctx.logger);
            return Err(err);
        }
    };

    match conn.send_request(args, node.io_timeout()).await {
        Ok(reply) => {
            node.record_success();
            let addr = node.addr.clone();
            node.checkin(conn);
            record_latency_and_slowlog(ctx, cmd_name, key_preview, &addr, started.elapsed());
            Ok(reply)
        }
        Err(err) => {
            drop(conn);
            node.record_failure(&err.to_string(), &ctx.logger);
            Err(err)
        }
    }
}

#[derive(Clone, Copy)]
enum RouteScope<'a> {
    ByKey(Option<&'a [u8]>),
    ByGroup(usize),
}

/// Executes a command against a routed backend target with transparent Cluster `MOVED`/`ASK`
/// redirections, `-READONLY` master fallback, and replica read failover.
pub async fn execute_single_backend(
    ctx: &ProxyContext,
    session: &ClientSession,
    cmd_name: &str,
    args: &[Bytes],
    route_key: Option<&[u8]>,
    is_read: bool,
    key_preview: &str,
) -> Result<RespValue, ProxyError> {
    execute_with_scope(
        ctx,
        session.db,
        session.resp_version,
        cmd_name,
        args,
        RouteScope::ByKey(route_key),
        is_read,
        key_preview,
    )
    .await
}

/// Executes a single-key/single-shard command using explicit session parameters (`db`, `resp_version`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_single_backend_params(
    ctx: &ProxyContext,
    db: usize,
    resp_version: RespVersion,
    cmd_name: &str,
    args: &[Bytes],
    route_key: Option<&[u8]>,
    is_read: bool,
    key_preview: &str,
) -> Result<RespValue, ProxyError> {
    execute_with_scope(
        ctx,
        db,
        resp_version,
        cmd_name,
        args,
        RouteScope::ByKey(route_key),
        is_read,
        key_preview,
    )
    .await
}

/// Executes a command targeting a specific shard group index with redirect/`READONLY` recovery.
pub async fn execute_on_group(
    ctx: &ProxyContext,
    session: &ClientSession,
    group_idx: usize,
    is_read: bool,
    cmd_name: &str,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    execute_with_scope(
        ctx,
        session.db,
        session.resp_version,
        cmd_name,
        args,
        RouteScope::ByGroup(group_idx),
        is_read,
        "-",
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_with_scope(
    ctx: &ProxyContext,
    db: usize,
    resp_version: RespVersion,
    cmd_name: &str,
    args: &[Bytes],
    scope: RouteScope<'_>,
    is_read: bool,
    key_preview: &str,
) -> Result<RespValue, ProxyError> {
    let started = Instant::now();
    let initial = match scope {
        RouteScope::ByKey(k) => ctx.pool.select_node(k, is_read)?,
        RouteScope::ByGroup(g) => ctx.pool.select_node_for_group(g, is_read)?,
    };

    let mut current_node = initial.node;
    let mut use_asking = false;
    let mut use_readonly = initial.is_cluster_slave;

    for attempt in 0..=MAX_REDIRECTS {
        let mut conn = match current_node
            .checkout_or_connect(db, resp_version, use_readonly, &ctx.logger)
            .await
        {
            Ok(c) => c,
            Err(err) => {
                current_node.record_failure(&err.to_string(), &ctx.logger);
                if is_read && current_node.role().is_slave() && attempt < MAX_REDIRECTS {
                    if let Ok(fallback) = select_master_by_scope(ctx.pool.as_ref(), scope) {
                        current_node = fallback.node;
                        use_asking = false;
                        use_readonly = false;
                        continue;
                    }
                }
                return Err(err);
            }
        };

        let send_res = if use_asking {
            conn.send_asking_and_request(args, current_node.io_timeout())
                .await
        } else {
            conn.send_request(args, current_node.io_timeout()).await
        };

        match send_res {
            Ok(reply) => {
                current_node.record_success();
                let node_addr = current_node.addr.clone();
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
                        if let Ok(fallback) = select_master_by_scope(ctx.pool.as_ref(), scope) {
                            current_node = fallback.node;
                            use_asking = kind == "ASK";
                            use_readonly = false;
                            continue;
                        }
                    }

                    if is_readonly_reply(&reply) {
                        ctx.pool.on_readonly_error(&node_addr);
                        if let Ok(mut new_master) = select_master_by_scope(ctx.pool.as_ref(), scope)
                        {
                            if new_master.node.addr == node_addr {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                if let Ok(refreshed) =
                                    select_master_by_scope(ctx.pool.as_ref(), scope)
                                {
                                    new_master = refreshed;
                                }
                            }
                            if new_master.node.addr != node_addr || use_readonly {
                                current_node = new_master.node;
                                use_asking = false;
                                use_readonly = false;
                                continue;
                            }
                        }
                    }
                }

                record_latency_and_slowlog(
                    ctx,
                    cmd_name,
                    key_preview,
                    &node_addr,
                    started.elapsed(),
                );
                return Ok(reply);
            }
            Err(err) => {
                drop(conn);
                current_node.record_failure(&err.to_string(), &ctx.logger);
                if is_read && current_node.role().is_slave() && attempt < MAX_REDIRECTS {
                    if let Ok(fallback) = select_master_by_scope(ctx.pool.as_ref(), scope) {
                        current_node = fallback.node;
                        use_asking = false;
                        use_readonly = false;
                        continue;
                    }
                }
                return Err(err);
            }
        }
    }

    Err(ProxyError::NoServerAvailable(
        "集群重定向次数超过最大限制".to_string(),
    ))
}

fn select_master_by_scope(
    pool: &dyn ServerPool,
    scope: RouteScope<'_>,
) -> Result<crate::pool::RouteTarget, ProxyError> {
    match scope {
        RouteScope::ByKey(k) => pool.select_master_for_key(k),
        RouteScope::ByGroup(g) => pool.select_node_for_group(g, false),
    }
}

/// Broadcasts an integer-returning command (such as `DBSIZE`) to all masters and sums the result.
pub async fn execute_broadcast_sum_i64(
    ctx: &ProxyContext,
    session: &ClientSession,
    cmd_name: &str,
    args: &[Bytes],
) -> Result<i64, ProxyError> {
    let masters = ctx.pool.all_masters();
    if masters.is_empty() {
        return Err(ProxyError::NoServerAvailable(
            "当前没有可用的 Master 节点".to_string(),
        ));
    }

    let db = session.db;
    let resp_ver = session.resp_version;
    let futs = masters.into_iter().map(|node| async move {
        execute_on_node(ctx, node, false, db, resp_ver, cmd_name, args, "-").await
    });
    let results = join_all(futs).await;

    let mut total = 0i64;
    for res in results {
        let reply = res?;
        match reply.into_inner() {
            RespValue::Integer(n) => {
                total = total.saturating_add(n);
            }
            RespValue::SimpleError(e) | RespValue::BlobError(e) => {
                return Err(ProxyError::Protocol(
                    String::from_utf8_lossy(&e).into_owned(),
                ));
            }
            other => {
                return Err(ProxyError::Protocol(format!(
                    "expected integer reply from '{}', got {:?}",
                    cmd_name, other
                )));
            }
        }
    }
    Ok(total)
}

/// Routes and executes multi-key, scan, keyspace-global, and normal commands.
pub async fn handle_routed_command(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    spec: &CommandSpec,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    let keys = ctx.commands.extract_keys(spec, args)?;

    match spec.category {
        CommandCategory::MultiKeyRead
        | CommandCategory::MultiKeyWrite
        | CommandCategory::MultiKeyValWrite => {
            handle_multi_key(ctx, session, spec, args, &keys).await
        }
        CommandCategory::MultiKeyDest => {
            ensure_same_shard(ctx.pool.as_ref(), &keys)?;
            let preview = format_key_preview(&keys);
            execute_single_backend(
                ctx,
                session,
                &spec.name,
                args,
                keys.first().copied(),
                spec.is_read(),
                &preview,
            )
            .await
        }
        CommandCategory::Scan => {
            if spec.name == "scan" {
                handle_global_scan(ctx, session, args).await
            } else if spec.name == "keys" {
                handle_keys_command(ctx, session, args).await
            } else {
                // HSCAN / SSCAN / ZSCAN operate on a single key
                let preview = format_key_preview(&keys);
                execute_single_backend(
                    ctx,
                    session,
                    &spec.name,
                    args,
                    keys.first().copied(),
                    spec.is_read(),
                    &preview,
                )
                .await
            }
        }
        CommandCategory::LocalAdmin => match spec.name.as_str() {
            "dbsize" => {
                if ctx.pool.group_count() <= 1 {
                    execute_on_group(ctx, session, 0, true, "dbsize", args).await
                } else {
                    let sum = execute_broadcast_sum_i64(ctx, session, "dbsize", args).await?;
                    Ok(RespValue::Integer(sum))
                }
            }
            "flushdb" | "flushall" => handle_flush_all_masters(ctx, session, &spec.name, args).await,
            _ => Err(ProxyError::UnknownCommand(spec.name.clone())),
        },
        CommandCategory::Normal | CommandCategory::PubSub => {
            if spec.name == "randomkey" {
                return handle_randomkey(ctx, session, args).await;
            }
            if keys.len() > 1 {
                ensure_same_shard(ctx.pool.as_ref(), &keys)?;
            }
            let preview = format_key_preview(&keys);
            let is_read = spec.is_read() && spec.category != CommandCategory::PubSub;
            execute_single_backend(
                ctx,
                session,
                &spec.name,
                args,
                keys.first().copied(),
                is_read,
                &preview,
            )
            .await
        }
        _ => Err(ProxyError::Internal(format!(
            "命令 '{}' 路由类别 {:?} 未匹配",
            spec.name, spec.category
        ))),
    }
}

fn shard_bucket_id(pool: &dyn ServerPool, key: &[u8]) -> usize {
    match pool.pool_type() {
        PoolType::Cluster => key_slot(key) as usize,
        PoolType::Standalone | PoolType::Sentinel => {
            if pool.group_count() <= 1 {
                0
            } else {
                pool.group_index_for_key(key)
            }
        }
    }
}

async fn handle_multi_key(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    spec: &CommandSpec,
    args: &[Bytes],
    keys: &[&[u8]],
) -> Result<RespValue, ProxyError> {
    if spec.name == "msetnx" {
        ensure_same_shard(ctx.pool.as_ref(), keys)?;
        let preview = format_key_preview(keys);
        return execute_single_backend(
            ctx,
            session,
            &spec.name,
            args,
            keys.first().copied(),
            false,
            &preview,
        )
        .await;
    }

    // Fast path: single-group Standalone/Sentinel or all keys map to the same slot/shard.
    let first_bucket = keys.first().map(|k| shard_bucket_id(ctx.pool.as_ref(), k));
    let all_same_bucket = first_bucket
        .map(|b0| keys.iter().all(|k| shard_bucket_id(ctx.pool.as_ref(), k) == b0))
        .unwrap_or(true);

    if all_same_bucket {
        let preview = format_key_preview(keys);
        return execute_single_backend(
            ctx,
            session,
            &spec.name,
            args,
            keys.first().copied(),
            spec.is_read(),
            &preview,
        )
        .await;
    }

    match spec.name.as_str() {
        "mget" => execute_split_mget(ctx, session, args).await,
        "mset" => execute_split_mset(ctx, session, args).await,
        "del" | "unlink" | "exists" | "touch" => {
            execute_split_int_sum(ctx, session, spec, args).await
        }
        _ => {
            ensure_same_shard(ctx.pool.as_ref(), keys)?;
            let preview = format_key_preview(keys);
            execute_single_backend(
                ctx,
                session,
                &spec.name,
                args,
                keys.first().copied(),
                spec.is_read(),
                &preview,
            )
            .await
        }
    }
}

async fn execute_split_mget(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    let key_count = args.len() - 1;
    let mut buckets: BTreeMap<usize, Vec<(usize, Bytes)>> = BTreeMap::new();
    for (idx, key_bytes) in args[1..].iter().enumerate() {
        let bucket = shard_bucket_id(ctx.pool.as_ref(), key_bytes);
        buckets
            .entry(bucket)
            .or_default()
            .push((idx, key_bytes.clone()));
    }

    let db = session.db;
    let resp_ver = session.resp_version;
    let tasks = buckets.into_values().map(|entries| {
        let ctx = Arc::clone(ctx);
        async move {
            let mut sub_args = Vec::with_capacity(1 + entries.len());
            sub_args.push(Bytes::from_static(b"MGET"));
            let mut orig_indices = Vec::with_capacity(entries.len());
            for (orig_idx, key) in entries {
                orig_indices.push(orig_idx);
                sub_args.push(key);
            }
            let route_key = sub_args[1].clone();
            let preview = format_key_preview(&[route_key.as_ref()]);
            let reply = execute_with_scope(
                &ctx,
                db,
                resp_ver,
                "mget",
                &sub_args,
                RouteScope::ByKey(Some(route_key.as_ref())),
                true,
                &preview,
            )
            .await?;
            Ok::<(Vec<usize>, RespValue), ProxyError>((orig_indices, reply))
        }
    });

    let results = join_all(tasks).await;
    let mut assembled = vec![RespValue::Null; key_count];

    for res in results {
        let (indices, reply) = res?;
        match reply.into_inner() {
            err @ (RespValue::SimpleError(_) | RespValue::BlobError(_)) => return Ok(err),
            RespValue::Array(vals) if vals.len() == indices.len() => {
                for (pos, val) in indices.into_iter().zip(vals.into_iter()) {
                    assembled[pos] = val;
                }
            }
            other => {
                return Err(ProxyError::Protocol(format!(
                    "MGET sub-reply element count mismatch: {:?}",
                    other
                )));
            }
        }
    }

    Ok(RespValue::Array(assembled))
}

async fn execute_split_mset(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    let mut buckets: BTreeMap<usize, Vec<(Bytes, Bytes)>> = BTreeMap::new();
    for pair in args[1..].chunks_exact(2) {
        let bucket = shard_bucket_id(ctx.pool.as_ref(), &pair[0]);
        buckets
            .entry(bucket)
            .or_default()
            .push((pair[0].clone(), pair[1].clone()));
    }

    let db = session.db;
    let resp_ver = session.resp_version;
    let tasks = buckets.into_values().map(|pairs| {
        let ctx = Arc::clone(ctx);
        async move {
            let mut sub_args = Vec::with_capacity(1 + pairs.len() * 2);
            sub_args.push(Bytes::from_static(b"MSET"));
            for (k, v) in pairs {
                sub_args.push(k);
                sub_args.push(v);
            }
            let route_key = sub_args[1].clone();
            let preview = format_key_preview(&[route_key.as_ref()]);
            execute_with_scope(
                &ctx,
                db,
                resp_ver,
                "mset",
                &sub_args,
                RouteScope::ByKey(Some(route_key.as_ref())),
                false,
                &preview,
            )
            .await
        }
    });

    let results = join_all(tasks).await;
    for res in results {
        let reply = res?;
        if reply.is_error() {
            return Ok(reply);
        }
    }
    Ok(RespValue::ok())
}

async fn execute_split_int_sum(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    spec: &CommandSpec,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    let mut buckets: BTreeMap<usize, Vec<Bytes>> = BTreeMap::new();
    for key_bytes in &args[1..] {
        let bucket = shard_bucket_id(ctx.pool.as_ref(), key_bytes);
        buckets.entry(bucket).or_default().push(key_bytes.clone());
    }

    let cmd_header = args[0].clone();
    let cmd_name = spec.name.clone();
    let is_read = spec.is_read();
    let db = session.db;
    let resp_ver = session.resp_version;

    let tasks = buckets.into_values().map(|keys| {
        let ctx = Arc::clone(ctx);
        let cmd_header = cmd_header.clone();
        let cmd_name = cmd_name.clone();
        async move {
            let mut sub_args = Vec::with_capacity(1 + keys.len());
            sub_args.push(cmd_header);
            sub_args.extend(keys);
            let route_key = sub_args[1].clone();
            let preview = format_key_preview(&[route_key.as_ref()]);
            execute_with_scope(
                &ctx,
                db,
                resp_ver,
                &cmd_name,
                &sub_args,
                RouteScope::ByKey(Some(route_key.as_ref())),
                is_read,
                &preview,
            )
            .await
        }
    });

    let results = join_all(tasks).await;
    let mut sum = 0i64;
    for res in results {
        let reply = res?;
        match reply.into_inner() {
            err @ (RespValue::SimpleError(_) | RespValue::BlobError(_)) => return Ok(err),
            RespValue::Integer(n) => sum = sum.saturating_add(n),
            other => {
                return Err(ProxyError::Protocol(format!(
                    "expected integer reply from '{}', got {:?}",
                    spec.name, other
                )));
            }
        }
    }
    Ok(RespValue::Integer(sum))
}

async fn handle_global_scan(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    let total_groups = ctx.pool.group_count();
    if total_groups == 0 {
        return Err(ProxyError::NoServerAvailable(
            "当前没有可用的后端分片".to_string(),
        ));
    }

    if total_groups == 1 {
        return execute_on_group(ctx, session, 0, false, "scan", args).await;
    }

    let raw_cursor_str = std::str::from_utf8(&args[1]).unwrap_or("");
    let Ok(raw_cursor) = raw_cursor_str.parse::<u128>() else {
        return Ok(RespValue::error("ERR invalid cursor"));
    };

    let group_idx = (raw_cursor >> 112) as usize;
    let backend_cursor = raw_cursor & SCAN_CURSOR_MASK;

    if group_idx >= total_groups {
        return Ok(RespValue::Array(vec![
            RespValue::bulk("0"),
            RespValue::Array(Vec::new()),
        ]));
    }

    let mut sub_args = args.to_vec();
    sub_args[1] = Bytes::from(backend_cursor.to_string());

    let reply = execute_on_group(ctx, session, group_idx, false, "scan", &sub_args).await?;
    match reply.into_inner() {
        err @ (RespValue::SimpleError(_) | RespValue::BlobError(_)) => Ok(err),
        RespValue::Array(mut parts) if parts.len() == 2 => {
            let Some(next_str) = parts[0].as_str() else {
                return Err(ProxyError::Protocol(
                    "backend SCAN returned non-string cursor".to_string(),
                ));
            };
            let next_backend: u128 = next_str.parse().map_err(|_| {
                ProxyError::Protocol(format!("backend SCAN returned invalid cursor: {}", next_str))
            })?;
            if next_backend > SCAN_CURSOR_MASK {
                return Err(ProxyError::Protocol(
                    "backend SCAN cursor exceeds 112-bit encoding capacity".to_string(),
                ));
            }

            let combined: u128 = if next_backend != 0 {
                ((group_idx as u128) << 112) | next_backend
            } else if group_idx + 1 < total_groups {
                ((group_idx + 1) as u128) << 112
            } else {
                0
            };

            let keys_part = parts.swap_remove(1);
            Ok(RespValue::Array(vec![
                RespValue::bulk(combined.to_string()),
                keys_part,
            ]))
        }
        other => Err(ProxyError::Protocol(format!(
            "unexpected SCAN reply format: {:?}",
            other
        ))),
    }
}

async fn handle_keys_command(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    if ctx.pool.group_count() <= 1 {
        return execute_on_group(ctx, session, 0, false, "keys", args).await;
    }

    let masters = ctx.pool.all_masters();
    if masters.is_empty() {
        return Err(ProxyError::NoServerAvailable(
            "当前没有可用的 Master 节点".to_string(),
        ));
    }

    let db = session.db;
    let resp_ver = session.resp_version;
    let futs = masters.into_iter().map(|node| async move {
        execute_on_node(ctx, node, false, db, resp_ver, "keys", args, "-").await
    });
    let results = join_all(futs).await;

    let mut seen: HashSet<Bytes> = HashSet::new();
    let mut merged: Vec<RespValue> = Vec::new();
    for res in results {
        let reply = res?;
        match reply.into_inner() {
            err @ (RespValue::SimpleError(_) | RespValue::BlobError(_)) => return Ok(err),
            RespValue::Array(items) => {
                for item in items {
                    if let Some(raw) = item.as_bytes() {
                        let key = Bytes::copy_from_slice(raw);
                        if seen.insert(key.clone()) {
                            merged.push(RespValue::BulkString(key));
                        }
                    }
                }
            }
            other => {
                return Err(ProxyError::Protocol(format!(
                    "unexpected KEYS reply: {:?}",
                    other
                )));
            }
        }
    }
    Ok(RespValue::Array(merged))
}

async fn handle_randomkey(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    let total_groups = ctx.pool.group_count();
    if total_groups <= 1 {
        return execute_on_group(ctx, session, 0, true, "randomkey", args).await;
    }

    let first = execute_single_backend(ctx, session, "randomkey", args, None, true, "-").await?;
    if !first.is_null() {
        return Ok(first);
    }

    for g in 0..total_groups {
        if let Ok(reply) = execute_on_group(ctx, session, g, true, "randomkey", args).await {
            if !reply.is_null() {
                return Ok(reply);
            }
        }
    }
    Ok(RespValue::Null)
}

async fn handle_flush_all_masters(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    cmd_name: &str,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    let masters = ctx.pool.all_masters();
    if masters.is_empty() {
        return Err(ProxyError::NoServerAvailable(
            "当前没有可用的 Master 节点".to_string(),
        ));
    }

    let db = session.db;
    let resp_ver = session.resp_version;
    let futs = masters.into_iter().map(|node| async move {
        execute_on_node(ctx, node, false, db, resp_ver, cmd_name, args, "-").await
    });
    let results = join_all(futs).await;

    for res in results {
        let reply = res?;
        if reply.is_error() {
            return Ok(reply);
        }
    }
    Ok(RespValue::ok())
}
