use std::sync::Arc;

use bytes::Bytes;
use futures::future::join_all;

use crate::error::ProxyError;
use crate::protocol::command::{CommandCategory, CommandSpec};
use crate::protocol::resp::RespValue;

use super::router::{
    ensure_same_shard, execute_on_group, execute_on_node, execute_single_backend,
    format_key_preview,
};
use super::{ClientSession, ProxyContext};

/// Handles Lua scripting (`EVAL`, `EVALSHA`, `EVAL_RO`, `EVALSHA_RO`, `SCRIPT`)
/// and Redis 7 Functions (`FCALL`, `FCALL_RO`, `FUNCTION`).
pub async fn handle_script_or_function(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    spec: &CommandSpec,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    match spec.category {
        CommandCategory::Script => {
            if spec.name == "script" {
                handle_script_subcommand(ctx, session, args).await
            } else {
                handle_keyed_script_or_fcall(ctx, session, spec, args).await
            }
        }
        CommandCategory::Function => {
            if spec.name == "function" {
                handle_function_subcommand(ctx, session, args).await
            } else {
                handle_keyed_script_or_fcall(ctx, session, spec, args).await
            }
        }
        _ => Err(ProxyError::Internal(format!(
            "非脚本/函数命令 '{}' 不应进入 script 处理器",
            spec.name
        ))),
    }
}

async fn handle_keyed_script_or_fcall(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    spec: &CommandSpec,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    let keys = ctx.commands.extract_keys(spec, args)?;
    if keys.is_empty() {
        return execute_on_group(ctx, session, 0, false, &spec.name, args).await;
    }

    ensure_same_shard(ctx.pool.as_ref(), &keys)?;
    let preview = format_key_preview(&keys);
    execute_single_backend(
        ctx,
        session,
        &spec.name,
        args,
        Some(keys[0]),
        spec.is_read(),
        &preview,
    )
    .await
}

async fn handle_script_subcommand(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    let sub = String::from_utf8_lossy(&args[1]).to_ascii_uppercase();
    match sub.as_str() {
        "LOAD" | "FLUSH" => broadcast_masters_first(ctx, session, "script", args).await,
        "KILL" => broadcast_masters_kill(ctx, session, "script", args).await,
        "EXISTS" | "DEBUG" | "HELP" => {
            execute_on_group(ctx, session, 0, false, "script", args).await
        }
        _ => execute_on_group(ctx, session, 0, false, "script", args).await,
    }
}

async fn handle_function_subcommand(
    ctx: &Arc<ProxyContext>,
    session: &ClientSession,
    args: &[Bytes],
) -> Result<RespValue, ProxyError> {
    let sub = String::from_utf8_lossy(&args[1]).to_ascii_uppercase();
    match sub.as_str() {
        "LOAD" | "DELETE" | "FLUSH" | "RESTORE" => {
            broadcast_masters_first(ctx, session, "function", args).await
        }
        "KILL" => broadcast_masters_kill(ctx, session, "function", args).await,
        "LIST" | "STATS" | "DUMP" | "HELP" => {
            execute_on_group(ctx, session, 0, false, "function", args).await
        }
        _ => execute_on_group(ctx, session, 0, false, "function", args).await,
    }
}

async fn broadcast_masters_first(
    ctx: &ProxyContext,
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

    let mut first_ok: Option<RespValue> = None;
    for res in results {
        let reply = res?;
        if reply.is_error() {
            return Ok(reply);
        }
        if first_ok.is_none() {
            first_ok = Some(reply);
        }
    }

    Ok(first_ok.unwrap_or_else(RespValue::ok))
}

async fn broadcast_masters_kill(
    ctx: &ProxyContext,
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

    let mut first_reply: Option<RespValue> = None;
    for reply in results.into_iter().flatten() {
        if !reply.is_error() {
            return Ok(reply);
        }
        if first_reply.is_none() {
            first_reply = Some(reply);
        }
    }

    first_reply.ok_or_else(|| ProxyError::NoServerAvailable("无法向 Master 节点发送 KILL".to_string()))
}
