use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::ProxyError;

use super::lexer::{tokenize, SourceLocation, Token, TokenKind};
use super::model::{
    AuthMode, AuthRuleConf, AuthorityConf, ClusterPoolConf, CommandFilterRule, CommonPoolConf,
    CustomCommandConf, DataCenterConf, DistributionMode, HashAlgorithm, KeyPosition,
    LatencyMonitorConf, LogRotateConfig, ProxyConfig, ReadPolicyConf, RefreshMethod,
    ServerGroupConf, ServerNodeConf, ServerPoolConf, StandalonePoolConf,
};

const MAX_INCLUDE_DEPTH: usize = 16;

#[derive(Debug, Clone)]
struct ConfigNode {
    key: Token,
    args: Vec<Token>,
    children: Option<Vec<ConfigNode>>,
}

impl ConfigNode {
    fn loc(&self) -> &SourceLocation {
        &self.key.loc
    }

    fn key_str(&self) -> Option<&str> {
        self.key.as_str()
    }
}

impl ProxyConfig {
    /// Loads and validates a `ProxyConfig` from a `.conf` file on disk.
    pub fn from_file(path: &Path) -> Result<Self, ProxyError> {
        let canonical = std::fs::canonicalize(path).map_err(|e| {
            ProxyError::Config(format!(
                "无法访问配置文件 '{}': {}（请检查文件路径和权限）",
                path.display(),
                e
            ))
        })?;
        let content = std::fs::read_to_string(&canonical).map_err(|e| {
            ProxyError::Config(format!(
                "读取配置文件 '{}' 失败: {}",
                path.display(),
                e
            ))
        })?;
        let display_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| path.display().to_string());
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        let mut include_stack = vec![canonical];
        let tokens = load_expanded_tokens(
            &display_name,
            &content,
            base_dir,
            &mut include_stack,
            0,
        )?;
        parse_from_tokens(&tokens)
    }

    /// Parses and validates a `ProxyConfig` from in-memory configuration content,
    /// resolving any `Include` directives relative to `base_dir`.
    pub fn from_str_with_base(content: &str, base_dir: &Path) -> Result<Self, ProxyError> {
        let mut include_stack = Vec::new();
        let tokens = load_expanded_tokens(
            "<config>",
            content,
            base_dir,
            &mut include_stack,
            0,
        )?;
        parse_from_tokens(&tokens)
    }
}

fn load_expanded_tokens(
    file_name: &str,
    content: &str,
    base_dir: &Path,
    include_stack: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<Vec<Token>, ProxyError> {
    let raw_tokens = tokenize(file_name, content)?;
    let mut out = Vec::with_capacity(raw_tokens.len());
    let mut i = 0usize;
    let mut at_stmt_start = true;

    while i < raw_tokens.len() {
        let tok = &raw_tokens[i];
        match &tok.kind {
            TokenKind::Newline => {
                out.push(tok.clone());
                at_stmt_start = true;
                i += 1;
            }
            TokenKind::LBrace | TokenKind::RBrace => {
                out.push(tok.clone());
                at_stmt_start = true;
                i += 1;
            }
            TokenKind::Ident(kw) if at_stmt_start && kw.eq_ignore_ascii_case("Include") => {
                let kw_loc = tok.loc.clone();
                i += 1;
                let mut args = Vec::new();
                while i < raw_tokens.len() {
                    match &raw_tokens[i].kind {
                        TokenKind::Newline => {
                            i += 1;
                            break;
                        }
                        TokenKind::RBrace => {
                            break;
                        }
                        TokenKind::LBrace => {
                            return Err(ProxyError::Config(format!(
                                "{}: Include 指令不支持 '{{ ... }}' 块语法",
                                kw_loc
                            )));
                        }
                        _ => {
                            args.push(raw_tokens[i].clone());
                            i += 1;
                        }
                    }
                }

                if args.len() != 1 {
                    return Err(ProxyError::Config(format!(
                        "{}: Include 指令必须且只能包含 1 个文件路径参数（实际 {} 个）",
                        kw_loc,
                        args.len()
                    )));
                }

                let arg_tok = &args[0];
                let rel_str = arg_tok.as_str().ok_or_else(|| {
                    ProxyError::Config(format!(
                        "{}: Include 文件路径参数无效（{}）",
                        arg_tok.loc,
                        arg_tok.describe()
                    ))
                })?;
                if rel_str.is_empty() {
                    return Err(ProxyError::Config(format!(
                        "{}: Include 文件路径不能为空",
                        arg_tok.loc
                    )));
                }

                let next_depth = depth + 1;
                if next_depth > MAX_INCLUDE_DEPTH {
                    return Err(ProxyError::Config(format!(
                        "{}: Include 嵌套深度超过最大限制 ({})，请检查配置文件引用层级",
                        kw_loc, MAX_INCLUDE_DEPTH
                    )));
                }

                let rel_path = Path::new(rel_str);
                let resolved_path = if rel_path.is_absolute() {
                    rel_path.to_path_buf()
                } else {
                    base_dir.join(rel_path)
                };

                let canonical = std::fs::canonicalize(&resolved_path).map_err(|e| {
                    ProxyError::Config(format!(
                        "{}: 无法加载 Include 文件 '{}': {}（解析路径: '{}'）",
                        arg_tok.loc,
                        rel_str,
                        e,
                        resolved_path.display()
                    ))
                })?;

                if include_stack.iter().any(|existing| existing == &canonical) {
                    let chain: Vec<String> = include_stack
                        .iter()
                        .map(|p| p.display().to_string())
                        .chain(std::iter::once(canonical.display().to_string()))
                        .collect();
                    return Err(ProxyError::Config(format!(
                        "{}: 检测到循环 Include '{}'（引用链: {}）",
                        arg_tok.loc,
                        rel_str,
                        chain.join(" -> ")
                    )));
                }

                let inc_content = std::fs::read_to_string(&canonical).map_err(|e| {
                    ProxyError::Config(format!(
                        "{}: 读取 Include 文件 '{}' 失败: {}",
                        arg_tok.loc,
                        resolved_path.display(),
                        e
                    ))
                })?;

                let child_display = resolved_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(rel_str)
                    .to_string();
                let child_base = resolved_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(base_dir);

                include_stack.push(canonical);
                let expanded = load_expanded_tokens(
                    &child_display,
                    &inc_content,
                    child_base,
                    include_stack,
                    next_depth,
                )?;
                include_stack.pop();

                out.extend(expanded);
                if !matches!(out.last().map(|t| &t.kind), Some(TokenKind::Newline)) {
                    out.push(Token {
                        kind: TokenKind::Newline,
                        loc: kw_loc,
                    });
                }
                at_stmt_start = true;
            }
            _ => {
                out.push(tok.clone());
                at_stmt_start = false;
                i += 1;
            }
        }
    }

    Ok(out)
}

fn parse_nodes(
    tokens: &[Token],
    idx: &mut usize,
    open_brace_loc: Option<&SourceLocation>,
) -> Result<Vec<ConfigNode>, ProxyError> {
    let mut nodes = Vec::new();
    while *idx < tokens.len() {
        while *idx < tokens.len() && matches!(tokens[*idx].kind, TokenKind::Newline) {
            *idx += 1;
        }
        if *idx >= tokens.len() {
            break;
        }
        let tok = &tokens[*idx];
        match &tok.kind {
            TokenKind::RBrace => {
                if open_brace_loc.is_some() {
                    *idx += 1;
                    return Ok(nodes);
                }
                return Err(ProxyError::Config(format!(
                    "{}: 多余的右大括号 '}}'，没有匹配的 '{{'",
                    tok.loc
                )));
            }
            TokenKind::LBrace => {
                return Err(ProxyError::Config(format!(
                    "{}: 意外的 '{{'，缺少配置指令名",
                    tok.loc
                )));
            }
            _ => {
                let key = tok.clone();
                *idx += 1;
                let mut args = Vec::new();
                let mut children = None;
                while *idx < tokens.len() {
                    match &tokens[*idx].kind {
                        TokenKind::Newline => {
                            *idx += 1;
                            break;
                        }
                        TokenKind::RBrace => {
                            break;
                        }
                        TokenKind::LBrace => {
                            let brace_loc = tokens[*idx].loc.clone();
                            *idx += 1;
                            let sub = parse_nodes(tokens, idx, Some(&brace_loc))?;
                            children = Some(sub);
                            break;
                        }
                        _ => {
                            args.push(tokens[*idx].clone());
                            *idx += 1;
                        }
                    }
                }
                nodes.push(ConfigNode {
                    key,
                    args,
                    children,
                });
            }
        }
    }

    if let Some(loc) = open_brace_loc {
        return Err(ProxyError::Config(format!(
            "{}: 配置块的 '{{' 未闭合，缺少匹配的 '}}'",
            loc
        )));
    }
    Ok(nodes)
}

fn parse_from_tokens(tokens: &[Token]) -> Result<ProxyConfig, ProxyError> {
    let mut idx = 0usize;
    let nodes = parse_nodes(tokens, &mut idx, None)?;
    build_proxy_config(&nodes)
}

fn build_proxy_config(nodes: &[ConfigNode]) -> Result<ProxyConfig, ProxyError> {
    let mut cfg = ProxyConfig::default();
    let mut authority_node: Option<&ConfigNode> = None;
    let mut pool_node: Option<&ConfigNode> = None;
    let mut dc_nodes: Vec<&ConfigNode> = Vec::new();
    let mut custom_cmd_nodes: Vec<&ConfigNode> = Vec::new();
    let mut latency_nodes: Vec<&ConfigNode> = Vec::new();

    for node in nodes {
        let key = node.key_str().ok_or_else(|| {
            ProxyError::Config(format!(
                "{}: 无效的全局配置指令 {}",
                node.loc(),
                node.key.describe()
            ))
        })?;

        if key.eq_ignore_ascii_case("Name") {
            cfg.name = take_single_string(node)?;
        } else if key.eq_ignore_ascii_case("Bind") {
            let bind = take_single_non_empty_string(node)?;
            cfg.bind = bind;
        } else if key.eq_ignore_ascii_case("WorkerThreads") {
            cfg.worker_threads = take_usize_range(node, 1, usize::MAX)?;
        } else if key.eq_ignore_ascii_case("MaxMemory") {
            let s = take_single_non_empty_string(node)?;
            cfg.max_memory = parse_size(&s).map_err(|msg| {
                ProxyError::Config(format!("{}: MaxMemory 配置无效: {}", node.loc(), msg))
            })?;
        } else if key.eq_ignore_ascii_case("ClientTimeout") {
            let s = take_single_non_empty_string(node)?;
            cfg.client_timeout = parse_duration(&s).map_err(|msg| {
                ProxyError::Config(format!("{}: ClientTimeout 配置无效: {}", node.loc(), msg))
            })?;
        } else if key.eq_ignore_ascii_case("BufSize") {
            cfg.buf_size = take_usize_range(node, 1, usize::MAX)?;
        } else if key.eq_ignore_ascii_case("Log") || key.eq_ignore_ascii_case("LogFile") {
            let path = take_single_string(node)?;
            cfg.log = if path.is_empty() { None } else { Some(path) };
        } else if key.eq_ignore_ascii_case("LogRotate") {
            ensure_no_block(node)?;
            if node.args.is_empty() {
                return Err(ProxyError::Config(format!(
                    "{}: LogRotate 缺少轮转参数（示例: LogRotate 1d 或 LogRotate 1d 2G 或 LogRotate 2h 500M）",
                    node.loc()
                )));
            }
            let parts: Vec<&str> = node
                .args
                .iter()
                .map(|a| {
                    a.as_str().ok_or_else(|| {
                        ProxyError::Config(format!(
                            "{}: LogRotate 参数格式无效: {}",
                            a.loc,
                            a.describe()
                        ))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let rot = parse_log_rotate(&parts).map_err(|msg| {
                ProxyError::Config(format!("{}: LogRotate 配置无效: {}", node.loc(), msg))
            })?;
            cfg.log_rotate = Some(rot);
        } else if key.eq_ignore_ascii_case("AllowMissLog") {
            cfg.allow_miss_log = take_bool(node)?;
        } else if key.eq_ignore_ascii_case("LogVerbSample") {
            cfg.log_verb_sample = take_u64(node)?;
        } else if key.eq_ignore_ascii_case("LogDebugSample") {
            cfg.log_debug_sample = take_u64(node)?;
        } else if key.eq_ignore_ascii_case("LogInfoSample") {
            cfg.log_info_sample = take_u64(node)?;
        } else if key.eq_ignore_ascii_case("LogNoticeSample") {
            cfg.log_notice_sample = take_u64(node)?;
        } else if key.eq_ignore_ascii_case("LogWarnSample") {
            cfg.log_warn_sample = take_u64(node)?;
        } else if key.eq_ignore_ascii_case("LogErrorSample") {
            cfg.log_error_sample = take_u64(node)?;
        } else if key.eq_ignore_ascii_case("LocalDC") {
            let dc = take_single_non_empty_string(node)?;
            cfg.local_dc = Some(dc);
        } else if key.eq_ignore_ascii_case("MetricsBind") {
            let bind = take_single_non_empty_string(node)?;
            cfg.metrics_bind = Some(bind);
        } else if key.eq_ignore_ascii_case("MetricsPath") {
            let mut path = take_single_non_empty_string(node)?;
            if !path.starts_with('/') {
                path.insert(0, '/');
            }
            cfg.metrics_path = path;
        } else if key.eq_ignore_ascii_case("ProbeSilent") {
            cfg.probe_silent = take_bool(node)?;
        } else if key.eq_ignore_ascii_case("StatusLogInterval") {
            let s = take_single_non_empty_string(node)?;
            cfg.status_log_interval = parse_duration(&s).map_err(|msg| {
                ProxyError::Config(format!("{}: StatusLogInterval 配置无效: {}", node.loc(), msg))
            })?;
        } else if key.eq_ignore_ascii_case("SlowLogThresholdMs") {
            cfg.slow_log_threshold_ms = take_u64(node)?;
        } else if key.eq_ignore_ascii_case("Authority") {
            authority_node = Some(node);
        } else if key.eq_ignore_ascii_case("ClusterServerPool")
            || key.eq_ignore_ascii_case("StandaloneServerPool")
            || key.eq_ignore_ascii_case("SentinelServerPool")
        {
            if let Some(prev) = pool_node {
                return Err(ProxyError::Config(format!(
                    "{}: 不能同时定义多个后端节点池（此前已在 {} 定义了 '{}'）",
                    node.loc(),
                    prev.loc(),
                    prev.key_str().unwrap_or("")
                )));
            }
            pool_node = Some(node);
        } else if key.eq_ignore_ascii_case("DataCenter") {
            dc_nodes.push(node);
        } else if key.eq_ignore_ascii_case("CustomCommand") {
            custom_cmd_nodes.push(node);
        } else if key.eq_ignore_ascii_case("LatencyMonitor") {
            latency_nodes.push(node);
        } else {
            return Err(ProxyError::Config(format!(
                "{}: 未知的全局配置指令 '{}'，请检查拼写或块嵌套层级",
                node.loc(),
                key
            )));
        }
    }

    if let Some(auth_node) = authority_node {
        cfg.authority = parse_authority(auth_node)?;
    }

    let pool = pool_node.ok_or_else(|| {
        ProxyError::Config(
            "配置缺少后端节点池：必须定义 StandaloneServerPool、SentinelServerPool 或 ClusterServerPool 之一"
                .to_string(),
        )
    })?;
    let pool_key = pool.key_str().unwrap_or("");
    cfg.server_pool = if pool_key.eq_ignore_ascii_case("ClusterServerPool") {
        ServerPoolConf::Cluster(parse_cluster_pool(pool)?)
    } else if pool_key.eq_ignore_ascii_case("SentinelServerPool") {
        ServerPoolConf::Sentinel(parse_standalone_or_sentinel_pool(pool, true)?)
    } else {
        ServerPoolConf::Standalone(parse_standalone_or_sentinel_pool(pool, false)?)
    };

    for dc_node in dc_nodes {
        let mut parsed_dcs = parse_data_centers(dc_node)?;
        cfg.data_centers.append(&mut parsed_dcs);
    }
    validate_data_centers(&cfg.local_dc, &cfg.data_centers)?;

    let mut seen_custom_cmds = HashSet::new();
    for cc_node in custom_cmd_nodes {
        let parsed = parse_custom_commands(cc_node)?;
        for cc in parsed {
            if !seen_custom_cmds.insert(cc.name.clone()) {
                return Err(ProxyError::Config(format!(
                    "{}: 重复定义自定义命令 '{}'",
                    cc_node.loc(),
                    cc.name
                )));
            }
            cfg.custom_commands.push(cc);
        }
    }

    let mut seen_latency_names = HashSet::new();
    for lm_node in latency_nodes {
        let lm = parse_latency_monitor(lm_node)?;
        if !seen_latency_names.insert(lm.name.clone()) {
            return Err(ProxyError::Config(format!(
                "{}: LatencyMonitor 名称 '{}' 重复定义",
                lm_node.loc(),
                lm.name
            )));
        }
        cfg.latency_monitors.push(lm);
    }

    Ok(cfg)
}

fn parse_authority(node: &ConfigNode) -> Result<AuthorityConf, ProxyError> {
    ensure_no_args(node)?;
    let children = require_block(node)?;
    if children.is_empty() {
        return Err(ProxyError::Config(format!(
            "{}: Authority 块不能为空，至少需要包含一个 Auth 规则（若想默认放行请省略整个 Authority 块）",
            node.loc()
        )));
    }

    let mut rules = Vec::with_capacity(children.len());
    for child in children {
        let key = child.key_str().ok_or_else(|| {
            ProxyError::Config(format!(
                "{}: Authority 块内只允许 Auth 子块",
                child.loc()
            ))
        })?;
        if !key.eq_ignore_ascii_case("Auth") {
            return Err(ProxyError::Config(format!(
                "{}: Authority 块内只允许定义 Auth，不支持 '{}'",
                child.loc(),
                key
            )));
        }
        if child.args.len() > 1 {
            return Err(ProxyError::Config(format!(
                "{}: Auth 最多接受 1 个密码参数（如 Auth \"secret\" {{ ... }} 或匿名 Auth {{ ... }}）",
                child.loc()
            )));
        }
        let password = match child.args.first() {
            Some(tok) => {
                let pwd = tok.as_str().ok_or_else(|| {
                    ProxyError::Config(format!(
                        "{}: Auth 密码参数无效: {}",
                        tok.loc,
                        tok.describe()
                    ))
                })?;
                if pwd.is_empty() {
                    None
                } else {
                    Some(pwd.to_string())
                }
            }
            None => None,
        };

        let auth_children = require_block(child)?;
        let mut mode: Option<AuthMode> = None;
        let mut key_prefix = Vec::new();
        let mut read_key_prefix = Vec::new();
        let mut write_key_prefix = Vec::new();

        for item in auth_children {
            let k = item.key_str().ok_or_else(|| {
                ProxyError::Config(format!(
                    "{}: Auth 块内存在无效指令 {}",
                    item.loc(),
                    item.key.describe()
                ))
            })?;
            if k.eq_ignore_ascii_case("Mode") {
                let v = take_single_non_empty_string(item)?;
                mode = Some(parse_auth_mode(&v).map_err(|msg| {
                    ProxyError::Config(format!("{}: {}", item.loc(), msg))
                })?);
            } else if k.eq_ignore_ascii_case("KeyPrefix") {
                let mut prefixes = take_prefix_list(item)?;
                key_prefix.append(&mut prefixes);
            } else if k.eq_ignore_ascii_case("ReadKeyPrefix") {
                let mut prefixes = take_prefix_list(item)?;
                read_key_prefix.append(&mut prefixes);
            } else if k.eq_ignore_ascii_case("WriteKeyPrefix") {
                let mut prefixes = take_prefix_list(item)?;
                write_key_prefix.append(&mut prefixes);
            } else {
                return Err(ProxyError::Config(format!(
                    "{}: Auth 块内存在未知指令 '{}'（仅支持 Mode / KeyPrefix / ReadKeyPrefix / WriteKeyPrefix）",
                    item.loc(),
                    k
                )));
            }
        }

        let resolved_mode = mode.ok_or_else(|| {
            ProxyError::Config(format!(
                "{}: Auth 规则必须指定 Mode（可选值: read、write、admin）",
                child.loc()
            ))
        })?;

        rules.push(AuthRuleConf {
            password,
            mode: resolved_mode,
            key_prefix,
            read_key_prefix,
            write_key_prefix,
        });
    }

    Ok(AuthorityConf { rules })
}

fn parse_auth_mode(val: &str) -> Result<AuthMode, String> {
    if val.eq_ignore_ascii_case("read") {
        Ok(AuthMode::Read)
    } else if val.eq_ignore_ascii_case("write") {
        Ok(AuthMode::Write)
    } else if val.eq_ignore_ascii_case("admin") {
        Ok(AuthMode::Admin)
    } else {
        Err(format!(
            "无效的 Auth Mode '{}'（仅支持 read、write 或 admin）",
            val
        ))
    }
}

fn take_prefix_list(node: &ConfigNode) -> Result<Vec<String>, ProxyError> {
    ensure_no_block(node)?;
    if node.args.is_empty() {
        return Err(ProxyError::Config(format!(
            "{}: {} 至少需要指定 1 个 Key 前缀",
            node.loc(),
            node.key_str().unwrap_or("KeyPrefix")
        )));
    }
    let mut out = Vec::with_capacity(node.args.len());
    for arg in &node.args {
        let s = arg.as_str().ok_or_else(|| {
            ProxyError::Config(format!(
                "{}: Key 前缀参数无效: {}",
                arg.loc,
                arg.describe()
            ))
        })?;
        if s.is_empty() {
            return Err(ProxyError::Config(format!(
                "{}: Key 前缀不能为空字符串",
                arg.loc
            )));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn try_parse_common_pool_field(
    common: &mut CommonPoolConf,
    node: &ConfigNode,
) -> Result<bool, ProxyError> {
    let key = match node.key_str() {
        Some(k) => k,
        None => return Ok(false),
    };

    if key.eq_ignore_ascii_case("Password") {
        let pwd = take_single_string(node)?;
        common.password = if pwd.is_empty() { None } else { Some(pwd) };
    } else if key.eq_ignore_ascii_case("Databases") {
        let val = take_usize_range(node, 1, 128)?;
        common.databases = val as u16;
    } else if key.eq_ignore_ascii_case("MasterReadPriority") {
        let val = take_usize_range(node, 0, 100)?;
        common.master_read_priority = val as u8;
    } else if key.eq_ignore_ascii_case("StaticSlaveReadPriority") {
        let val = take_usize_range(node, 0, 100)?;
        common.static_slave_read_priority = val as u8;
    } else if key.eq_ignore_ascii_case("DynamicSlaveReadPriority") {
        let val = take_usize_range(node, 0, 100)?;
        common.dynamic_slave_read_priority = val as u8;
    } else if key.eq_ignore_ascii_case("RefreshInterval") {
        let s = take_single_non_empty_string(node)?;
        common.refresh_interval = parse_duration(&s).map_err(|msg| {
            ProxyError::Config(format!("{}: RefreshInterval 配置无效: {}", node.loc(), msg))
        })?;
    } else if key.eq_ignore_ascii_case("ServerTimeout") {
        let s = take_single_non_empty_string(node)?;
        common.server_timeout = parse_duration(&s).map_err(|msg| {
            ProxyError::Config(format!("{}: ServerTimeout 配置无效: {}", node.loc(), msg))
        })?;
    } else if key.eq_ignore_ascii_case("ServerFailureLimit") {
        common.server_failure_limit = take_usize_range(node, 1, usize::MAX)?;
    } else if key.eq_ignore_ascii_case("ServerRetryTimeout") {
        let s = take_single_non_empty_string(node)?;
        common.server_retry_timeout = parse_duration(&s).map_err(|msg| {
            ProxyError::Config(format!(
                "{}: ServerRetryTimeout 配置无效: {}",
                node.loc(),
                msg
            ))
        })?;
    } else if key.eq_ignore_ascii_case("KeepAlive") {
        let s = take_single_non_empty_string(node)?;
        common.keep_alive = parse_duration(&s).map_err(|msg| {
            ProxyError::Config(format!("{}: KeepAlive 配置无效: {}", node.loc(), msg))
        })?;
    } else {
        return Ok(false);
    }

    Ok(true)
}

fn parse_cluster_pool(node: &ConfigNode) -> Result<ClusterPoolConf, ProxyError> {
    ensure_no_args(node)?;
    let children = require_block(node)?;
    let mut pool = ClusterPoolConf::default();

    for child in children {
        if try_parse_common_pool_field(&mut pool.common, child)? {
            continue;
        }
        let key = child.key_str().ok_or_else(|| {
            ProxyError::Config(format!(
                "{}: ClusterServerPool 内存在无效指令 {}",
                child.loc(),
                child.key.describe()
            ))
        })?;
        if key.eq_ignore_ascii_case("Servers") {
            ensure_no_args(child)?;
            let mut servers = parse_server_list(child, "Servers")?;
            pool.servers.append(&mut servers);
        } else {
            return Err(ProxyError::Config(format!(
                "{}: ClusterServerPool 内存在未知配置项 '{}'",
                child.loc(),
                key
            )));
        }
    }

    if pool.common.databases != 1 {
        return Err(ProxyError::Config(format!(
            "{}: ClusterServerPool 不支持多数据库切换，Databases 必须为 1（当前为 {}）",
            node.loc(),
            pool.common.databases
        )));
    }
    if pool.servers.is_empty() {
        return Err(ProxyError::Config(format!(
            "{}: ClusterServerPool 必须至少在 Servers 块中配置 1 个集群节点地址",
            node.loc()
        )));
    }

    Ok(pool)
}

fn parse_standalone_or_sentinel_pool(
    node: &ConfigNode,
    is_sentinel_pool: bool,
) -> Result<StandalonePoolConf, ProxyError> {
    ensure_no_args(node)?;
    let children = require_block(node)?;
    let pool_label = if is_sentinel_pool {
        "SentinelServerPool"
    } else {
        "StandaloneServerPool"
    };

    let mut pool = StandalonePoolConf::default();
    let mut refresh_method: Option<RefreshMethod> = if is_sentinel_pool {
        Some(RefreshMethod::Sentinel)
    } else {
        None
    };

    for child in children {
        if try_parse_common_pool_field(&mut pool.common, child)? {
            continue;
        }
        let key = child.key_str().ok_or_else(|| {
            ProxyError::Config(format!(
                "{}: {} 内存在无效指令 {}",
                child.loc(),
                pool_label,
                child.key.describe()
            ))
        })?;

        if key.eq_ignore_ascii_case("RefreshMethod") {
            let v = take_single_non_empty_string(child)?;
            let method = parse_refresh_method(&v).map_err(|msg| {
                ProxyError::Config(format!("{}: {}", child.loc(), msg))
            })?;
            if is_sentinel_pool && method != RefreshMethod::Sentinel {
                return Err(ProxyError::Config(format!(
                    "{}: SentinelServerPool 的 RefreshMethod 必须为 sentinel，不能设置为 '{}'",
                    child.loc(),
                    v
                )));
            }
            refresh_method = Some(method);
        } else if key.eq_ignore_ascii_case("Hash") {
            let v = take_single_non_empty_string(child)?;
            let h = parse_hash_algorithm(&v).map_err(|msg| {
                ProxyError::Config(format!("{}: {}", child.loc(), msg))
            })?;
            pool.hash = Some(h);
        } else if key.eq_ignore_ascii_case("HashTag") {
            if child.children.is_some() {
                return Err(ProxyError::Config(format!(
                    "{}: HashTag 不能带 '{{}}' 配置块；如需使用大括号作为标签请加引号：HashTag \"{{}}\"",
                    child.loc()
                )));
            }
            let v = take_single_string(child)?;
            if v.is_empty() {
                pool.hash_tag = None;
            } else if v.len() == 2 {
                pool.hash_tag = Some(v);
            } else {
                return Err(ProxyError::Config(format!(
                    "{}: HashTag 必须为空或恰好 2 个字符（例如 \"{{}}\"），当前值为 \"{}\"",
                    child.loc(),
                    v
                )));
            }
        } else if key.eq_ignore_ascii_case("Distribution") {
            let v = take_single_non_empty_string(child)?;
            let dist = parse_distribution_mode(&v).map_err(|msg| {
                ProxyError::Config(format!("{}: {}", child.loc(), msg))
            })?;
            pool.distribution = Some(dist);
        } else if key.eq_ignore_ascii_case("Sentinels") {
            if child.args.len() > 1 {
                return Err(ProxyError::Config(format!(
                    "{}: Sentinels 块最多接受 1 个哨兵密码参数（如 Sentinels mypwd {{ ... }} 或 Sentinels {{ ... }}）",
                    child.loc()
                )));
            }
            if let Some(pwd_tok) = child.args.first() {
                let pwd = pwd_tok.as_str().ok_or_else(|| {
                    ProxyError::Config(format!(
                        "{}: Sentinels 密码参数无效: {}",
                        pwd_tok.loc,
                        pwd_tok.describe()
                    ))
                })?;
                pool.sentinel_password = if pwd.is_empty() {
                    None
                } else {
                    Some(pwd.to_string())
                };
            }
            let mut sentinels = parse_server_list(child, "Sentinels")?;
            pool.sentinels.append(&mut sentinels);
        } else if key.eq_ignore_ascii_case("Group") {
            if child.args.len() != 1 {
                return Err(ProxyError::Config(format!(
                    "{}: Group 必须指定 1 个分组名称（例如 Group shard001 {{ ... }}）",
                    child.loc()
                )));
            }
            let group_name = child.args[0]
                .as_str()
                .ok_or_else(|| {
                    ProxyError::Config(format!(
                        "{}: Group 名称无效: {}",
                        child.args[0].loc,
                        child.args[0].describe()
                    ))
                })?
                .to_string();
            if group_name.is_empty() {
                return Err(ProxyError::Config(format!(
                    "{}: Group 名称不能为空",
                    child.args[0].loc
                )));
            }
            let servers = parse_server_list(child, "Group")?;
            pool.groups.push(ServerGroupConf {
                name: group_name,
                servers,
            });
        } else {
            return Err(ProxyError::Config(format!(
                "{}: {} 内存在未知配置项 '{}'",
                child.loc(),
                pool_label,
                key
            )));
        }
    }

    let resolved_refresh = refresh_method.ok_or_else(|| {
        ProxyError::Config(format!(
            "{}: StandaloneServerPool 必须指定 RefreshMethod（fixed 或 sentinel）",
            node.loc()
        ))
    })?;
    pool.refresh_method = resolved_refresh;

    if pool.groups.is_empty() {
        return Err(ProxyError::Config(format!(
            "{}: {} 必须至少定义一个 Group 后端分组",
            node.loc(),
            pool_label
        )));
    }

    match resolved_refresh {
        RefreshMethod::Sentinel => {
            if pool.sentinels.is_empty() {
                return Err(ProxyError::Config(format!(
                    "{}: {} 使用 sentinel 模式时必须在 Sentinels 块中配置至少 1 个哨兵地址",
                    node.loc(),
                    pool_label
                )));
            }
        }
        RefreshMethod::Fixed => {
            if !pool.sentinels.is_empty() {
                return Err(ProxyError::Config(format!(
                    "{}: StandaloneServerPool 的 RefreshMethod 为 fixed 时不允许配置 Sentinels",
                    node.loc()
                )));
            }
            for g in &pool.groups {
                if g.servers.is_empty() {
                    return Err(ProxyError::Config(format!(
                        "{}: Group '{}' 在 fixed 模式下不能为空，至少需要配置 1 个节点地址",
                        node.loc(),
                        g.name
                    )));
                }
            }
        }
    }

    if pool.groups.len() > 1 {
        if pool.distribution.is_none() {
            return Err(ProxyError::Config(format!(
                "{}: {} 配置了 {} 个 Group，多分组分片时必须指定 Distribution（modula|random|ketama）",
                node.loc(),
                pool_label,
                pool.groups.len()
            )));
        }
        if pool.hash.is_none() {
            return Err(ProxyError::Config(format!(
                "{}: {} 配置了 {} 个 Group，多分组分片时必须指定 Hash（atol|crc16|fnv1a64|crc32|murmur）",
                node.loc(),
                pool_label,
                pool.groups.len()
            )));
        }
    }

    Ok(pool)
}

fn parse_refresh_method(val: &str) -> Result<RefreshMethod, String> {
    if val.eq_ignore_ascii_case("fixed") {
        Ok(RefreshMethod::Fixed)
    } else if val.eq_ignore_ascii_case("sentinel") {
        Ok(RefreshMethod::Sentinel)
    } else {
        Err(format!(
            "未知的 RefreshMethod '{}'（仅支持 fixed 或 sentinel）",
            val
        ))
    }
}

fn parse_hash_algorithm(val: &str) -> Result<HashAlgorithm, String> {
    if val.eq_ignore_ascii_case("atol") {
        Ok(HashAlgorithm::Atol)
    } else if val.eq_ignore_ascii_case("crc16") {
        Ok(HashAlgorithm::Crc16)
    } else if val.eq_ignore_ascii_case("fnv1a64") {
        Ok(HashAlgorithm::Fnv1a64)
    } else if val.eq_ignore_ascii_case("crc32") {
        Ok(HashAlgorithm::Crc32)
    } else if val.eq_ignore_ascii_case("murmur") {
        Ok(HashAlgorithm::Murmur)
    } else {
        Err(format!(
            "未知的 Hash 算法 '{}'（支持 atol、crc16、fnv1a64、crc32、murmur）",
            val
        ))
    }
}

fn parse_distribution_mode(val: &str) -> Result<DistributionMode, String> {
    if val.eq_ignore_ascii_case("modula") {
        Ok(DistributionMode::Modula)
    } else if val.eq_ignore_ascii_case("random") {
        Ok(DistributionMode::Random)
    } else if val.eq_ignore_ascii_case("ketama") {
        Ok(DistributionMode::Ketama)
    } else {
        Err(format!(
            "未知的 Distribution 模式 '{}'（支持 modula、random、ketama）",
            val
        ))
    }
}

fn parse_server_list(
    node: &ConfigNode,
    block_name: &str,
) -> Result<Vec<ServerNodeConf>, ProxyError> {
    let children = require_block(node)?;
    let mut servers = Vec::with_capacity(children.len());
    for entry in children {
        if !matches!(entry.key.kind, TokenKind::Plus) {
            return Err(ProxyError::Config(format!(
                "{}: {} 节点列表只支持 '+ <addr>' 条目，发现 {}",
                entry.loc(),
                block_name,
                entry.key.describe()
            )));
        }
        ensure_no_block(entry)?;
        if entry.args.is_empty() || entry.args.len() > 2 {
            return Err(ProxyError::Config(format!(
                "{}: {} 节点条目格式应为 '+ [password@]addr'，当前参数数量为 {}",
                entry.loc(),
                block_name,
                entry.args.len()
            )));
        }
        let raw_addr = entry.args[0].as_str().ok_or_else(|| {
            ProxyError::Config(format!(
                "{}: 节点地址参数无效: {}",
                entry.args[0].loc,
                entry.args[0].describe()
            ))
        })?;
        let parsed = parse_server_endpoint(raw_addr).map_err(|msg| {
            ProxyError::Config(format!("{}: {}", entry.args[0].loc, msg))
        })?;
        servers.push(parsed);
    }
    Ok(servers)
}

fn parse_server_endpoint(raw: &str) -> Result<ServerNodeConf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("节点地址不能为空".to_string());
    }
    if let Some((pwd, addr)) = trimmed.rsplit_once('@') {
        if addr.is_empty() {
            return Err(format!("节点地址 '{}' 中 '@' 后面缺少主机地址", raw));
        }
        Ok(ServerNodeConf {
            password: if pwd.is_empty() {
                None
            } else {
                Some(pwd.to_string())
            },
            addr: addr.to_string(),
        })
    } else {
        Ok(ServerNodeConf {
            password: None,
            addr: trimmed.to_string(),
        })
    }
}

fn parse_data_centers(node: &ConfigNode) -> Result<Vec<DataCenterConf>, ProxyError> {
    ensure_no_args(node)?;
    let children = require_block(node)?;
    let mut dcs = Vec::with_capacity(children.len());

    for dc_node in children {
        let key = dc_node.key_str().ok_or_else(|| {
            ProxyError::Config(format!(
                "{}: DataCenter 内只允许定义 DC 子块",
                dc_node.loc()
            ))
        })?;
        if !key.eq_ignore_ascii_case("DC") {
            return Err(ProxyError::Config(format!(
                "{}: DataCenter 内只允许定义 DC，不支持 '{}'",
                dc_node.loc(),
                key
            )));
        }
        if dc_node.args.len() != 1 {
            return Err(ProxyError::Config(format!(
                "{}: DC 必须指定 1 个机房名称（例如 DC bj {{ ... }}）",
                dc_node.loc()
            )));
        }
        let dc_name = dc_node.args[0]
            .as_str()
            .ok_or_else(|| {
                ProxyError::Config(format!(
                    "{}: DC 名称无效: {}",
                    dc_node.args[0].loc,
                    dc_node.args[0].describe()
                ))
            })?
            .to_string();
        if dc_name.is_empty() {
            return Err(ProxyError::Config(format!(
                "{}: DC 名称不能为空",
                dc_node.args[0].loc
            )));
        }

        let dc_children = require_block(dc_node)?;
        let mut addr_prefixes = Vec::new();
        let mut read_policies = Vec::new();

        for sub in dc_children {
            let sub_key = sub.key_str().ok_or_else(|| {
                ProxyError::Config(format!(
                    "{}: DC '{}' 内存在无效指令 {}",
                    sub.loc(),
                    dc_name,
                    sub.key.describe()
                ))
            })?;
            if sub_key.eq_ignore_ascii_case("AddrPrefix") {
                ensure_no_args(sub)?;
                let prefix_nodes = require_block(sub)?;
                for p in prefix_nodes {
                    if !matches!(p.key.kind, TokenKind::Plus) {
                        return Err(ProxyError::Config(format!(
                            "{}: AddrPrefix 内只支持 '+ <IP前缀>'，发现 {}",
                            p.loc(),
                            p.key.describe()
                        )));
                    }
                    ensure_no_block(p)?;
                    let prefix = take_single_non_empty_string(p)?;
                    addr_prefixes.push(prefix);
                }
            } else if sub_key.eq_ignore_ascii_case("ReadPolicy") {
                ensure_no_args(sub)?;
                let policy_nodes = require_block(sub)?;
                for p in policy_nodes {
                    ensure_no_block(p)?;
                    let target_dc = p
                        .key_str()
                        .ok_or_else(|| {
                            ProxyError::Config(format!(
                                "{}: ReadPolicy 目标 DC 名称无效: {}",
                                p.loc(),
                                p.key.describe()
                            ))
                        })?
                        .to_string();
                    if p.args.is_empty() || p.args.len() > 2 {
                        return Err(ProxyError::Config(format!(
                            "{}: ReadPolicy '{}' 格式应为 '<dc> <priority> [weight]'",
                            p.loc(),
                            target_dc
                        )));
                    }
                    let prio_str = p.args[0].as_str().ok_or_else(|| {
                        ProxyError::Config(format!(
                            "{}: ReadPolicy priority 参数无效",
                            p.args[0].loc
                        ))
                    })?;
                    let priority: i32 = prio_str.parse().map_err(|_| {
                        ProxyError::Config(format!(
                            "{}: ReadPolicy priority '{}' 不是有效的整数",
                            p.args[0].loc, prio_str
                        ))
                    })?;
                    let weight: i32 = if p.args.len() == 2 {
                        let w_str = p.args[1].as_str().ok_or_else(|| {
                            ProxyError::Config(format!(
                                "{}: ReadPolicy weight 参数无效",
                                p.args[1].loc
                            ))
                        })?;
                        let w: i32 = w_str.parse().map_err(|_| {
                            ProxyError::Config(format!(
                                "{}: ReadPolicy weight '{}' 不是有效的整数",
                                p.args[1].loc, w_str
                            ))
                        })?;
                        if w < 0 {
                            return Err(ProxyError::Config(format!(
                                "{}: ReadPolicy weight 不能为负数（当前 {}）",
                                p.args[1].loc, w
                            )));
                        }
                        w
                    } else {
                        1
                    };
                    read_policies.push(ReadPolicyConf {
                        dc_name: target_dc,
                        priority,
                        weight,
                    });
                }
            } else {
                return Err(ProxyError::Config(format!(
                    "{}: DC '{}' 内存在未知配置项 '{}'（仅支持 AddrPrefix 和 ReadPolicy）",
                    sub.loc(),
                    dc_name,
                    sub_key
                )));
            }
        }

        dcs.push(DataCenterConf {
            name: dc_name,
            addr_prefixes,
            read_policies,
        });
    }

    Ok(dcs)
}

fn validate_data_centers(
    local_dc: &Option<String>,
    dcs: &[DataCenterConf],
) -> Result<(), ProxyError> {
    if dcs.is_empty() {
        if let Some(dc) = local_dc {
            return Err(ProxyError::Config(format!(
                "配置了 LocalDC '{}'，但未定义对应的 DataCenter 块",
                dc
            )));
        }
        return Ok(());
    }

    let mut seen = HashSet::new();
    for dc in dcs {
        if !seen.insert(dc.name.as_str()) {
            return Err(ProxyError::Config(format!(
                "DataCenter 中重复定义了 DC '{}'",
                dc.name
            )));
        }
    }

    let local = local_dc.as_ref().ok_or_else(|| {
        ProxyError::Config("已定义 DataCenter 块，但未配置全局指令 LocalDC".to_string())
    })?;
    if !seen.contains(local.as_str()) {
        return Err(ProxyError::Config(format!(
            "LocalDC '{}' 未在 DataCenter 中定义",
            local
        )));
    }

    for dc in dcs {
        for rp in &dc.read_policies {
            if !seen.contains(rp.dc_name.as_str()) {
                return Err(ProxyError::Config(format!(
                    "DC '{}' 的 ReadPolicy 引用了未定义的 DC '{}'",
                    dc.name, rp.dc_name
                )));
            }
        }
    }

    Ok(())
}

fn parse_custom_commands(node: &ConfigNode) -> Result<Vec<CustomCommandConf>, ProxyError> {
    ensure_no_args(node)?;
    let children = require_block(node)?;
    let mut commands = Vec::with_capacity(children.len());

    for cmd_node in children {
        let cmd_name = cmd_node
            .key_str()
            .ok_or_else(|| {
                ProxyError::Config(format!(
                    "{}: CustomCommand 中的命令名无效: {}",
                    cmd_node.loc(),
                    cmd_node.key.describe()
                ))
            })?
            .to_ascii_lowercase();
        if cmd_name.is_empty() {
            return Err(ProxyError::Config(format!(
                "{}: 自定义命令名称不能为空",
                cmd_node.loc()
            )));
        }
        ensure_no_args(cmd_node)?;
        let sub_nodes = require_block(cmd_node)?;

        let mut mode = AuthMode::Write;
        let mut key_pos = KeyPosition::KeyAt1;
        let mut min_args: usize = 2;
        let mut max_args: usize = 2;

        for sub in sub_nodes {
            let k = sub.key_str().ok_or_else(|| {
                ProxyError::Config(format!(
                    "{}: CustomCommand '{}' 内存在无效指令 {}",
                    sub.loc(),
                    cmd_name,
                    sub.key.describe()
                ))
            })?;
            if k.eq_ignore_ascii_case("MinArgs") {
                min_args = take_usize_range(sub, 2, usize::MAX)?;
            } else if k.eq_ignore_ascii_case("MaxArgs") {
                max_args = take_usize_range(sub, 2, 9999)?;
            } else if k.eq_ignore_ascii_case("Mode") {
                ensure_no_block(sub)?;
                if sub.args.is_empty() {
                    return Err(ProxyError::Config(format!(
                        "{}: CustomCommand '{}' 的 Mode 缺少参数",
                        sub.loc(),
                        cmd_name
                    )));
                }
                let raw_parts: Vec<&str> = sub
                    .args
                    .iter()
                    .map(|a| {
                        a.as_str().ok_or_else(|| {
                            ProxyError::Config(format!(
                                "{}: Mode 参数无效: {}",
                                a.loc,
                                a.describe()
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let joined = raw_parts.join(" ");
                let (m, kp) = parse_custom_cmd_mode(&joined).map_err(|msg| {
                    ProxyError::Config(format!("{}: {}", sub.loc(), msg))
                })?;
                mode = m;
                key_pos = kp;
            } else {
                return Err(ProxyError::Config(format!(
                    "{}: CustomCommand '{}' 内存在未知属性 '{}'（仅支持 Mode / MinArgs / MaxArgs）",
                    sub.loc(),
                    cmd_name,
                    k
                )));
            }
        }

        if max_args < min_args {
            return Err(ProxyError::Config(format!(
                "{}: CustomCommand '{}' 的 MaxArgs ({}) 不能小于 MinArgs ({})",
                cmd_node.loc(),
                cmd_name,
                max_args,
                min_args
            )));
        }

        commands.push(CustomCommandConf {
            name: cmd_name,
            mode,
            key_pos,
            min_args,
            max_args,
        });
    }

    Ok(commands)
}

fn parse_custom_cmd_mode(raw: &str) -> Result<(AuthMode, KeyPosition), String> {
    let mut auth_mode: Option<AuthMode> = None;
    let mut key_pos: Option<KeyPosition> = None;

    for part in raw.split('|') {
        let token = part.trim();
        if token.is_empty() {
            return Err(format!("CustomCommand Mode '{}' 语法无效", raw));
        }
        if token.eq_ignore_ascii_case("read") {
            if auth_mode.is_some() {
                return Err(format!("Mode '{}' 不能同时指定多个权限级别", raw));
            }
            auth_mode = Some(AuthMode::Read);
        } else if token.eq_ignore_ascii_case("write") {
            if auth_mode.is_some() {
                return Err(format!("Mode '{}' 不能同时指定多个权限级别", raw));
            }
            auth_mode = Some(AuthMode::Write);
        } else if token.eq_ignore_ascii_case("admin") {
            if auth_mode.is_some() {
                return Err(format!("Mode '{}' 不能同时指定多个权限级别", raw));
            }
            auth_mode = Some(AuthMode::Admin);
        } else if token.eq_ignore_ascii_case("keyAt2") {
            if key_pos.is_some() {
                return Err(format!("Mode '{}' 不能同时指定多个 Key 位置", raw));
            }
            key_pos = Some(KeyPosition::KeyAt2);
        } else if token.eq_ignore_ascii_case("keyAt3") {
            if key_pos.is_some() {
                return Err(format!("Mode '{}' 不能同时指定多个 Key 位置", raw));
            }
            key_pos = Some(KeyPosition::KeyAt3);
        } else {
            return Err(format!(
                "未知的 CustomCommand Mode 标志 '{}'（支持 read、write、admin、keyAt2、keyAt3）",
                token
            ));
        }
    }

    Ok((
        auth_mode.unwrap_or(AuthMode::Write),
        key_pos.unwrap_or(KeyPosition::KeyAt1),
    ))
}

fn parse_latency_monitor(node: &ConfigNode) -> Result<LatencyMonitorConf, ProxyError> {
    if node.args.len() != 1 {
        return Err(ProxyError::Config(format!(
            "{}: LatencyMonitor 必须指定 1 个监控名称（例如 LatencyMonitor all {{ ... }}）",
            node.loc()
        )));
    }
    let name = node.args[0]
        .as_str()
        .ok_or_else(|| {
            ProxyError::Config(format!(
                "{}: LatencyMonitor 名称无效: {}",
                node.args[0].loc,
                node.args[0].describe()
            ))
        })?
        .to_string();
    if name.is_empty() {
        return Err(ProxyError::Config(format!(
            "{}: LatencyMonitor 名称不能为空",
            node.args[0].loc
        )));
    }

    let children = require_block(node)?;
    let mut command_rules = Vec::new();
    let mut time_spans_us = Vec::new();

    for child in children {
        let key = child.key_str().ok_or_else(|| {
            ProxyError::Config(format!(
                "{}: LatencyMonitor '{}' 内存在无效指令 {}",
                child.loc(),
                name,
                child.key.describe()
            ))
        })?;
        if key.eq_ignore_ascii_case("Commands") {
            ensure_no_args(child)?;
            let cmd_nodes = require_block(child)?;
            for item in cmd_nodes {
                ensure_no_block(item)?;
                let is_add = match item.key.kind {
                    TokenKind::Plus => true,
                    TokenKind::Minus => false,
                    _ => {
                        return Err(ProxyError::Config(format!(
                            "{}: Commands 内每条规则必须以 '+' 或 '-' 开头（例如 '+ all' 或 '- blpop'），实际为 {}",
                            item.loc(),
                            item.key.describe()
                        )));
                    }
                };
                let target = take_single_non_empty_string(item)?;
                let rule = if target.eq_ignore_ascii_case("all") {
                    if is_add {
                        CommandFilterRule::IncludeAll
                    } else {
                        CommandFilterRule::ExcludeAll
                    }
                } else if is_add {
                    CommandFilterRule::Include(target.to_ascii_lowercase())
                } else {
                    CommandFilterRule::Exclude(target.to_ascii_lowercase())
                };
                command_rules.push(rule);
            }
        } else if key.eq_ignore_ascii_case("TimeSpan") {
            ensure_no_args(child)?;
            let span_nodes = require_block(child)?;
            let mut prev: u64 = 0;
            for item in span_nodes {
                ensure_no_block(item)?;
                if !matches!(item.key.kind, TokenKind::Plus) {
                    return Err(ProxyError::Config(format!(
                        "{}: TimeSpan 内每条阈值必须以 '+' 开头（例如 '+ 100'），实际为 {}",
                        item.loc(),
                        item.key.describe()
                    )));
                }
                let raw = take_single_non_empty_string(item)?;
                let us = parse_microseconds_span(&raw).map_err(|msg| {
                    ProxyError::Config(format!("{}: TimeSpan 值 '{}' 无效: {}", item.loc(), raw, msg))
                })?;
                if us <= prev {
                    return Err(ProxyError::Config(format!(
                        "{}: TimeSpan 阈值必须严格递增且大于 0（当前 {} us <= 前一项 {} us）",
                        item.loc(),
                        us,
                        prev
                    )));
                }
                prev = us;
                time_spans_us.push(us);
            }
        } else {
            return Err(ProxyError::Config(format!(
                "{}: LatencyMonitor '{}' 内存在未知配置项 '{}'（仅支持 Commands 和 TimeSpan）",
                child.loc(),
                name,
                key
            )));
        }
    }

    Ok(LatencyMonitorConf {
        name,
        command_rules,
        time_spans_us,
    })
}

fn parse_microseconds_span(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(stripped) = trimmed.strip_suffix("us").or_else(|| trimmed.strip_suffix("US")) {
        let num_str = stripped.trim();
        num_str
            .parse::<u64>()
            .map_err(|_| "微秒数值必须为正整数".to_string())
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| "微秒数值必须为正整数（或带 us 单位）".to_string())
    }
}

/// Parses a Predixy duration string into `Duration`.
///
/// Bare numbers default to seconds. Supported suffixes (case-insensitive):
/// `s`, `ms`, `us`, `m` (minutes), `h` (hours), `d` (days).
pub fn parse_duration(raw: &str) -> Result<Duration, String> {
    let (num, unit) = split_number_and_unit(raw)?;
    if unit.is_empty() || unit.eq_ignore_ascii_case("s") {
        Ok(Duration::from_secs(num))
    } else if unit.eq_ignore_ascii_case("ms") {
        Ok(Duration::from_millis(num))
    } else if unit.eq_ignore_ascii_case("us") {
        Ok(Duration::from_micros(num))
    } else if unit.eq_ignore_ascii_case("m") {
        let secs = num
            .checked_mul(60)
            .ok_or_else(|| format!("时间值 '{}' 换算为秒时发生溢出", raw))?;
        Ok(Duration::from_secs(secs))
    } else if unit.eq_ignore_ascii_case("h") {
        let secs = num
            .checked_mul(3600)
            .ok_or_else(|| format!("时间值 '{}' 换算为秒时发生溢出", raw))?;
        Ok(Duration::from_secs(secs))
    } else if unit.eq_ignore_ascii_case("d") {
        let secs = num
            .checked_mul(86_400)
            .ok_or_else(|| format!("时间值 '{}' 换算为秒时发生溢出", raw))?;
        Ok(Duration::from_secs(secs))
    } else {
        Err(format!(
            "不支持的时间单位 '{}'（无单位默认秒，支持 s/ms/us/m/h/d）",
            unit
        ))
    }
}

/// Parses a Predixy memory/size string into bytes with strict `u64` overflow checks.
///
/// Supported suffixes (case-insensitive): empty/`B`, `K`/`KB`, `M`/`MB`, `G`/`GB`.
pub fn parse_size(raw: &str) -> Result<u64, String> {
    let (num, unit) = split_number_and_unit(raw)?;
    let factor: u64 = if unit.is_empty() || unit.eq_ignore_ascii_case("b") {
        1
    } else if unit.eq_ignore_ascii_case("k") || unit.eq_ignore_ascii_case("kb") {
        1024
    } else if unit.eq_ignore_ascii_case("m") || unit.eq_ignore_ascii_case("mb") {
        1024 * 1024
    } else if unit.eq_ignore_ascii_case("g") || unit.eq_ignore_ascii_case("gb") {
        1024 * 1024 * 1024
    } else {
        return Err(format!(
            "不支持的大小单位 '{}'（支持 B/K/KB/M/MB/G/GB）",
            unit
        ));
    };

    num.checked_mul(factor)
        .ok_or_else(|| format!("大小值 '{}' 超出 u64 最大字节范围发生溢出", raw))
}

/// Parses `LogRotate` specification tokens such as `["1d"]`, `["1d", "2G"]`, or `["2h", "500M"]`.
pub fn parse_log_rotate(parts: &[&str]) -> Result<LogRotateConfig, String> {
    if parts.is_empty() || parts.len() > 2 {
        return Err("LogRotate 仅支持 1 到 2 个参数（时间周期和/或文件大小上限）".to_string());
    }

    let mut cfg = LogRotateConfig::default();
    for part in parts {
        let (num, unit) = split_number_and_unit(part)?;
        if num == 0 {
            return Err(format!("LogRotate 参数 '{}' 必须大于 0", part));
        }
        if unit.is_empty() {
            return Err(format!(
                "LogRotate 参数 '{}' 缺少单位（时间支持 s/m/h/d，大小支持 B/K/KB/M/MB/G/GB）",
                part
            ));
        }

        // Case-sensitive disambiguation: lowercase `m` is minutes, uppercase `M`/`MB`/`mb` is megabytes.
        let is_time = matches!(unit, "d" | "D" | "h" | "H" | "m" | "s" | "S");
        if is_time {
            if cfg.interval.is_some() {
                return Err("LogRotate 不能重复指定多个时间轮转周期".to_string());
            }
            let secs = match unit {
                "s" | "S" => num,
                "m" => num
                    .checked_mul(60)
                    .ok_or_else(|| format!("LogRotate 时间 '{}' 发生溢出", part))?,
                "h" | "H" => num
                    .checked_mul(3600)
                    .ok_or_else(|| format!("LogRotate 时间 '{}' 发生溢出", part))?,
                "d" | "D" => num
                    .checked_mul(86_400)
                    .ok_or_else(|| format!("LogRotate 时间 '{}' 发生溢出", part))?,
                _ => unreachable!(),
            };
            cfg.interval = Some(Duration::from_secs(secs));
        } else {
            if cfg.max_bytes.is_some() {
                return Err("LogRotate 不能重复指定多个大小轮转阈值".to_string());
            }
            let bytes = parse_size(part)?;
            cfg.max_bytes = Some(bytes);
        }
    }

    Ok(cfg)
}

fn split_number_and_unit(raw: &str) -> Result<(u64, &str), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("数值不能为空".to_string());
    }
    if trimmed.starts_with('-') {
        return Err(format!("数值 '{}' 不能为负数", trimmed));
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    if split_idx == 0 {
        return Err(format!("'{}' 缺少数字前缀", trimmed));
    }
    let num_str = &trimmed[..split_idx];
    let unit = trimmed[split_idx..].trim();
    let num: u64 = num_str
        .parse()
        .map_err(|_| format!("数值 '{}' 超出范围或格式无效", num_str))?;
    Ok((num, unit))
}

fn ensure_no_block(node: &ConfigNode) -> Result<(), ProxyError> {
    if node.children.is_some() {
        return Err(ProxyError::Config(format!(
            "{}: 指令 '{}' 不支持 '{{ ... }}' 块语法",
            node.loc(),
            node.key_str().unwrap_or("")
        )));
    }
    Ok(())
}

fn ensure_no_args(node: &ConfigNode) -> Result<(), ProxyError> {
    if !node.args.is_empty() {
        return Err(ProxyError::Config(format!(
            "{}: 指令 '{}' 不接受额外的行内参数",
            node.loc(),
            node.key_str().unwrap_or("")
        )));
    }
    Ok(())
}

fn require_block(node: &ConfigNode) -> Result<&[ConfigNode], ProxyError> {
    node.children.as_deref().ok_or_else(|| {
        ProxyError::Config(format!(
            "{}: 指令 '{}' 必须使用 '{{ ... }}' 块语法",
            node.loc(),
            node.key_str().unwrap_or("")
        ))
    })
}

fn take_single_string(node: &ConfigNode) -> Result<String, ProxyError> {
    ensure_no_block(node)?;
    if node.args.len() != 1 {
        return Err(ProxyError::Config(format!(
            "{}: 指令 '{}' 需要 1 个参数，实际提供了 {} 个",
            node.loc(),
            node.key_str().unwrap_or(""),
            node.args.len()
        )));
    }
    node.args[0]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| {
            ProxyError::Config(format!(
                "{}: 参数无效: {}",
                node.args[0].loc,
                node.args[0].describe()
            ))
        })
}

fn take_single_non_empty_string(node: &ConfigNode) -> Result<String, ProxyError> {
    let val = take_single_string(node)?;
    if val.is_empty() {
        return Err(ProxyError::Config(format!(
            "{}: 指令 '{}' 的参数不能为空",
            node.loc(),
            node.key_str().unwrap_or("")
        )));
    }
    Ok(val)
}

fn take_u64(node: &ConfigNode) -> Result<u64, ProxyError> {
    let s = take_single_non_empty_string(node)?;
    s.parse::<u64>().map_err(|_| {
        ProxyError::Config(format!(
            "{}: 指令 '{}' 的参数 '{}' 不是有效的非负整数",
            node.loc(),
            node.key_str().unwrap_or(""),
            s
        ))
    })
}

fn take_usize_range(node: &ConfigNode, min: usize, max: usize) -> Result<usize, ProxyError> {
    let s = take_single_non_empty_string(node)?;
    let val: usize = s.parse().map_err(|_| {
        ProxyError::Config(format!(
            "{}: 指令 '{}' 的参数 '{}' 不是有效的非负整数",
            node.loc(),
            node.key_str().unwrap_or(""),
            s
        ))
    })?;
    if val < min || val > max {
        return Err(ProxyError::Config(format!(
            "{}: 指令 '{}' 的值 {} 超出允许范围 [{}, {}]",
            node.loc(),
            node.key_str().unwrap_or(""),
            val,
            min,
            max
        )));
    }
    Ok(val)
}

fn take_bool(node: &ConfigNode) -> Result<bool, ProxyError> {
    let s = take_single_non_empty_string(node)?;
    if s.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if s.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(ProxyError::Config(format!(
            "{}: 指令 '{}' 期望 true 或 false，实际为 '{}'",
            node.loc(),
            node.key_str().unwrap_or(""),
            s
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn parse_duration_and_size_and_overflow() {
        assert_eq!(parse_duration("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("300").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("150us").unwrap(), Duration::from_micros(150));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("3h").unwrap(), Duration::from_secs(10_800));
        assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86_400));
        assert!(parse_duration("-1s").is_err());
        assert!(parse_duration("18446744073709551615d").is_err());

        assert_eq!(parse_size("0").unwrap(), 0);
        assert_eq!(parse_size("512B").unwrap(), 512);
        assert_eq!(parse_size("4K").unwrap(), 4 * 1024);
        assert_eq!(parse_size("4KB").unwrap(), 4 * 1024);
        assert_eq!(parse_size("100M").unwrap(), 100 * 1024 * 1024);
        assert_eq!(parse_size("100MB").unwrap(), 100 * 1024 * 1024);
        assert_eq!(parse_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_size("2GB").unwrap(), 2 * 1024 * 1024 * 1024);
        assert!(parse_size("999999999999G").is_err());

        let r1 = parse_log_rotate(&["1d"]).unwrap();
        assert_eq!(r1.interval, Some(Duration::from_secs(86_400)));
        assert_eq!(r1.max_bytes, None);

        let r2 = parse_log_rotate(&["1d", "2G"]).unwrap();
        assert_eq!(r2.interval, Some(Duration::from_secs(86_400)));
        assert_eq!(r2.max_bytes, Some(2 * 1024 * 1024 * 1024));

        let r3 = parse_log_rotate(&["2h", "500M"]).unwrap();
        assert_eq!(r3.interval, Some(Duration::from_secs(7200)));
        assert_eq!(r3.max_bytes, Some(500 * 1024 * 1024));
    }

    #[test]
    fn parse_full_predixy_style_config_with_includes() {
        let dir = tempdir().unwrap();
        let auth_path = dir.path().join("auth.conf");
        let latency_path = dir.path().join("latency.conf");
        let dc_path = dir.path().join("dc.conf");
        let cmd_path = dir.path().join("command.conf");
        let main_path = dir.path().join("predixy.conf");

        fs::write(
            &auth_path,
            r##"
Authority {
    Auth {
        Mode write
    }
    Auth "#a complex password#" {
        Mode admin
    }
    Auth reader {
        Mode read
        KeyPrefix User
    }
}
"##,
        )
        .unwrap();

        fs::write(
            &latency_path,
            r#"
LatencyMonitor all {
    Commands {
        + all
        - blpop
        - brpop
    }
    TimeSpan {
        + 100
        + 500
        + 1000
    }
}
"#,
        )
        .unwrap();

        fs::write(
            &dc_path,
            r#"
DataCenter {
    DC bj {
        AddrPrefix {
            + 10.1
        }
        ReadPolicy {
            bj 50
            sh 20 5
        }
    }
    DC sh {
        AddrPrefix {
            + 10.2
        }
        ReadPolicy {
            sh 50
        }
    }
}
"#,
        )
        .unwrap();

        fs::write(
            &cmd_path,
            r#"
CustomCommand {
    custom.ttl {
        Mode keyAt2
        MinArgs 3
        MaxArgs 3
    }
    hello.repl2 {
    }
}
"#,
        )
        .unwrap();

        fs::write(
            &main_path,
            r#"
Name PredixyExample
Bind 127.0.0.1:7617
WorkerThreads 4
MaxMemory 128M
ClientTimeout 300
BufSize 8192
Log ./logs/predixy.log
LogRotate 2h 500M
AllowMissLog false
LogInfoSample 10000
LocalDC bj
MetricsBind 0.0.0.0:9121
MetricsPath /metrics
ProbeSilent true
StatusLogInterval 60s
SlowLogThresholdMs 50

Include auth.conf
Include latency.conf
Include dc.conf
Include command.conf

SentinelServerPool {
    Password poolpass
    Databases 16
    Hash crc16
    HashTag "{}"
    Distribution ketama
    MasterReadPriority 60
    StaticSlaveReadPriority 50
    DynamicSlaveReadPriority 50
    RefreshInterval 2s
    ServerTimeout 500ms
    ServerFailureLimit 5
    ServerRetryTimeout 1500ms
    KeepAlive 120
    Sentinels sentpwd {
        + 10.2.2.2:7500
        + 10.2.2.3:7500
    }
    Group shard001 {
    }
    Group shard002 {
    }
}
"#,
        )
        .unwrap();

        let cfg = ProxyConfig::from_file(&main_path).expect("full config should parse");
        assert_eq!(cfg.name, "PredixyExample");
        assert_eq!(cfg.bind, "127.0.0.1:7617");
        assert_eq!(cfg.worker_threads, 4);
        assert_eq!(cfg.max_memory, 128 * 1024 * 1024);
        assert_eq!(cfg.client_timeout, Duration::from_secs(300));
        assert_eq!(cfg.buf_size, 8192);
        assert_eq!(cfg.log.as_deref(), Some("./logs/predixy.log"));
        assert_eq!(
            cfg.log_rotate,
            Some(LogRotateConfig {
                interval: Some(Duration::from_secs(7200)),
                max_bytes: Some(500 * 1024 * 1024),
            })
        );
        assert!(!cfg.allow_miss_log);
        assert_eq!(cfg.log_info_sample, 10000);
        assert_eq!(cfg.metrics_bind.as_deref(), Some("0.0.0.0:9121"));
        assert_eq!(cfg.metrics_path, "/metrics");
        assert!(cfg.probe_silent);
        assert_eq!(cfg.status_log_interval, Duration::from_secs(60));
        assert_eq!(cfg.slow_log_threshold_ms, 50);

        assert_eq!(cfg.authority.rules.len(), 3);
        assert_eq!(cfg.authority.rules[0].password, None);
        assert_eq!(cfg.authority.rules[0].mode, AuthMode::Write);
        assert_eq!(
            cfg.authority.rules[1].password.as_deref(),
            Some("#a complex password#")
        );
        assert_eq!(cfg.authority.rules[1].mode, AuthMode::Admin);

        match &cfg.server_pool {
            ServerPoolConf::Sentinel(sp) => {
                assert_eq!(sp.refresh_method, RefreshMethod::Sentinel);
                assert_eq!(sp.hash, Some(HashAlgorithm::Crc16));
                assert_eq!(sp.hash_tag.as_deref(), Some("{}"));
                assert_eq!(sp.distribution, Some(DistributionMode::Ketama));
                assert_eq!(sp.sentinel_password.as_deref(), Some("sentpwd"));
                assert_eq!(sp.sentinels.len(), 2);
                assert_eq!(sp.groups.len(), 2);
                assert_eq!(sp.common.databases, 16);
                assert_eq!(sp.common.server_timeout, Duration::from_millis(500));
            }
            other => panic!("expected Sentinel pool, got {:?}", other),
        }

        assert_eq!(cfg.data_centers.len(), 2);
        assert_eq!(cfg.custom_commands.len(), 2);
        assert_eq!(cfg.custom_commands[0].key_pos, KeyPosition::KeyAt2);
        assert_eq!(cfg.custom_commands[0].mode, AuthMode::Write);
        assert_eq!(cfg.latency_monitors.len(), 1);
        assert!(cfg.latency_monitors[0].matches_command("GET"));
        assert!(!cfg.latency_monitors[0].matches_command("blpop"));
    }

    #[test]
    fn detect_circular_include_and_max_depth() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("a.conf");
        let b = dir.path().join("b.conf");
        fs::write(&a, "Include b.conf\n").unwrap();
        fs::write(&b, "Include a.conf\n").unwrap();

        let err = ProxyConfig::from_file(&a).unwrap_err();
        assert!(err.to_string().contains("循环 Include"), "{}", err);

        // Build depth 17 include chain (exceeds limit 16)
        for idx in 0..=17 {
            let p = dir.path().join(format!("d{}.conf", idx));
            if idx < 17 {
                fs::write(&p, format!("Include d{}.conf\n", idx + 1)).unwrap();
            } else {
                fs::write(
                    &p,
                    "StandaloneServerPool {\nRefreshMethod fixed\nGroup g { + 127.0.0.1:6379 }\n}\n",
                )
                .unwrap();
            }
        }
        let d0 = dir.path().join("d0.conf");
        let depth_err = ProxyConfig::from_file(&d0).unwrap_err();
        assert!(
            depth_err.to_string().contains("超过最大限制"),
            "{}",
            depth_err
        );
    }

    #[test]
    fn status_log_interval_defaults_and_parses_units_and_zero() {
        let base = "StandaloneServerPool {\nRefreshMethod fixed\nGroup g { + 127.0.0.1:6379 }\n}\n";
        let def_cfg = ProxyConfig::from_str_with_base(base, Path::new(".")).unwrap();
        assert_eq!(def_cfg.status_log_interval, Duration::from_secs(300));

        let five_min = format!("StatusLogInterval 5m\n{}", base);
        let cfg_5m = ProxyConfig::from_str_with_base(&five_min, Path::new(".")).unwrap();
        assert_eq!(cfg_5m.status_log_interval, Duration::from_secs(300));

        let zero_cfg_txt = format!("StatusLogInterval 0\n{}", base);
        let cfg_zero = ProxyConfig::from_str_with_base(&zero_cfg_txt, Path::new(".")).unwrap();
        assert_eq!(cfg_zero.status_log_interval, Duration::ZERO);
    }

    #[test]
    fn reject_cluster_pool_with_multiple_databases() {
        let content = r#"
ClusterServerPool {
    Databases 16
    Servers {
        + 127.0.0.1:7000
    }
}
"#;
        let err = ProxyConfig::from_str_with_base(content, Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("Databases 必须为 1"), "{}", err);
    }
}
