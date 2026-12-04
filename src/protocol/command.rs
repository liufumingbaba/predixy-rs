use std::collections::HashMap;

use bytes::Bytes;

use crate::error::ProxyError;

/// Access permission level required to execute a Redis command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandAccess {
    /// Read-only command (eligible for replica read routing and read-only auth).
    Read,
    /// Mutating command (requires primary/master node and write auth).
    Write,
    /// Administrative / cluster / server-management command.
    Admin,
}

impl CommandAccess {
    /// Return `true` if this access level allows read-only execution.
    pub const fn is_read(self) -> bool {
        matches!(self, Self::Read)
    }

    /// Return `true` if this access level mutates state.
    pub const fn is_write(self) -> bool {
        matches!(self, Self::Write)
    }

    /// Return `true` if this access level requires admin privileges.
    pub const fn is_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// High-level proxy routing and execution category of a Redis command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandCategory {
    Normal,
    LocalAdmin,
    MultiKeyRead,
    MultiKeyWrite,
    MultiKeyValWrite,
    MultiKeyDest,
    Transaction,
    PubSub,
    Blocking,
    Script,
    Function,
    Scan,
    Cluster,
    Sentinel,
}

/// Declarative specification describing how key arguments are positioned in a Redis command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeySpec {
    /// Command takes no keys (e.g. `PING`, `INFO`, `HELLO`, `DBSIZE`).
    None,
    /// Single key at index 1 (`args[1]`, e.g. `GET k`, `SET k v`).
    First,
    /// Single key at fixed index `pos` (`args[pos]`, e.g. `BITOP` / `XGROUP` / `XINFO` at `2`).
    At(usize),
    /// All arguments from `start` onward are keys (e.g. `MGET`, `DEL`, `EXISTS`, `SUNION`, `WATCH`).
    AllFrom(usize),
    /// Alternating key-value pairs starting at `start` (e.g. `MSET`, `MSETNX`).
    PairsFrom(usize),
    /// Variable range `[start .. args.len() - stop_from_end]` (e.g. `BLPOP`, `LMOVE`, `RPOPLPUSH`).
    Range { start: usize, stop_from_end: usize },
    /// Fixed count of keys starting at `start` (e.g. `COPY`, `LCS`, `GEOSEARCHSTORE`, `ZRANGESTORE`).
    Fixed { start: usize, count: usize },
    /// Dynamic key count integer located at `numkeys_pos`, followed immediately by `numkeys` keys.
    NumKeysAt(usize),
    /// Destination key at `dest` plus dynamic `numkeys` keys declared at `numkeys_pos`.
    DestAndNumKeys { dest: usize, numkeys_pos: usize },
    /// `XREAD` / `XREADGROUP`: keys occupy the first half of tokens following the `STREAMS` keyword.
    StreamsKeyword,
}

/// Metadata descriptor for a Redis built-in or custom command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub name: String,
    pub min_args: usize,
    pub max_args: usize,
    pub access: CommandAccess,
    pub category: CommandCategory,
    pub key_spec: KeySpec,
}

impl CommandSpec {
    /// Return Redis `COMMAND`-style signed arity (`N` for fixed arity, `-min` for variadic).
    pub fn redis_arity(&self) -> i64 {
        if self.min_args == self.max_args {
            self.min_args as i64
        } else {
            -(self.min_args as i64)
        }
    }

    /// Return `true` if `argc` satisfies `min_args..=max_args` (and pair symmetry where required).
    pub fn validate_arity(&self, argc: usize) -> Result<(), ProxyError> {
        if argc < self.min_args || argc > self.max_args {
            return Err(ProxyError::WrongArity(format!(
                "wrong number of arguments for '{}' command",
                self.name
            )));
        }
        if let KeySpec::PairsFrom(start) = self.key_spec {
            if argc < start || (argc - start) % 2 != 0 {
                return Err(ProxyError::WrongArity(format!(
                    "wrong number of arguments for '{}' command",
                    self.name
                )));
            }
        }
        Ok(())
    }

    /// Return `true` if this command is a read-only command.
    pub const fn is_read(&self) -> bool {
        self.access.is_read()
    }

    /// Return `true` if this command is a write command.
    pub const fn is_write(&self) -> bool {
        self.access.is_write()
    }

    /// Return `true` if this command is an admin command.
    pub const fn is_admin(&self) -> bool {
        self.access.is_admin()
    }

    /// Return `true` if this command belongs to a multi-key splitting/destination category.
    pub const fn is_multi_key(&self) -> bool {
        matches!(
            self.category,
            CommandCategory::MultiKeyRead
                | CommandCategory::MultiKeyWrite
                | CommandCategory::MultiKeyValWrite
                | CommandCategory::MultiKeyDest
        )
    }
}

/// Registry of Redis 6 & 7 built-in commands plus user-defined custom commands.
#[derive(Debug, Clone)]
pub struct CommandTable {
    commands: HashMap<String, CommandSpec>,
}

impl Default for CommandTable {
    fn default() -> Self {
        Self::new()
    }
}

impl CommandTable {
    /// Initialize the command table with the full Redis 6 & Redis 7 built-in command set.
    pub fn new() -> Self {
        let mut commands = HashMap::with_capacity(280);
        for &(name, min_args, max_args, access, category, key_spec) in BUILTIN_COMMANDS {
            commands.insert(
                name.to_string(),
                CommandSpec {
                    name: name.to_string(),
                    min_args,
                    max_args,
                    access,
                    category,
                    key_spec,
                },
            );
        }
        Self { commands }
    }

    /// Register a custom command compatible with Predixy `CustomCommand` configuration.
    ///
    /// Supported `mode_flags` (case-insensitive, `|`-separated):
    /// - Access: `read`, `write` (default), `admin`
    /// - Key placement: `first`/`keyAt1` (default), `keyAt2`, `keyAt3`, `noKey`, `multiKey`, `multiKeyVal`
    pub fn register_custom(
        &mut self,
        name: &str,
        mode_flags: &str,
        min_args: usize,
        max_args: usize,
    ) -> Result<(), ProxyError> {
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty() || !lower.is_ascii() {
            return Err(ProxyError::Config(format!(
                "无效的自定义命令名称: {:?}",
                name
            )));
        }
        if min_args == 0 || max_args < min_args {
            return Err(ProxyError::Config(format!(
                "自定义命令 {} 参数范围无效: min={} max={}",
                lower, min_args, max_args
            )));
        }
        if self.commands.contains_key(&lower) {
            return Err(ProxyError::Config(format!(
                "自定义命令名称重复: {}",
                lower
            )));
        }

        let mut access: Option<CommandAccess> = None;
        let mut key_spec: Option<KeySpec> = None;
        let mut category = CommandCategory::Normal;

        for raw_flag in mode_flags.split('|') {
            let flag = raw_flag.trim();
            if flag.is_empty() {
                continue;
            }
            match flag.to_ascii_lowercase().as_str() {
                "read" => set_exclusive(&mut access, CommandAccess::Read, "access", &lower)?,
                "write" => set_exclusive(&mut access, CommandAccess::Write, "access", &lower)?,
                "admin" => set_exclusive(&mut access, CommandAccess::Admin, "access", &lower)?,
                "first" | "keyat1" => {
                    set_exclusive(&mut key_spec, KeySpec::First, "key_spec", &lower)?
                }
                "keyat2" => set_exclusive(&mut key_spec, KeySpec::At(2), "key_spec", &lower)?,
                "keyat3" => set_exclusive(&mut key_spec, KeySpec::At(3), "key_spec", &lower)?,
                "nokey" => set_exclusive(&mut key_spec, KeySpec::None, "key_spec", &lower)?,
                "multikey" => {
                    set_exclusive(&mut key_spec, KeySpec::AllFrom(1), "key_spec", &lower)?;
                    category = if matches!(access, Some(CommandAccess::Read)) {
                        CommandCategory::MultiKeyRead
                    } else {
                        CommandCategory::MultiKeyWrite
                    };
                }
                "multikeyval" => {
                    set_exclusive(&mut key_spec, KeySpec::PairsFrom(1), "key_spec", &lower)?;
                    category = CommandCategory::MultiKeyValWrite;
                }
                other => {
                    return Err(ProxyError::Config(format!(
                        "自定义命令 {} 包含未知模式标志: {}",
                        lower, other
                    )));
                }
            }
        }

        let final_access = access.unwrap_or(CommandAccess::Write);
        if matches!(key_spec, Some(KeySpec::AllFrom(1))) {
            category = match final_access {
                CommandAccess::Read => CommandCategory::MultiKeyRead,
                CommandAccess::Write | CommandAccess::Admin => CommandCategory::MultiKeyWrite,
            };
        }
        let final_key_spec = key_spec.unwrap_or(KeySpec::First);

        self.commands.insert(
            lower.clone(),
            CommandSpec {
                name: lower,
                min_args,
                max_args,
                access: final_access,
                category,
                key_spec: final_key_spec,
            },
        );
        Ok(())
    }

    /// Look up command metadata by command name (ASCII case-insensitive, stack-buffered fast path).
    pub fn lookup(&self, cmd_bytes: &[u8]) -> Option<&CommandSpec> {
        if cmd_bytes.is_empty() {
            return None;
        }
        if cmd_bytes.len() <= 64 {
            let mut stack = [0u8; 64];
            for (dst, &src) in stack[..cmd_bytes.len()].iter_mut().zip(cmd_bytes.iter()) {
                *dst = src.to_ascii_lowercase();
            }
            let s = std::str::from_utf8(&stack[..cmd_bytes.len()]).ok()?;
            self.commands.get(s)
        } else {
            let s = std::str::from_utf8(cmd_bytes).ok()?.to_ascii_lowercase();
            self.commands.get(&s)
        }
    }

    /// Extract all key slices referenced by `args` according to `spec`.
    pub fn extract_keys<'a>(
        &self,
        spec: &CommandSpec,
        args: &'a [Bytes],
    ) -> Result<Vec<&'a [u8]>, ProxyError> {
        if args.is_empty() {
            return Err(ProxyError::WrongArity("empty command arguments".to_string()));
        }
        spec.validate_arity(args.len())?;

        match spec.key_spec {
            KeySpec::None => Ok(Vec::new()),
            KeySpec::First => {
                let Some(first) = args.get(1) else {
                    return Err(ProxyError::WrongArity(format!(
                        "wrong number of arguments for '{}' command",
                        spec.name
                    )));
                };
                let mut keys = vec![first.as_ref()];
                if spec.name == "sort" {
                    if let Some(store_key) = find_sort_store_key(args) {
                        keys.push(store_key);
                    }
                }
                Ok(keys)
            }
            KeySpec::At(pos) => {
                if (spec.name == "xgroup" || spec.name == "xinfo" || spec.name == "object")
                    && args
                        .get(1)
                        .is_some_and(|sub| sub.eq_ignore_ascii_case(b"HELP"))
                {
                    return Ok(Vec::new());
                }
                if spec.name == "memory"
                    && !args
                        .get(1)
                        .is_some_and(|sub| sub.eq_ignore_ascii_case(b"USAGE"))
                {
                    return Ok(Vec::new());
                }
                if spec.name == "migrate" {
                    return extract_migrate_keys(args);
                }
                if pos >= args.len() {
                    return Err(ProxyError::WrongArity(format!(
                        "wrong number of arguments for '{}' command",
                        spec.name
                    )));
                }
                Ok(vec![args[pos].as_ref()])
            }
            KeySpec::AllFrom(start) => {
                if start >= args.len() {
                    return Ok(Vec::new());
                }
                Ok(args[start..].iter().map(|b| b.as_ref()).collect())
            }
            KeySpec::PairsFrom(start) => {
                if start >= args.len() {
                    return Ok(Vec::new());
                }
                Ok(args[start..]
                    .iter()
                    .step_by(2)
                    .map(|b| b.as_ref())
                    .collect())
            }
            KeySpec::Range {
                start,
                stop_from_end,
            } => {
                let Some(end) = args.len().checked_sub(stop_from_end) else {
                    return Err(ProxyError::WrongArity(format!(
                        "wrong number of arguments for '{}' command",
                        spec.name
                    )));
                };
                if end <= start {
                    return Err(ProxyError::WrongArity(format!(
                        "wrong number of arguments for '{}' command",
                        spec.name
                    )));
                }
                Ok(args[start..end].iter().map(|b| b.as_ref()).collect())
            }
            KeySpec::Fixed { start, count } => {
                let end = start.checked_add(count).ok_or_else(|| {
                    ProxyError::WrongArity("key range overflow".to_string())
                })?;
                if end > args.len() {
                    return Err(ProxyError::WrongArity(format!(
                        "wrong number of arguments for '{}' command",
                        spec.name
                    )));
                }
                Ok(args[start..end].iter().map(|b| b.as_ref()).collect())
            }
            KeySpec::NumKeysAt(pos) => {
                if pos >= args.len() {
                    return Err(ProxyError::WrongArity(format!(
                        "wrong number of arguments for '{}' command",
                        spec.name
                    )));
                }
                let numkeys = parse_nonneg_usize(&args[pos])?;
                let allows_zero = matches!(
                    spec.category,
                    CommandCategory::Script | CommandCategory::Function
                );
                if numkeys == 0 && !allows_zero {
                    return Err(ProxyError::WrongArity(
                        "at least 1 input key is needed".to_string(),
                    ));
                }
                let keys_start = pos + 1;
                let keys_end = keys_start.checked_add(numkeys).ok_or_else(|| {
                    ProxyError::WrongArity(
                        "Number of keys can't be greater than number of args".to_string(),
                    )
                })?;
                if keys_end > args.len() {
                    return Err(ProxyError::WrongArity(
                        "Number of keys can't be greater than number of args".to_string(),
                    ));
                }
                Ok(args[keys_start..keys_end]
                    .iter()
                    .map(|b| b.as_ref())
                    .collect())
            }
            KeySpec::DestAndNumKeys { dest, numkeys_pos } => {
                if dest >= args.len() || numkeys_pos >= args.len() {
                    return Err(ProxyError::WrongArity(format!(
                        "wrong number of arguments for '{}' command",
                        spec.name
                    )));
                }
                let numkeys = parse_nonneg_usize(&args[numkeys_pos])?;
                if numkeys == 0 {
                    return Err(ProxyError::WrongArity(
                        "at least 1 input key is needed".to_string(),
                    ));
                }
                let keys_start = numkeys_pos + 1;
                let keys_end = keys_start.checked_add(numkeys).ok_or_else(|| {
                    ProxyError::WrongArity(
                        "Number of keys can't be greater than number of args".to_string(),
                    )
                })?;
                if keys_end > args.len() {
                    return Err(ProxyError::WrongArity(
                        "Number of keys can't be greater than number of args".to_string(),
                    ));
                }
                let mut keys = Vec::with_capacity(1 + numkeys);
                keys.push(args[dest].as_ref());
                keys.extend(args[keys_start..keys_end].iter().map(|b| b.as_ref()));
                Ok(keys)
            }
            KeySpec::StreamsKeyword => extract_streams_keys(args),
        }
    }

    /// Determine whether the command invocation blocks the connection waiting on data.
    ///
    /// Note: `XREAD` and `XREADGROUP` are blocking only when the `BLOCK` option appears
    /// before the `STREAMS` keyword. `BLPOP`, `BRPOP`, `BLMOVE`, `BZPOPMIN`, `BZPOPMAX`,
    /// `BZMPOP`, `BLMPOP`, and `BRPOPLPUSH` are always blocking.
    pub fn is_blocking_call(&self, spec: &CommandSpec, args: &[Bytes]) -> bool {
        if spec.name == "xread" || spec.name == "xreadgroup" {
            let mut idx = 1;
            while idx < args.len() {
                let arg = &args[idx];
                if arg.eq_ignore_ascii_case(b"STREAMS") {
                    return false;
                }
                if arg.eq_ignore_ascii_case(b"BLOCK") {
                    return true;
                }
                if arg.eq_ignore_ascii_case(b"COUNT") {
                    idx += 2;
                } else if arg.eq_ignore_ascii_case(b"GROUP") {
                    idx += 3;
                } else {
                    idx += 1;
                }
            }
            return false;
        }
        spec.category == CommandCategory::Blocking
    }

    /// Return all registered commands sorted deterministically by command name.
    pub fn all_commands(&self) -> Vec<&CommandSpec> {
        let mut list: Vec<&CommandSpec> = self.commands.values().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    /// Return total number of registered commands.
    pub fn len(&self) -> usize {
        self.commands.len()
    }

    /// Return `true` if no commands are registered.
    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }
}

fn set_exclusive<T: Copy + PartialEq>(
    slot: &mut Option<T>,
    val: T,
    kind: &str,
    cmd: &str,
) -> Result<(), ProxyError> {
    if let Some(prev) = slot {
        if *prev != val {
            return Err(ProxyError::Config(format!(
                "自定义命令 {} 的 {} 标志冲突",
                cmd, kind
            )));
        }
    }
    *slot = Some(val);
    Ok(())
}

fn parse_nonneg_usize(raw: &[u8]) -> Result<usize, ProxyError> {
    let s = std::str::from_utf8(raw).map_err(|_| {
        ProxyError::WrongArity("value is not an integer or out of range".to_string())
    })?;
    if s.starts_with('-') || s.starts_with('+') || s.is_empty() {
        return Err(ProxyError::WrongArity(
            "value is not an integer or out of range".to_string(),
        ));
    }
    s.parse::<usize>()
        .map_err(|_| ProxyError::WrongArity("value is not an integer or out of range".to_string()))
}

fn extract_streams_keys(args: &[Bytes]) -> Result<Vec<&[u8]>, ProxyError> {
    let mut idx = 1;
    let mut streams_pos = None;
    while idx < args.len() {
        let arg = &args[idx];
        if arg.eq_ignore_ascii_case(b"STREAMS") {
            streams_pos = Some(idx);
            break;
        } else if arg.eq_ignore_ascii_case(b"COUNT") || arg.eq_ignore_ascii_case(b"BLOCK") {
            idx += 2;
        } else if arg.eq_ignore_ascii_case(b"GROUP") {
            idx += 3;
        } else {
            idx += 1;
        }
    }

    let Some(pos) = streams_pos else {
        return Err(ProxyError::WrongArity(
            "syntax error: missing STREAMS keyword".to_string(),
        ));
    };

    let rest = &args[pos + 1..];
    if rest.len() < 2 || rest.len() % 2 != 0 {
        return Err(ProxyError::WrongArity(
            "Unbalanced 'xread' list of streams: for each stream key an ID or '$' must be specified."
                .to_string(),
        ));
    }

    let key_count = rest.len() / 2;
    Ok(rest[..key_count].iter().map(|b| b.as_ref()).collect())
}

fn find_sort_store_key(args: &[Bytes]) -> Option<&[u8]> {
    let mut idx = 2;
    while idx < args.len() {
        if args[idx].eq_ignore_ascii_case(b"STORE") {
            return args.get(idx + 1).map(|b| b.as_ref());
        } else if args[idx].eq_ignore_ascii_case(b"BY") || args[idx].eq_ignore_ascii_case(b"GET")
        {
            idx += 2;
        } else if args[idx].eq_ignore_ascii_case(b"LIMIT") {
            idx += 3;
        } else {
            idx += 1;
        }
    }
    None
}

fn extract_migrate_keys(args: &[Bytes]) -> Result<Vec<&[u8]>, ProxyError> {
    if args.len() < 6 {
        return Err(ProxyError::WrongArity(
            "wrong number of arguments for 'migrate' command".to_string(),
        ));
    }
    if !args[3].is_empty() {
        return Ok(vec![args[3].as_ref()]);
    }
    let mut idx = 6;
    while idx < args.len() {
        if args[idx].eq_ignore_ascii_case(b"KEYS") {
            if idx + 1 >= args.len() {
                return Err(ProxyError::WrongArity("syntax error".to_string()));
            }
            return Ok(args[idx + 1..].iter().map(|b| b.as_ref()).collect());
        } else if args[idx].eq_ignore_ascii_case(b"AUTH") {
            idx += 2;
        } else if args[idx].eq_ignore_ascii_case(b"AUTH2") {
            idx += 3;
        } else {
            idx += 1;
        }
    }
    Ok(Vec::new())
}

const UNLIMITED: usize = usize::MAX;

type BuiltinEntry = (
    &'static str,
    usize,
    usize,
    CommandAccess,
    CommandCategory,
    KeySpec,
);

/// Comprehensive Redis 6 & Redis 7 command metadata table.
#[rustfmt::skip]
const BUILTIN_COMMANDS: &[BuiltinEntry] = &[
    // --- Connection & Server / LocalAdmin ---
    ("ping",               1, 2,         CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("echo",               2, 2,         CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("auth",               2, 3,         CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("hello",              1, UNLIMITED, CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("select",             2, 2,         CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("quit",               1, UNLIMITED, CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("reset",              1, 1,         CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("client",             2, UNLIMITED, CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("command",            1, UNLIMITED, CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("info",               1, UNLIMITED, CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("config",             2, UNLIMITED, CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("acl",                2, UNLIMITED, CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("slowlog",            2, 3,         CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("latency",            2, UNLIMITED, CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("dbsize",             1, 1,         CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("time",               1, 1,         CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("role",               1, 1,         CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("lastsave",           1, 1,         CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("save",               1, 1,         CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("bgsave",             1, 2,         CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("bgrewriteaof",       1, 1,         CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("flushdb",            1, 2,         CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("flushall",           1, 2,         CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("swapdb",             3, 3,         CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("shutdown",           1, UNLIMITED, CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("replicaof",          3, 3,         CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("slaveof",            3, 3,         CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("monitor",            1, 1,         CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("debug",              2, UNLIMITED, CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("module",             2, UNLIMITED, CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("lolwut",             1, UNLIMITED, CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("wait",               3, 3,         CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("waitaof",            4, 4,         CommandAccess::Read,  CommandCategory::LocalAdmin, KeySpec::None),
    ("failover",           1, UNLIMITED, CommandAccess::Admin, CommandCategory::LocalAdmin, KeySpec::None),
    ("memory",             2, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,     KeySpec::At(2)),

    // --- Cluster & Sentinel ---
    ("cluster",            2, UNLIMITED, CommandAccess::Admin, CommandCategory::Cluster,    KeySpec::None),
    ("asking",             1, 1,         CommandAccess::Read,  CommandCategory::Cluster,    KeySpec::None),
    ("readonly",           1, 1,         CommandAccess::Read,  CommandCategory::Cluster,    KeySpec::None),
    ("readwrite",          1, 1,         CommandAccess::Read,  CommandCategory::Cluster,    KeySpec::None),
    ("sentinel",           2, UNLIMITED, CommandAccess::Admin, CommandCategory::Sentinel,   KeySpec::None),

    // --- Transactions ---
    ("multi",              1, 1,         CommandAccess::Write, CommandCategory::Transaction, KeySpec::None),
    ("exec",               1, 1,         CommandAccess::Write, CommandCategory::Transaction, KeySpec::None),
    ("discard",            1, 1,         CommandAccess::Write, CommandCategory::Transaction, KeySpec::None),
    ("watch",              2, UNLIMITED, CommandAccess::Write, CommandCategory::Transaction, KeySpec::AllFrom(1)),
    ("unwatch",            1, 1,         CommandAccess::Write, CommandCategory::Transaction, KeySpec::None),

    // --- Scripting & Redis 7 Functions ---
    ("eval",               3, UNLIMITED, CommandAccess::Write, CommandCategory::Script,   KeySpec::NumKeysAt(2)),
    ("evalsha",            3, UNLIMITED, CommandAccess::Write, CommandCategory::Script,   KeySpec::NumKeysAt(2)),
    ("eval_ro",            3, UNLIMITED, CommandAccess::Read,  CommandCategory::Script,   KeySpec::NumKeysAt(2)),
    ("evalsha_ro",         3, UNLIMITED, CommandAccess::Read,  CommandCategory::Script,   KeySpec::NumKeysAt(2)),
    ("script",             2, UNLIMITED, CommandAccess::Write, CommandCategory::Script,   KeySpec::None),
    ("fcall",              3, UNLIMITED, CommandAccess::Write, CommandCategory::Function, KeySpec::NumKeysAt(2)),
    ("fcall_ro",           3, UNLIMITED, CommandAccess::Read,  CommandCategory::Function, KeySpec::NumKeysAt(2)),
    ("function",           2, UNLIMITED, CommandAccess::Admin, CommandCategory::Function, KeySpec::None),

    // --- PubSub & Redis 7 Sharded PubSub ---
    ("subscribe",          2, UNLIMITED, CommandAccess::Read,  CommandCategory::PubSub,   KeySpec::None),
    ("unsubscribe",        1, UNLIMITED, CommandAccess::Read,  CommandCategory::PubSub,   KeySpec::None),
    ("psubscribe",         2, UNLIMITED, CommandAccess::Read,  CommandCategory::PubSub,   KeySpec::None),
    ("punsubscribe",       1, UNLIMITED, CommandAccess::Read,  CommandCategory::PubSub,   KeySpec::None),
    ("publish",            3, 3,         CommandAccess::Write, CommandCategory::PubSub,   KeySpec::None),
    ("pubsub",             2, UNLIMITED, CommandAccess::Read,  CommandCategory::PubSub,   KeySpec::None),
    ("ssubscribe",         2, UNLIMITED, CommandAccess::Read,  CommandCategory::PubSub,   KeySpec::AllFrom(1)),
    ("sunsubscribe",       1, UNLIMITED, CommandAccess::Read,  CommandCategory::PubSub,   KeySpec::AllFrom(1)),
    ("spublish",           3, 3,         CommandAccess::Write, CommandCategory::PubSub,   KeySpec::First),

    // --- Generic Keyspace ---
    ("del",                2, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyWrite, KeySpec::AllFrom(1)),
    ("unlink",             2, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyWrite, KeySpec::AllFrom(1)),
    ("exists",             2, UNLIMITED, CommandAccess::Read,  CommandCategory::MultiKeyRead,  KeySpec::AllFrom(1)),
    ("touch",              2, UNLIMITED, CommandAccess::Read,  CommandCategory::MultiKeyRead,  KeySpec::AllFrom(1)),
    ("dump",               2, 2,         CommandAccess::Read,  CommandCategory::Normal,        KeySpec::First),
    ("restore",            4, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,        KeySpec::First),
    ("expire",             3, 4,         CommandAccess::Write, CommandCategory::Normal,        KeySpec::First),
    ("expireat",           3, 4,         CommandAccess::Write, CommandCategory::Normal,        KeySpec::First),
    ("expiretime",         2, 2,         CommandAccess::Read,  CommandCategory::Normal,        KeySpec::First),
    ("pexpire",            3, 4,         CommandAccess::Write, CommandCategory::Normal,        KeySpec::First),
    ("pexpireat",          3, 4,         CommandAccess::Write, CommandCategory::Normal,        KeySpec::First),
    ("pexpiretime",        2, 2,         CommandAccess::Read,  CommandCategory::Normal,        KeySpec::First),
    ("ttl",                2, 2,         CommandAccess::Read,  CommandCategory::Normal,        KeySpec::First),
    ("pttl",               2, 2,         CommandAccess::Read,  CommandCategory::Normal,        KeySpec::First),
    ("persist",            2, 2,         CommandAccess::Write, CommandCategory::Normal,        KeySpec::First),
    ("type",               2, 2,         CommandAccess::Read,  CommandCategory::Normal,        KeySpec::First),
    ("move",               3, 3,         CommandAccess::Write, CommandCategory::Normal,        KeySpec::First),
    ("rename",             3, 3,         CommandAccess::Write, CommandCategory::Normal,        KeySpec::Range { start: 1, stop_from_end: 0 }),
    ("renamenx",           3, 3,         CommandAccess::Write, CommandCategory::Normal,        KeySpec::Range { start: 1, stop_from_end: 0 }),
    ("copy",               3, 6,         CommandAccess::Write, CommandCategory::Normal,        KeySpec::Fixed { start: 1, count: 2 }),
    ("sort",               2, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,        KeySpec::First),
    ("sort_ro",            2, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,        KeySpec::First),
    ("object",             2, 3,         CommandAccess::Read,  CommandCategory::Normal,        KeySpec::At(2)),
    ("migrate",            6, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,        KeySpec::At(3)),
    ("scan",               2, 8,         CommandAccess::Read,  CommandCategory::Scan,          KeySpec::None),
    ("keys",               2, 2,         CommandAccess::Read,  CommandCategory::Scan,          KeySpec::None),
    ("randomkey",          1, 1,         CommandAccess::Read,  CommandCategory::Normal,        KeySpec::None),

    // --- Strings & Bitmaps ---
    ("append",             3, 3,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("bitcount",           2, 5,         CommandAccess::Read,  CommandCategory::Normal,           KeySpec::First),
    ("bitfield",           2, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("bitfield_ro",        2, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,           KeySpec::First),
    ("bitop",              4, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,           KeySpec::At(2)),
    ("bitpos",             3, 6,         CommandAccess::Read,  CommandCategory::Normal,           KeySpec::First),
    ("decr",               2, 2,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("decrby",             3, 3,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("get",                2, 2,         CommandAccess::Read,  CommandCategory::Normal,           KeySpec::First),
    ("getbit",             3, 3,         CommandAccess::Read,  CommandCategory::Normal,           KeySpec::First),
    ("getdel",             2, 2,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("getex",              2, 4,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("getrange",           4, 4,         CommandAccess::Read,  CommandCategory::Normal,           KeySpec::First),
    ("getset",             3, 3,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("incr",               2, 2,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("incrby",             3, 3,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("incrbyfloat",        3, 3,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("lcs",                3, 7,         CommandAccess::Read,  CommandCategory::Normal,           KeySpec::Fixed { start: 1, count: 2 }),
    ("mget",               2, UNLIMITED, CommandAccess::Read,  CommandCategory::MultiKeyRead,     KeySpec::AllFrom(1)),
    ("mset",               3, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyValWrite, KeySpec::PairsFrom(1)),
    ("msetnx",             3, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyValWrite, KeySpec::PairsFrom(1)),
    ("psetex",             4, 4,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("set",                3, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("setbit",             4, 4,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("setex",              4, 4,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("setnx",              3, 3,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("setrange",           4, 4,         CommandAccess::Write, CommandCategory::Normal,           KeySpec::First),
    ("strlen",             2, 2,         CommandAccess::Read,  CommandCategory::Normal,           KeySpec::First),
    ("substr",             4, 4,         CommandAccess::Read,  CommandCategory::Normal,           KeySpec::First),

    // --- Hashes (incl. Redis 7 field expiration) ---
    ("hdel",               3, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("hexists",            3, 3,         CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("hexpire",            6, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("hexpireat",          6, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("hexpiretime",        5, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("hget",               3, 3,         CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("hgetall",            2, 2,         CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("hincrby",            4, 4,         CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("hincrbyfloat",       4, 4,         CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("hkeys",              2, 2,         CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("hlen",               2, 2,         CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("hmget",              3, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("hmset",              4, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("hpersist",           5, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("hpexpire",           6, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("hpexpireat",         6, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("hpexpiretime",       5, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("hpttl",              5, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("hrandfield",         2, 4,         CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("hscan",              3, 9,         CommandAccess::Read,  CommandCategory::Scan,   KeySpec::First),
    ("hset",               4, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("hsetnx",             4, 4,         CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("hstrlen",            3, 3,         CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("httl",               5, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("hvals",              2, 2,         CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),

    // --- Lists ---
    ("blmove",             6, 6,         CommandAccess::Write, CommandCategory::Blocking, KeySpec::Range { start: 1, stop_from_end: 3 }),
    ("blmpop",             5, UNLIMITED, CommandAccess::Write, CommandCategory::Blocking, KeySpec::NumKeysAt(2)),
    ("blpop",              3, UNLIMITED, CommandAccess::Write, CommandCategory::Blocking, KeySpec::Range { start: 1, stop_from_end: 1 }),
    ("brpop",              3, UNLIMITED, CommandAccess::Write, CommandCategory::Blocking, KeySpec::Range { start: 1, stop_from_end: 1 }),
    ("brpoplpush",         4, 4,         CommandAccess::Write, CommandCategory::Blocking, KeySpec::Range { start: 1, stop_from_end: 1 }),
    ("lindex",             3, 3,         CommandAccess::Read,  CommandCategory::Normal,   KeySpec::First),
    ("linsert",            5, 5,         CommandAccess::Write, CommandCategory::Normal,   KeySpec::First),
    ("llen",               2, 2,         CommandAccess::Read,  CommandCategory::Normal,   KeySpec::First),
    ("lmove",              5, 5,         CommandAccess::Write, CommandCategory::Normal,   KeySpec::Range { start: 1, stop_from_end: 2 }),
    ("lmpop",              4, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,   KeySpec::NumKeysAt(1)),
    ("lpop",               2, 3,         CommandAccess::Write, CommandCategory::Normal,   KeySpec::First),
    ("lpos",               3, 9,         CommandAccess::Read,  CommandCategory::Normal,   KeySpec::First),
    ("lpush",              3, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,   KeySpec::First),
    ("lpushx",             3, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,   KeySpec::First),
    ("lrange",             4, 4,         CommandAccess::Read,  CommandCategory::Normal,   KeySpec::First),
    ("lrem",               4, 4,         CommandAccess::Write, CommandCategory::Normal,   KeySpec::First),
    ("lset",               4, 4,         CommandAccess::Write, CommandCategory::Normal,   KeySpec::First),
    ("ltrim",              4, 4,         CommandAccess::Write, CommandCategory::Normal,   KeySpec::First),
    ("rpop",               2, 3,         CommandAccess::Write, CommandCategory::Normal,   KeySpec::First),
    ("rpoplpush",          3, 3,         CommandAccess::Write, CommandCategory::Normal,   KeySpec::Range { start: 1, stop_from_end: 0 }),
    ("rpush",              3, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,   KeySpec::First),
    ("rpushx",             3, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,   KeySpec::First),

    // --- Sets ---
    ("sadd",               3, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("scard",              2, 2,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("sdiff",              2, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::AllFrom(1)),
    ("sdiffstore",         3, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyDest, KeySpec::AllFrom(1)),
    ("sinter",             2, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::AllFrom(1)),
    ("sintercard",         3, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::NumKeysAt(1)),
    ("sinterstore",        3, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyDest, KeySpec::AllFrom(1)),
    ("sismember",          3, 3,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("smembers",           2, 2,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("smismember",         3, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("smove",              4, 4,         CommandAccess::Write, CommandCategory::Normal,       KeySpec::Range { start: 1, stop_from_end: 1 }),
    ("spop",               2, 3,         CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("srandmember",        2, 3,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("srem",               3, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("sscan",              3, 7,         CommandAccess::Read,  CommandCategory::Scan,         KeySpec::First),
    ("sunion",             2, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::AllFrom(1)),
    ("sunionstore",        3, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyDest, KeySpec::AllFrom(1)),

    // --- Sorted Sets ---
    ("bzmpop",             5, UNLIMITED, CommandAccess::Write, CommandCategory::Blocking,     KeySpec::NumKeysAt(2)),
    ("bzpopmax",           3, UNLIMITED, CommandAccess::Write, CommandCategory::Blocking,     KeySpec::Range { start: 1, stop_from_end: 1 }),
    ("bzpopmin",           3, UNLIMITED, CommandAccess::Write, CommandCategory::Blocking,     KeySpec::Range { start: 1, stop_from_end: 1 }),
    ("zadd",               4, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("zcard",              2, 2,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zcount",             4, 4,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zdiff",              3, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::NumKeysAt(1)),
    ("zdiffstore",         4, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyDest, KeySpec::DestAndNumKeys { dest: 1, numkeys_pos: 2 }),
    ("zincrby",            4, 4,         CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("zinter",             3, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::NumKeysAt(1)),
    ("zintercard",         3, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::NumKeysAt(1)),
    ("zinterstore",        4, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyDest, KeySpec::DestAndNumKeys { dest: 1, numkeys_pos: 2 }),
    ("zlexcount",          4, 4,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zmpop",              4, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,       KeySpec::NumKeysAt(1)),
    ("zmscore",            3, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zpopmax",            2, 3,         CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("zpopmin",            2, 3,         CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("zrandmember",        2, 4,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zrange",             4, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zrangebylex",        4, 7,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zrangebyscore",      4, 8,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zrangestore",        5, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyDest, KeySpec::Fixed { start: 1, count: 2 }),
    ("zrank",              3, 4,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zrem",               3, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("zremrangebylex",     4, 4,         CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("zremrangebyrank",    4, 4,         CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("zremrangebyscore",   4, 4,         CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("zrevrange",          4, 5,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zrevrangebylex",     4, 7,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zrevrangebyscore",   4, 8,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zrevrank",           3, 4,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zscan",              3, 7,         CommandAccess::Read,  CommandCategory::Scan,         KeySpec::First),
    ("zscore",             3, 3,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("zunion",             3, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::NumKeysAt(1)),
    ("zunionstore",        4, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyDest, KeySpec::DestAndNumKeys { dest: 1, numkeys_pos: 2 }),

    // --- HyperLogLog ---
    ("pfadd",              2, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("pfcount",            2, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::AllFrom(1)),
    ("pfmerge",            2, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyDest, KeySpec::AllFrom(1)),

    // --- Geospatial ---
    ("geoadd",             5, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("geodist",            4, 5,         CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("geohash",            3, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("geopos",             3, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("georadius",          6, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("georadius_ro",       6, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("georadiusbymember",  5, UNLIMITED, CommandAccess::Write, CommandCategory::Normal,       KeySpec::First),
    ("georadiusbymember_ro", 5, UNLIMITED, CommandAccess::Read, CommandCategory::Normal,      KeySpec::First),
    ("geosearch",          7, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal,       KeySpec::First),
    ("geosearchstore",     8, UNLIMITED, CommandAccess::Write, CommandCategory::MultiKeyDest, KeySpec::Fixed { start: 1, count: 2 }),

    // --- Streams ---
    ("xack",               4, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("xadd",               5, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("xautoclaim",         6, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("xclaim",             6, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("xdel",               3, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("xgroup",             2, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::At(2)),
    ("xinfo",              2, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal, KeySpec::At(2)),
    ("xlen",               2, 2,         CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("xpending",           3, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("xrange",             4, 6,         CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("xread",              4, UNLIMITED, CommandAccess::Read,  CommandCategory::Normal, KeySpec::StreamsKeyword),
    ("xreadgroup",         7, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::StreamsKeyword),
    ("xrevrange",          4, 6,         CommandAccess::Read,  CommandCategory::Normal, KeySpec::First),
    ("xsetid",             3, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
    ("xtrim",              4, UNLIMITED, CommandAccess::Write, CommandCategory::Normal, KeySpec::First),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn args(parts: &[&[u8]]) -> Vec<Bytes> {
        parts.iter().map(|p| Bytes::copy_from_slice(p)).collect()
    }

    #[test]
    fn test_command_table_coverage_and_case_insensitive_lookup() {
        let table = CommandTable::new();
        assert!(
            table.len() >= 200,
            "expected >= 200 commands, got {}",
            table.len()
        );
        assert_eq!(table.all_commands().len(), table.len());

        let get = table.lookup(b"GeT").unwrap();
        assert_eq!(get.name, "get");
        assert_eq!(get.access, CommandAccess::Read);

        let fcall_ro = table.lookup(b"FCALL_RO").unwrap();
        assert_eq!(fcall_ro.category, CommandCategory::Function);
        assert_eq!(fcall_ro.access, CommandAccess::Read);

        let long_cmd = b"VERY_LONG_UNKNOWN_COMMAND_NAME_EXCEEDING_SIXTY_FOUR_BYTES_1234567890";
        assert!(table.lookup(long_cmd).is_none());
        assert!(table.lookup(b"").is_none());
    }

    #[test]
    fn test_extract_keys_all_specs() {
        let table = CommandTable::new();

        // None
        let ping = table.lookup(b"PING").unwrap();
        assert!(table.extract_keys(ping, &args(&[b"PING"])).unwrap().is_empty());

        // First
        let set = table.lookup(b"SET").unwrap();
        assert_eq!(
            table
                .extract_keys(set, &args(&[b"SET", b"mykey", b"myval", b"EX", b"10"]))
                .unwrap(),
            vec![&b"mykey"[..]]
        );

        // SORT with STORE
        let sort = table.lookup(b"SORT").unwrap();
        assert_eq!(
            table
                .extract_keys(sort, &args(&[b"SORT", b"mylist", b"BY", b"w_*", b"STORE", b"out"]))
                .unwrap(),
            vec![&b"mylist"[..], &b"out"[..]]
        );

        // At(2)
        let bitop = table.lookup(b"BITOP").unwrap();
        assert_eq!(
            table
                .extract_keys(bitop, &args(&[b"BITOP", b"AND", b"dst", b"k1", b"k2"]))
                .unwrap(),
            vec![&b"dst"[..]]
        );
        let xgroup = table.lookup(b"XGROUP").unwrap();
        assert_eq!(
            table
                .extract_keys(xgroup, &args(&[b"XGROUP", b"CREATE", b"mystream", b"grp", b"$"]))
                .unwrap(),
            vec![&b"mystream"[..]]
        );
        assert!(table
            .extract_keys(xgroup, &args(&[b"XGROUP", b"HELP"]))
            .unwrap()
            .is_empty());

        let memory = table.lookup(b"MEMORY").unwrap();
        assert_eq!(
            table
                .extract_keys(memory, &args(&[b"MEMORY", b"USAGE", b"k1"]))
                .unwrap(),
            vec![&b"k1"[..]]
        );
        assert!(table
            .extract_keys(memory, &args(&[b"MEMORY", b"STATS"]))
            .unwrap()
            .is_empty());

        // AllFrom(1)
        let mget = table.lookup(b"MGET").unwrap();
        assert_eq!(
            table
                .extract_keys(mget, &args(&[b"MGET", b"k1", b"k2", b"k3"]))
                .unwrap(),
            vec![&b"k1"[..], &b"k2"[..], &b"k3"[..]]
        );

        // PairsFrom(1)
        let mset = table.lookup(b"MSET").unwrap();
        assert_eq!(
            table
                .extract_keys(mset, &args(&[b"MSET", b"k1", b"v1", b"k2", b"v2"]))
                .unwrap(),
            vec![&b"k1"[..], &b"k2"[..]]
        );
        assert!(table
            .extract_keys(mset, &args(&[b"MSET", b"k1", b"v1", b"k2"]))
            .is_err());

        // Range
        let blpop = table.lookup(b"BLPOP").unwrap();
        assert_eq!(
            table
                .extract_keys(blpop, &args(&[b"BLPOP", b"l1", b"l2", b"5"]))
                .unwrap(),
            vec![&b"l1"[..], &b"l2"[..]]
        );
        let lmove = table.lookup(b"LMOVE").unwrap();
        assert_eq!(
            table
                .extract_keys(lmove, &args(&[b"LMOVE", b"src", b"dst", b"LEFT", b"RIGHT"]))
                .unwrap(),
            vec![&b"src"[..], &b"dst"[..]]
        );

        // Fixed
        let copy = table.lookup(b"COPY").unwrap();
        assert_eq!(
            table
                .extract_keys(
                    copy,
                    &args(&[b"COPY", b"src", b"dst", b"DB", b"1", b"REPLACE"])
                )
                .unwrap(),
            vec![&b"src"[..], &b"dst"[..]]
        );
        let lcs = table.lookup(b"LCS").unwrap();
        assert_eq!(
            table
                .extract_keys(lcs, &args(&[b"LCS", b"s1", b"s2", b"LEN"]))
                .unwrap(),
            vec![&b"s1"[..], &b"s2"[..]]
        );

        // NumKeysAt
        let eval = table.lookup(b"EVAL").unwrap();
        assert_eq!(
            table
                .extract_keys(eval, &args(&[b"EVAL", b"return 1", b"2", b"k1", b"k2", b"arg1"]))
                .unwrap(),
            vec![&b"k1"[..], &b"k2"[..]]
        );
        assert!(table
            .extract_keys(eval, &args(&[b"EVAL", b"return 1", b"0", b"arg1"]))
            .unwrap()
            .is_empty());
        assert!(table
            .extract_keys(eval, &args(&[b"EVAL", b"return 1", b"5", b"k1"]))
            .is_err());

        let blmpop = table.lookup(b"BLMPOP").unwrap();
        assert_eq!(
            table
                .extract_keys(
                    blmpop,
                    &args(&[b"BLMPOP", b"0", b"2", b"l1", b"l2", b"LEFT"])
                )
                .unwrap(),
            vec![&b"l1"[..], &b"l2"[..]]
        );

        // DestAndNumKeys
        let zunionstore = table.lookup(b"ZUNIONSTORE").unwrap();
        assert_eq!(
            table
                .extract_keys(
                    zunionstore,
                    &args(&[b"ZUNIONSTORE", b"out", b"2", b"z1", b"z2", b"WEIGHTS", b"1", b"2"])
                )
                .unwrap(),
            vec![&b"out"[..], &b"z1"[..], &b"z2"[..]]
        );
    }

    #[test]
    fn test_streams_keyword_and_blocking_detection() {
        let table = CommandTable::new();

        let xread = table.lookup(b"XREAD").unwrap();
        let non_blocking = args(&[b"XREAD", b"COUNT", b"10", b"STREAMS", b"s1", b"s2", b"0-0", b"$"]);
        assert_eq!(
            table.extract_keys(xread, &non_blocking).unwrap(),
            vec![&b"s1"[..], &b"s2"[..]]
        );
        assert!(!table.is_blocking_call(xread, &non_blocking));

        let blocking = args(&[b"XREAD", b"BLOCK", b"5000", b"STREAMS", b"s1", b"$"]);
        assert_eq!(table.extract_keys(xread, &blocking).unwrap(), vec![&b"s1"[..]]);
        assert!(table.is_blocking_call(xread, &blocking));

        // Stream literally named "block" must not falsely mark non-blocking XREAD as blocking
        let tricky = args(&[b"XREAD", b"STREAMS", b"block", b"$"]);
        assert!(!table.is_blocking_call(xread, &tricky));

        let xreadgroup = table.lookup(b"XREADGROUP").unwrap();
        let xrg_block = args(&[
            b"XREADGROUP",
            b"GROUP",
            b"streams",
            b"c1",
            b"BLOCK",
            b"0",
            b"STREAMS",
            b"s1",
            b"s2",
            b">",
            b">",
        ]);
        assert_eq!(
            table.extract_keys(xreadgroup, &xrg_block).unwrap(),
            vec![&b"s1"[..], &b"s2"[..]]
        );
        assert!(table.is_blocking_call(xreadgroup, &xrg_block));

        // Unbalanced stream args
        let bad_xread = args(&[b"XREAD", b"STREAMS", b"s1", b"s2", b"$"]);
        assert!(table.extract_keys(xread, &bad_xread).is_err());

        // Always-blocking commands
        for name in [
            &b"BLPOP"[..],
            b"BRPOP",
            b"BLMOVE",
            b"BZPOPMIN",
            b"BZPOPMAX",
            b"BZMPOP",
            b"BLMPOP",
            b"BRPOPLPUSH",
        ] {
            let spec = table.lookup(name).unwrap();
            assert!(table.is_blocking_call(spec, &[Bytes::copy_from_slice(name)]));
        }
    }

    #[test]
    fn test_register_custom_commands() {
        let mut table = CommandTable::new();

        table
            .register_custom("MY.CMD", "read|keyAt2", 3, 5)
            .unwrap();
        let spec = table.lookup(b"my.cmd").unwrap();
        assert_eq!(spec.access, CommandAccess::Read);
        assert_eq!(spec.key_spec, KeySpec::At(2));
        assert_eq!(
            table
                .extract_keys(spec, &args(&[b"MY.CMD", b"sub", b"mykey"]))
                .unwrap(),
            vec![&b"mykey"[..]]
        );

        table.register_custom("MY.PING", "read|noKey", 1, 1).unwrap();
        let my_ping = table.lookup(b"MY.PING").unwrap();
        assert!(table.extract_keys(my_ping, &args(&[b"MY.PING"])).unwrap().is_empty());

        // Duplicate and invalid flags must fail
        assert!(table.register_custom("get", "read", 2, 2).is_err());
        assert!(table.register_custom("bad1", "read|write", 2, 2).is_err());
        assert!(table.register_custom("bad2", "keyAt2|keyAt3", 3, 3).is_err());
        assert!(table.register_custom("bad3", "unknown_flag", 2, 2).is_err());
        assert!(table.register_custom("bad4", "write", 4, 2).is_err());
    }
}
