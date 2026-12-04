use std::fmt;
use std::time::Duration;

/// Access privilege level for client authentication and custom commands.
/// Ordering reflects containment: `Admin` > `Write` > `Read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthMode {
    Read = 1,
    Write = 2,
    Admin = 3,
}

impl AuthMode {
    /// Returns `true` if `self` grants permission for a command requiring `required`.
    pub fn allows(self, required: AuthMode) -> bool {
        self >= required
    }

    /// Lowercase name compatible with Predixy configuration syntax.
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMode::Read => "read",
            AuthMode::Write => "write",
            AuthMode::Admin => "admin",
        }
    }
}

impl fmt::Display for AuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration for a single `Auth [password] { ... }` rule inside `Authority`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRuleConf {
    pub password: Option<String>,
    pub mode: AuthMode,
    pub key_prefix: Vec<String>,
    pub read_key_prefix: Vec<String>,
    pub write_key_prefix: Vec<String>,
}

/// Configuration for the `Authority { ... }` block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthorityConf {
    pub rules: Vec<AuthRuleConf>,
}

/// Log rotation policy parsed from `LogRotate`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogRotateConfig {
    pub interval: Option<Duration>,
    pub max_bytes: Option<u64>,
}

/// Consistent/sharding hash algorithm supported by `StandaloneServerPool` / `SentinelServerPool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    Atol,
    Crc16,
    Fnv1a64,
    Crc32,
    Murmur,
}

impl HashAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            HashAlgorithm::Atol => "atol",
            HashAlgorithm::Crc16 => "crc16",
            HashAlgorithm::Fnv1a64 => "fnv1a64",
            HashAlgorithm::Crc32 => "crc32",
            HashAlgorithm::Murmur => "murmur",
        }
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Key-to-group distribution algorithm for multi-group pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DistributionMode {
    Modula,
    Random,
    Ketama,
}

impl DistributionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DistributionMode::Modula => "modula",
            DistributionMode::Random => "random",
            DistributionMode::Ketama => "ketama",
        }
    }
}

impl fmt::Display for DistributionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Server topology refresh mechanism for standalone/sentinel server pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefreshMethod {
    Fixed,
    Sentinel,
}

impl RefreshMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            RefreshMethod::Fixed => "fixed",
            RefreshMethod::Sentinel => "sentinel",
        }
    }
}

impl fmt::Display for RefreshMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Backend or Sentinel node endpoint `[password@]addr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerNodeConf {
    pub password: Option<String>,
    pub addr: String,
}

/// A named backend replication group (`Group <name> { ... }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerGroupConf {
    pub name: String,
    pub servers: Vec<ServerNodeConf>,
}

/// Shared pool settings across standalone, sentinel, and cluster server pools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommonPoolConf {
    pub password: Option<String>,
    pub databases: u16,
    pub master_read_priority: u8,
    pub static_slave_read_priority: u8,
    pub dynamic_slave_read_priority: u8,
    pub refresh_interval: Duration,
    pub server_timeout: Duration,
    pub server_failure_limit: usize,
    pub server_retry_timeout: Duration,
    pub keep_alive: Duration,
}

impl Default for CommonPoolConf {
    fn default() -> Self {
        Self {
            password: None,
            databases: 1,
            master_read_priority: 50,
            static_slave_read_priority: 0,
            dynamic_slave_read_priority: 0,
            refresh_interval: Duration::from_secs(1),
            server_timeout: Duration::ZERO,
            server_failure_limit: 10,
            server_retry_timeout: Duration::from_secs(1),
            keep_alive: Duration::ZERO,
        }
    }
}

/// Configuration for `StandaloneServerPool` or `SentinelServerPool`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandalonePoolConf {
    pub common: CommonPoolConf,
    pub refresh_method: RefreshMethod,
    pub hash: Option<HashAlgorithm>,
    pub hash_tag: Option<String>,
    pub distribution: Option<DistributionMode>,
    pub sentinel_password: Option<String>,
    pub sentinels: Vec<ServerNodeConf>,
    pub groups: Vec<ServerGroupConf>,
}

impl Default for StandalonePoolConf {
    fn default() -> Self {
        Self {
            common: CommonPoolConf::default(),
            refresh_method: RefreshMethod::Fixed,
            hash: None,
            hash_tag: None,
            distribution: None,
            sentinel_password: None,
            sentinels: Vec::new(),
            groups: Vec::new(),
        }
    }
}

/// Configuration for `ClusterServerPool`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClusterPoolConf {
    pub common: CommonPoolConf,
    pub servers: Vec<ServerNodeConf>,
}

/// Active backend server pool configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerPoolConf {
    Standalone(StandalonePoolConf),
    Sentinel(StandalonePoolConf),
    Cluster(ClusterPoolConf),
}

impl ServerPoolConf {
    pub fn common(&self) -> &CommonPoolConf {
        match self {
            ServerPoolConf::Standalone(p) | ServerPoolConf::Sentinel(p) => &p.common,
            ServerPoolConf::Cluster(p) => &p.common,
        }
    }

    pub fn pool_type_name(&self) -> &'static str {
        match self {
            ServerPoolConf::Standalone(_) => "StandaloneServerPool",
            ServerPoolConf::Sentinel(_) => "SentinelServerPool",
            ServerPoolConf::Cluster(_) => "ClusterServerPool",
        }
    }
}

/// Read traffic priority and weight for a target data center.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadPolicyConf {
    pub dc_name: String,
    pub priority: i32,
    pub weight: i32,
}

/// Configuration for a single `DC <name> { ... }` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataCenterConf {
    pub name: String,
    pub addr_prefixes: Vec<String>,
    pub read_policies: Vec<ReadPolicyConf>,
}

/// Argument position (1-based index in RESP command array) of the key for a custom command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyPosition {
    #[default]
    KeyAt1 = 1,
    KeyAt2 = 2,
    KeyAt3 = 3,
}

/// Configuration for a custom Redis module command under `CustomCommand { ... }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomCommandConf {
    pub name: String,
    pub mode: AuthMode,
    pub key_pos: KeyPosition,
    pub min_args: usize,
    pub max_args: usize,
}

/// Ordered inclusion/exclusion rules inside `LatencyMonitor <name> { Commands { ... } }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandFilterRule {
    IncludeAll,
    ExcludeAll,
    Include(String),
    Exclude(String),
}

/// Configuration for a single `LatencyMonitor <name> { ... }` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatencyMonitorConf {
    pub name: String,
    pub command_rules: Vec<CommandFilterRule>,
    pub time_spans_us: Vec<u64>,
}

impl LatencyMonitorConf {
    /// Evaluates ordered `+`/`-` rules to decide whether `cmd` is tracked by this monitor.
    pub fn matches_command(&self, cmd: &str) -> bool {
        let mut matched = false;
        for rule in &self.command_rules {
            match rule {
                CommandFilterRule::IncludeAll => matched = true,
                CommandFilterRule::ExcludeAll => matched = false,
                CommandFilterRule::Include(target) if target.eq_ignore_ascii_case(cmd) => {
                    matched = true;
                }
                CommandFilterRule::Exclude(target) if target.eq_ignore_ascii_case(cmd) => {
                    matched = false;
                }
                _ => {}
            }
        }
        matched
    }
}

/// Complete validated Predixy proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub name: String,
    pub bind: String,
    pub worker_threads: usize,
    pub max_memory: u64,
    pub client_timeout: Duration,
    pub buf_size: usize,
    pub log: Option<String>,
    pub log_rotate: Option<LogRotateConfig>,
    pub allow_miss_log: bool,
    pub log_verb_sample: u64,
    pub log_debug_sample: u64,
    pub log_info_sample: u64,
    pub log_notice_sample: u64,
    pub log_warn_sample: u64,
    pub log_error_sample: u64,
    pub local_dc: Option<String>,
    pub metrics_bind: Option<String>,
    pub metrics_path: String,
    pub probe_silent: bool,
    pub status_log_interval: Duration,
    pub slow_log_threshold_ms: u64,
    pub authority: AuthorityConf,
    pub server_pool: ServerPoolConf,
    pub data_centers: Vec<DataCenterConf>,
    pub custom_commands: Vec<CustomCommandConf>,
    pub latency_monitors: Vec<LatencyMonitorConf>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            bind: "0.0.0.0:7617".to_string(),
            worker_threads: 1,
            max_memory: 0,
            client_timeout: Duration::ZERO,
            buf_size: 4096,
            log: None,
            log_rotate: None,
            allow_miss_log: true,
            log_verb_sample: 0,
            log_debug_sample: 0,
            log_info_sample: 1,
            log_notice_sample: 1,
            log_warn_sample: 1,
            log_error_sample: 1,
            local_dc: None,
            metrics_bind: None,
            metrics_path: "/metrics".to_string(),
            probe_silent: true,
            status_log_interval: Duration::from_secs(300),
            slow_log_threshold_ms: 100,
            authority: AuthorityConf::default(),
            server_pool: ServerPoolConf::Standalone(StandalonePoolConf::default()),
            data_centers: Vec::new(),
            custom_commands: Vec::new(),
            latency_monitors: Vec::new(),
        }
    }
}
