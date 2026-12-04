use std::fmt;
use std::net::Ipv6Addr;

use crate::config::model::{CommonPoolConf, HashAlgorithm};
use crate::protocol::hash::HashAlgo;

/// Operational replication role of a backend Redis server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ServerRole {
    Master,
    StaticSlave,
    DynamicSlave,
    #[default]
    Unknown,
}

impl ServerRole {
    /// Canonical lowercase role label used in logs, metrics, and `INFO Servers`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Master => "master",
            Self::StaticSlave => "static_slave",
            Self::DynamicSlave => "dynamic_slave",
            Self::Unknown => "unknown",
        }
    }

    /// Bilingual operational label for startup and backend connectivity logs.
    pub const fn label_cn(self) -> &'static str {
        match self {
            Self::Master => "主节点 Master",
            Self::StaticSlave => "静态从节点 StaticSlave",
            Self::DynamicSlave => "动态从节点 DynamicSlave",
            Self::Unknown => "未知角色 Unknown",
        }
    }

    /// Returns `true` if this role represents a writable primary node.
    pub const fn is_master(self) -> bool {
        matches!(self, Self::Master)
    }

    /// Returns `true` if this role represents either a static or dynamic replica.
    pub const fn is_slave(self) -> bool {
        matches!(self, Self::StaticSlave | Self::DynamicSlave)
    }
}

impl fmt::Display for ServerRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Read-routing priority weights configured per server role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadPriorities {
    pub master_read_priority: u8,
    pub static_slave_read_priority: u8,
    pub dynamic_slave_read_priority: u8,
}

impl Default for ReadPriorities {
    fn default() -> Self {
        Self {
            master_read_priority: 50,
            static_slave_read_priority: 0,
            dynamic_slave_read_priority: 0,
        }
    }
}

impl From<&CommonPoolConf> for ReadPriorities {
    fn from(conf: &CommonPoolConf) -> Self {
        Self {
            master_read_priority: conf.master_read_priority,
            static_slave_read_priority: conf.static_slave_read_priority,
            dynamic_slave_read_priority: conf.dynamic_slave_read_priority,
        }
    }
}

impl ReadPriorities {
    /// Constructs `ReadPriorities` directly from `CommonPoolConf`.
    pub const fn from_common(conf: &CommonPoolConf) -> Self {
        Self {
            master_read_priority: conf.master_read_priority,
            static_slave_read_priority: conf.static_slave_read_priority,
            dynamic_slave_read_priority: conf.dynamic_slave_read_priority,
        }
    }

    /// Returns the configured read priority for `role` (`0` means disabled for reads).
    pub const fn priority_for(self, role: ServerRole) -> u8 {
        match role {
            ServerRole::Master => self.master_read_priority,
            ServerRole::StaticSlave => self.static_slave_read_priority,
            ServerRole::DynamicSlave => self.dynamic_slave_read_priority,
            ServerRole::Unknown => 0,
        }
    }

    /// Returns `true` if any replica role is permitted to serve read traffic.
    pub const fn allows_slaves(self) -> bool {
        self.static_slave_read_priority > 0 || self.dynamic_slave_read_priority > 0
    }
}

/// Converts configuration `HashAlgorithm` to the protocol `HashAlgo`.
pub const fn map_hash_algo(algo: HashAlgorithm) -> HashAlgo {
    match algo {
        HashAlgorithm::Atol => HashAlgo::Atol,
        HashAlgorithm::Crc16 => HashAlgo::Crc16,
        HashAlgorithm::Fnv1a64 => HashAlgo::Fnv1a64,
        HashAlgorithm::Crc32 => HashAlgo::Crc32,
        HashAlgorithm::Murmur => HashAlgo::Murmur,
    }
}

/// Normalizes a backend address string into canonical `host:port` (bracketing IPv6 literals).
pub fn normalize_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('[') {
        return trimmed.to_string();
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if host.contains(':')
            && host.parse::<Ipv6Addr>().is_ok()
            && !port.is_empty()
            && port.parse::<u16>().is_ok()
        {
            return format!("[{}]:{}", host, port);
        }
    }
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        return trimmed.to_string();
    }
    trimmed.to_string()
}

/// Formats a host and port pair into `host:port`, bracketing IPv6 addresses automatically.
pub fn format_host_port(host: &str, port: &str) -> String {
    let h = host.trim();
    let p = port.trim();
    if h.starts_with('[') {
        format!("{}:{}", h, p)
    } else if h.contains(':') {
        format!("[{}]:{}", h, p)
    } else {
        format!("{}:{}", h, p)
    }
}

/// Splits a normalized `host:port` address into `(host_without_brackets, optional_port)`.
pub fn split_host_port(addr: &str) -> (&str, Option<&str>) {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').filter(|p| !p.is_empty());
            return (host, port);
        }
        return (trimmed, None);
    }
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        return (trimmed, None);
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() {
            return (host, Some(port));
        }
    }
    (trimmed, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_labels_and_predicates() {
        assert_eq!(ServerRole::Master.as_str(), "master");
        assert_eq!(ServerRole::StaticSlave.as_str(), "static_slave");
        assert_eq!(ServerRole::DynamicSlave.as_str(), "dynamic_slave");
        assert_eq!(ServerRole::Unknown.as_str(), "unknown");
        assert!(ServerRole::Master.is_master());
        assert!(!ServerRole::Master.is_slave());
        assert!(ServerRole::StaticSlave.is_slave());
        assert!(ServerRole::DynamicSlave.is_slave());
        assert!(!ServerRole::Unknown.is_slave());
    }

    #[test]
    fn address_normalization_handles_ipv4_ipv6_and_hostnames() {
        assert_eq!(normalize_addr(" 127.0.0.1:6379 "), "127.0.0.1:6379");
        assert_eq!(normalize_addr("[::1]:6379"), "[::1]:6379");
        assert_eq!(normalize_addr("::1:6379"), "[::1]:6379");
        assert_eq!(normalize_addr("2001:db8::1:7000"), "[2001:db8::1]:7000");
        assert_eq!(normalize_addr("redis-node-1:6379"), "redis-node-1:6379");
        assert_eq!(format_host_port("::1", "6380"), "[::1]:6380");
        assert_eq!(format_host_port("10.0.0.1", "6379"), "10.0.0.1:6379");
        assert_eq!(split_host_port("[::1]:6379"), ("::1", Some("6379")));
        assert_eq!(split_host_port("10.0.0.1:6379"), ("10.0.0.1", Some("6379")));
    }
}
