pub mod cluster;
pub mod connection;
pub mod dc;
pub mod node;
pub mod sentinel;
pub mod standalone;

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::task::JoinHandle;

use crate::config::model::{ProxyConfig, ServerPoolConf};
use crate::error::ProxyError;
use crate::observability::logger::OpsLogger;
use crate::observability::metrics::ProxyMetrics;

pub use cluster::{
    parse_cluster_nodes, ClusterServerPool, ClusterShard, ClusterTopology, ParsedClusterNode,
};
pub use connection::{
    encode_command_args, BackendConn, BackendReadHalf, BackendServerInfo, BackendWriteHalf,
    ConnState, PushSender, ServerNodePool, DEFAULT_MAX_IDLE_PER_DB,
};
pub use dc::DataCenterRouter;
pub use node::{
    format_host_port, map_hash_algo, normalize_addr, split_host_port, ReadPriorities, ServerRole,
};
pub use sentinel::{
    parse_sentinel_replicas_reply, SentinelCoordinator, SentinelReplicaInfo, SentinelServerPool,
};
pub use standalone::{
    GroupTopology, KetamaRing, ShardDistributor, ShardGroup, StandaloneServerPool,
};

/// Operating topology mode of the backend server pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PoolType {
    Standalone,
    Sentinel,
    Cluster,
}

impl PoolType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "Standalone",
            Self::Sentinel => "Sentinel",
            Self::Cluster => "Cluster",
        }
    }
}

impl fmt::Display for PoolType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of routing a client command to a specific backend node.
#[derive(Clone)]
pub struct RouteTarget {
    pub node: Arc<ServerNodePool>,
    pub is_cluster_slave: bool,
    pub group_index: usize,
    pub slot: Option<u16>,
}

/// Unified backend pool and topology routing interface across `Standalone`, `Sentinel`, and `Cluster`.
#[async_trait]
pub trait ServerPool: Send + Sync {
    fn pool_type(&self) -> PoolType;

    fn db_num(&self) -> usize;

    fn supports_transaction(&self) -> bool;

    fn group_count(&self) -> usize;

    fn select_node(&self, key: Option<&[u8]>, is_read: bool) -> Result<RouteTarget, ProxyError>;

    fn select_master_for_key(&self, key: Option<&[u8]>) -> Result<RouteTarget, ProxyError>;

    fn group_index_for_key(&self, key: &[u8]) -> usize;

    fn select_node_for_group(&self, group_idx: usize, is_read: bool) -> Result<RouteTarget, ProxyError>;

    fn all_masters(&self) -> Vec<Arc<ServerNodePool>>;

    fn all_servers(&self) -> Vec<Arc<ServerNodePool>>;

    fn node_by_addr(&self, addr: &str) -> Option<Arc<ServerNodePool>>;

    fn on_cluster_redirect(&self, kind: &str, slot: u16, target_addr: &str);

    fn on_readonly_error(&self, addr: &str);

    fn backend_server_info(&self) -> Option<BackendServerInfo>;

    fn spawn_background_tasks(self: Arc<Self>) -> Vec<JoinHandle<()>>;
}

/// Enum wrapper providing static or trait-object dispatch over all server pool types.
#[derive(Clone)]
pub enum AnyServerPool {
    Standalone(Arc<StandaloneServerPool>),
    Sentinel(Arc<SentinelServerPool>),
    Cluster(Arc<ClusterServerPool>),
}

impl AnyServerPool {
    /// Converts this typed pool into `Arc<dyn ServerPool>`.
    pub fn into_dyn(self) -> Arc<dyn ServerPool> {
        match self {
            Self::Standalone(p) => p,
            Self::Sentinel(p) => p,
            Self::Cluster(p) => p,
        }
    }

    /// Performs initial topology discovery and `INFO server` probing before traffic starts.
    pub async fn init_topology(&self) {
        match self {
            Self::Standalone(p) => p.init_topology().await,
            Self::Sentinel(p) => p.init_topology().await,
            Self::Cluster(p) => p.init_topology().await,
        }
    }
}

#[async_trait]
impl ServerPool for AnyServerPool {
    fn pool_type(&self) -> PoolType {
        match self {
            Self::Standalone(p) => p.pool_type(),
            Self::Sentinel(p) => p.pool_type(),
            Self::Cluster(p) => p.pool_type(),
        }
    }

    fn db_num(&self) -> usize {
        match self {
            Self::Standalone(p) => p.db_num(),
            Self::Sentinel(p) => p.db_num(),
            Self::Cluster(p) => p.db_num(),
        }
    }

    fn supports_transaction(&self) -> bool {
        match self {
            Self::Standalone(p) => p.supports_transaction(),
            Self::Sentinel(p) => p.supports_transaction(),
            Self::Cluster(p) => p.supports_transaction(),
        }
    }

    fn group_count(&self) -> usize {
        match self {
            Self::Standalone(p) => p.group_count(),
            Self::Sentinel(p) => p.group_count(),
            Self::Cluster(p) => p.group_count(),
        }
    }

    fn select_node(&self, key: Option<&[u8]>, is_read: bool) -> Result<RouteTarget, ProxyError> {
        match self {
            Self::Standalone(p) => p.select_node(key, is_read),
            Self::Sentinel(p) => p.select_node(key, is_read),
            Self::Cluster(p) => p.select_node(key, is_read),
        }
    }

    fn select_master_for_key(&self, key: Option<&[u8]>) -> Result<RouteTarget, ProxyError> {
        match self {
            Self::Standalone(p) => p.select_master_for_key(key),
            Self::Sentinel(p) => p.select_master_for_key(key),
            Self::Cluster(p) => p.select_master_for_key(key),
        }
    }

    fn group_index_for_key(&self, key: &[u8]) -> usize {
        match self {
            Self::Standalone(p) => p.group_index_for_key(key),
            Self::Sentinel(p) => p.group_index_for_key(key),
            Self::Cluster(p) => p.group_index_for_key(key),
        }
    }

    fn select_node_for_group(&self, group_idx: usize, is_read: bool) -> Result<RouteTarget, ProxyError> {
        match self {
            Self::Standalone(p) => p.select_node_for_group(group_idx, is_read),
            Self::Sentinel(p) => p.select_node_for_group(group_idx, is_read),
            Self::Cluster(p) => p.select_node_for_group(group_idx, is_read),
        }
    }

    fn all_masters(&self) -> Vec<Arc<ServerNodePool>> {
        match self {
            Self::Standalone(p) => p.all_masters(),
            Self::Sentinel(p) => p.all_masters(),
            Self::Cluster(p) => p.all_masters(),
        }
    }

    fn all_servers(&self) -> Vec<Arc<ServerNodePool>> {
        match self {
            Self::Standalone(p) => p.all_servers(),
            Self::Sentinel(p) => p.all_servers(),
            Self::Cluster(p) => p.all_servers(),
        }
    }

    fn node_by_addr(&self, addr: &str) -> Option<Arc<ServerNodePool>> {
        match self {
            Self::Standalone(p) => p.node_by_addr(addr),
            Self::Sentinel(p) => p.node_by_addr(addr),
            Self::Cluster(p) => p.node_by_addr(addr),
        }
    }

    fn on_cluster_redirect(&self, kind: &str, slot: u16, target_addr: &str) {
        match self {
            Self::Standalone(p) => p.on_cluster_redirect(kind, slot, target_addr),
            Self::Sentinel(p) => p.on_cluster_redirect(kind, slot, target_addr),
            Self::Cluster(p) => p.on_cluster_redirect(kind, slot, target_addr),
        }
    }

    fn on_readonly_error(&self, addr: &str) {
        match self {
            Self::Standalone(p) => p.on_readonly_error(addr),
            Self::Sentinel(p) => p.on_readonly_error(addr),
            Self::Cluster(p) => p.on_readonly_error(addr),
        }
    }

    fn backend_server_info(&self) -> Option<BackendServerInfo> {
        match self {
            Self::Standalone(p) => p.backend_server_info(),
            Self::Sentinel(p) => p.backend_server_info(),
            Self::Cluster(p) => p.backend_server_info(),
        }
    }

    fn spawn_background_tasks(self: Arc<Self>) -> Vec<JoinHandle<()>> {
        match self.as_ref() {
            Self::Standalone(p) => Arc::clone(p).spawn_background_tasks(),
            Self::Sentinel(p) => Arc::clone(p).spawn_background_tasks(),
            Self::Cluster(p) => Arc::clone(p).spawn_background_tasks(),
        }
    }
}

/// Synchronously constructs an [`AnyServerPool`] from `ProxyConfig` without running network I/O.
pub fn build_any_server_pool_sync(
    cfg: &ProxyConfig,
    logger: Arc<OpsLogger>,
    metrics: Arc<ProxyMetrics>,
) -> Result<AnyServerPool, ProxyError> {
    let dc_router = Arc::new(DataCenterRouter::new(
        cfg.local_dc.clone(),
        &cfg.data_centers,
    ));

    match &cfg.server_pool {
        ServerPoolConf::Standalone(conf) => {
            let pool = StandaloneServerPool::from_config(conf, dc_router, logger, metrics)?;
            Ok(AnyServerPool::Standalone(Arc::new(pool)))
        }
        ServerPoolConf::Sentinel(conf) => {
            let pool = SentinelServerPool::from_config(conf, dc_router, logger, metrics)?;
            Ok(AnyServerPool::Sentinel(Arc::new(pool)))
        }
        ServerPoolConf::Cluster(conf) => {
            let pool = ClusterServerPool::from_config(conf, dc_router, logger, metrics)?;
            Ok(AnyServerPool::Cluster(Arc::new(pool)))
        }
    }
}

/// Unified asynchronous entry point that builds the configured `ServerPool` and performs
/// initial topology discovery and `INFO server` version probing so the pool is immediately ready.
pub async fn build_server_pool(
    cfg: &ProxyConfig,
    logger: Arc<OpsLogger>,
    metrics: Arc<ProxyMetrics>,
) -> Result<Arc<dyn ServerPool>, ProxyError> {
    let pool = build_any_server_pool_sync(cfg, logger, metrics)?;
    pool.init_topology().await;
    Ok(pool.into_dyn())
}

/// Shared helper choosing the best available `BackendServerInfo` across masters and servers.
pub(crate) fn pick_backend_server_info(
    masters: &[Arc<ServerNodePool>],
    servers: &[Arc<ServerNodePool>],
) -> Option<BackendServerInfo> {
    for node in masters {
        if !node.is_failed() {
            if let Some(info) = node.server_info() {
                return Some(info);
            }
        }
    }
    for node in servers {
        if !node.is_failed() {
            if let Some(info) = node.server_info() {
                return Some(info);
            }
        }
    }
    for node in masters.iter().chain(servers.iter()) {
        if let Some(info) = node.server_info() {
            return Some(info);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::{CommonPoolConf, ServerGroupConf, ServerNodeConf, StandalonePoolConf};

    #[tokio::test]
    async fn build_server_pool_dispatches_all_modes() {
        let mut cfg = ProxyConfig::default();
        cfg.server_pool = ServerPoolConf::Standalone(StandalonePoolConf {
            common: CommonPoolConf {
                databases: 16,
                server_timeout: std::time::Duration::from_millis(50),
                ..CommonPoolConf::default()
            },
            groups: vec![ServerGroupConf {
                name: "g0".to_string(),
                servers: vec![ServerNodeConf {
                    password: None,
                    addr: "127.0.0.1:6399".to_string(),
                }],
            }],
            ..StandalonePoolConf::default()
        });

        let pool = build_server_pool(
            &cfg,
            Arc::new(OpsLogger::stdout_default()),
            Arc::new(ProxyMetrics::default()),
        )
        .await
        .unwrap();
        assert_eq!(pool.pool_type(), PoolType::Standalone);
        assert_eq!(pool.db_num(), 16);
        assert!(pool.supports_transaction());
    }
}
