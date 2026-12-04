use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use dashmap::DashMap;
use futures::future::join_all;
use rand::Rng;
use tokio::task::JoinHandle;

use crate::config::model::{DistributionMode, HashAlgorithm, RefreshMethod, StandalonePoolConf};
use crate::error::ProxyError;
use crate::observability::logger::OpsLogger;
use crate::observability::metrics::ProxyMetrics;
use crate::protocol::hash::{hash_key, murmur64a, HashAlgo};

use super::connection::{BackendServerInfo, ServerNodePool};
use super::dc::DataCenterRouter;
use super::node::{map_hash_algo, normalize_addr, ReadPriorities, ServerRole};
use super::sentinel::SentinelCoordinator;
use super::{PoolType, RouteTarget, ServerPool};

const KETAMA_VIRTUAL_NODES: usize = 160;
const KETAMA_SEED: u64 = 0x517c_c1b7_2722_0a95;

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Point-in-time topology snapshot of a single replication shard group.
#[derive(Debug, Clone, Default)]
pub struct GroupTopology {
    pub master: Option<Arc<ServerNodePool>>,
    pub slaves: Vec<Arc<ServerNodePool>>,
    pub all: Vec<Arc<ServerNodePool>>,
}

/// Runtime state of a named backend replication group (`Group <name> { ... }`).
pub struct ShardGroup {
    pub name: String,
    pub static_addrs: HashSet<String>,
    pub topology: ArcSwap<GroupTopology>,
}

impl ShardGroup {
    pub fn new(name: String, static_addrs: HashSet<String>, initial: GroupTopology) -> Self {
        Self {
            name,
            static_addrs,
            topology: ArcSwap::from_pointee(initial),
        }
    }
}

/// Consistent-hashing ring supporting uniform dispersion across arbitrary `HashAlgo` widths.
#[derive(Debug, Clone)]
pub struct KetamaRing {
    points: Vec<(u64, usize)>,
}

impl KetamaRing {
    /// Builds a sorted virtual-node ring from ordered group names.
    pub fn build(group_names: &[String]) -> Self {
        let mut points = Vec::with_capacity(group_names.len() * KETAMA_VIRTUAL_NODES);
        for (group_idx, name) in group_names.iter().enumerate() {
            for v in 0..KETAMA_VIRTUAL_NODES {
                let label = format!("{}#{}", name, v);
                let raw = murmur64a(label.as_bytes(), KETAMA_SEED);
                points.push((splitmix64(raw), group_idx));
            }
        }
        points.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        points.dedup_by_key(|p| p.0);
        Self { points }
    }

    /// Selects the group index responsible for `key_hash` on the ring.
    pub fn select(&self, key_hash: u64) -> usize {
        if self.points.is_empty() {
            return 0;
        }
        let target = splitmix64(key_hash);
        let idx = self.points.partition_point(|&(pt, _)| pt < target);
        if idx >= self.points.len() {
            self.points[0].1
        } else {
            self.points[idx].1
        }
    }

    pub fn len(&self) -> usize {
        self.points.len()
    }

    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }
}

/// Key-to-group sharding strategy for `StandaloneServerPool` and `SentinelServerPool`.
#[derive(Debug)]
pub struct ShardDistributor {
    group_count: usize,
    hash_algo: HashAlgo,
    hash_tag: Option<Vec<u8>>,
    mode: DistributionMode,
    ketama: Option<KetamaRing>,
    rr_cursor: AtomicUsize,
}

impl ShardDistributor {
    /// Constructs a `ShardDistributor` from `StandalonePoolConf`.
    pub fn from_conf(conf: &StandalonePoolConf) -> Self {
        let group_count = conf.groups.len().max(1);
        let hash_algo = map_hash_algo(conf.hash.unwrap_or(HashAlgorithm::Crc16));
        let hash_tag = conf
            .hash_tag
            .as_ref()
            .filter(|s| s.len() >= 2)
            .map(|s| s.as_bytes().to_vec());
        let mode = conf.distribution.unwrap_or(DistributionMode::Modula);
        let ketama = if group_count > 1 && mode == DistributionMode::Ketama {
            let names: Vec<String> = conf.groups.iter().map(|g| g.name.clone()).collect();
            Some(KetamaRing::build(&names))
        } else {
            None
        };

        Self {
            group_count,
            hash_algo,
            hash_tag,
            mode,
            ketama,
            rr_cursor: AtomicUsize::new(0),
        }
    }

    pub fn group_index_for_key(&self, key: &[u8]) -> usize {
        if self.group_count <= 1 {
            return 0;
        }
        match self.mode {
            DistributionMode::Modula => {
                let h = hash_key(self.hash_algo, key, self.hash_tag.as_deref());
                (h % (self.group_count as u64)) as usize
            }
            DistributionMode::Random => rand::thread_rng().gen_range(0..self.group_count),
            DistributionMode::Ketama => {
                let h = hash_key(self.hash_algo, key, self.hash_tag.as_deref());
                self.ketama.as_ref().map_or(0, |ring| ring.select(h))
            }
        }
    }

    pub fn resolve_group_index(&self, key: Option<&[u8]>) -> usize {
        if self.group_count <= 1 {
            return 0;
        }
        match key {
            Some(k) => self.group_index_for_key(k),
            None => self.rr_cursor.fetch_add(1, Ordering::Relaxed) % self.group_count,
        }
    }
}

/// Backend pool supporting multi-group sharded Standalone Redis (`fixed` or `sentinel` refresh).
pub struct StandaloneServerPool {
    db_num: usize,
    read_priorities: ReadPriorities,
    retry_timeout: Duration,
    dc_router: Arc<DataCenterRouter>,
    distributor: ShardDistributor,
    groups: Vec<Arc<ShardGroup>>,
    node_registry: Arc<DashMap<String, Arc<ServerNodePool>>>,
    sentinel: Option<Arc<SentinelCoordinator>>,
    logger: Arc<OpsLogger>,
}

impl StandaloneServerPool {
    /// Builds a `StandaloneServerPool` synchronously from validated configuration.
    pub fn from_config(
        conf: &StandalonePoolConf,
        dc_router: Arc<DataCenterRouter>,
        logger: Arc<OpsLogger>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Self, ProxyError> {
        if conf.groups.is_empty() {
            return Err(ProxyError::Config(
                "StandaloneServerPool 必须至少包含一个 Group".to_string(),
            ));
        }

        let db_num = (conf.common.databases as usize).max(1);
        let read_priorities = ReadPriorities::from_common(&conf.common);
        let distributor = ShardDistributor::from_conf(conf);
        let node_registry = Arc::new(DashMap::new());
        let mut groups = Vec::with_capacity(conf.groups.len());

        for group_conf in &conf.groups {
            let mut static_addrs = HashSet::new();
            let mut master = None;
            let mut slaves = Vec::new();
            let mut all = Vec::new();

            for (idx, srv) in group_conf.servers.iter().enumerate() {
                let norm = normalize_addr(&srv.addr);
                static_addrs.insert(norm.clone());
                let role = if idx == 0 {
                    ServerRole::Master
                } else {
                    ServerRole::StaticSlave
                };
                let dc = dc_router.resolve_dc(&norm);
                let node = ServerNodePool::from_common(
                    norm.clone(),
                    group_conf.name.clone(),
                    dc,
                    srv.password.clone(),
                    role,
                    &conf.common,
                    Arc::clone(&metrics),
                );
                let node_ref = Arc::clone(&*node_registry.entry(norm).or_insert_with(|| node));
                if idx == 0 {
                    master = Some(Arc::clone(&node_ref));
                } else {
                    slaves.push(Arc::clone(&node_ref));
                }
                all.push(node_ref);
            }

            groups.push(Arc::new(ShardGroup::new(
                group_conf.name.clone(),
                static_addrs,
                GroupTopology {
                    master,
                    slaves,
                    all,
                },
            )));
        }

        let sentinel = if conf.refresh_method == RefreshMethod::Sentinel {
            Some(Arc::new(SentinelCoordinator::new(
                conf,
                Arc::clone(&dc_router),
                groups.clone(),
                Arc::clone(&node_registry),
                Arc::clone(&logger),
                Arc::clone(&metrics),
            )))
        } else {
            None
        };

        Ok(Self {
            db_num,
            read_priorities,
            retry_timeout: conf.common.server_retry_timeout,
            dc_router,
            distributor,
            groups,
            node_registry,
            sentinel,
            logger,
        })
    }

    /// Performs initial topology discovery (when `RefreshMethod::Sentinel`) and warms
    /// `INFO server` metadata across configured nodes.
    pub async fn init_topology(&self) {
        if let Some(sentinel) = &self.sentinel {
            if let Err(err) = sentinel.refresh_all_groups().await {
                self.logger.log_sentinel_warn(
                    &format!(
                        "启动阶段首次从哨兵获取拓扑失败: {}，将回退使用静态配置并在后台持续重试",
                        err
                    ),
                    "请检查哨兵节点地址、端口连通性及 SentinelPassword 配置",
                );
            }
        }
        let nodes = self.all_servers();
        let tasks = nodes.iter().map(|n| n.warm_server_info());
        join_all(tasks).await;
    }

    fn select_in_group(&self, group_idx: usize, is_read: bool) -> Result<RouteTarget, ProxyError> {
        let Some(group) = self.groups.get(group_idx) else {
            return Err(ProxyError::NoServerAvailable(format!(
                "分组索引 {} 超出范围 (共 {} 组)",
                group_idx,
                self.groups.len()
            )));
        };

        let topo = group.topology.load();
        if is_read {
            let node = self
                .dc_router
                .select_read_node(&topo.all, self.read_priorities)
                .ok_or_else(|| {
                    ProxyError::NoServerAvailable(format!(
                        "分组 '{}' 没有可用的读节点",
                        group.name
                    ))
                })?;
            Ok(RouteTarget {
                node,
                is_cluster_slave: false,
                group_index: group_idx,
                slot: None,
            })
        } else {
            let master = topo.master.as_ref().ok_or_else(|| {
                ProxyError::NoServerAvailable(format!("分组 '{}' 当前无主节点", group.name))
            })?;
            if master.is_failed() {
                return Err(ProxyError::NoServerAvailable(format!(
                    "分组 '{}' 主节点 {} 当前处于故障熔断状态",
                    group.name, master.addr
                )));
            }
            Ok(RouteTarget {
                node: Arc::clone(master),
                is_cluster_slave: false,
                group_index: group_idx,
                slot: None,
            })
        }
    }
}

#[async_trait]
impl ServerPool for StandaloneServerPool {
    fn pool_type(&self) -> PoolType {
        PoolType::Standalone
    }

    fn db_num(&self) -> usize {
        self.db_num
    }

    fn supports_transaction(&self) -> bool {
        self.groups.len() == 1
    }

    fn group_count(&self) -> usize {
        self.groups.len()
    }

    fn select_node(&self, key: Option<&[u8]>, is_read: bool) -> Result<RouteTarget, ProxyError> {
        let group_idx = self.distributor.resolve_group_index(key);
        self.select_in_group(group_idx, is_read)
    }

    fn select_master_for_key(&self, key: Option<&[u8]>) -> Result<RouteTarget, ProxyError> {
        let group_idx = self.distributor.resolve_group_index(key);
        self.select_in_group(group_idx, false)
    }

    fn group_index_for_key(&self, key: &[u8]) -> usize {
        self.distributor.group_index_for_key(key)
    }

    fn select_node_for_group(&self, group_idx: usize, is_read: bool) -> Result<RouteTarget, ProxyError> {
        self.select_in_group(group_idx, is_read)
    }

    fn all_masters(&self) -> Vec<Arc<ServerNodePool>> {
        let mut out = Vec::with_capacity(self.groups.len());
        for group in &self.groups {
            if let Some(m) = group.topology.load().master.as_ref() {
                out.push(Arc::clone(m));
            }
        }
        out
    }

    fn all_servers(&self) -> Vec<Arc<ServerNodePool>> {
        let mut out = Vec::new();
        for group in &self.groups {
            out.extend(group.topology.load().all.iter().cloned());
        }
        if out.is_empty() {
            for item in self.node_registry.iter() {
                out.push(Arc::clone(item.value()));
            }
        }
        out
    }

    fn node_by_addr(&self, addr: &str) -> Option<Arc<ServerNodePool>> {
        let norm = normalize_addr(addr);
        self.node_registry.get(&norm).map(|v| Arc::clone(v.value()))
    }

    fn on_cluster_redirect(&self, _kind: &str, _slot: u16, _target_addr: &str) {}

    fn on_readonly_error(&self, _addr: &str) {
        if let Some(sentinel) = &self.sentinel {
            sentinel.notify_refresh();
        }
    }

    fn backend_server_info(&self) -> Option<BackendServerInfo> {
        super::pick_backend_server_info(&self.all_masters(), &self.all_servers())
    }

    fn spawn_background_tasks(self: Arc<Self>) -> Vec<JoinHandle<()>> {
        if let Some(sentinel) = &self.sentinel {
            return Arc::clone(sentinel).spawn_tasks();
        }

        let probe_interval = self.retry_timeout.max(Duration::from_millis(100));
        let recovery_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(probe_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                interval.tick().await;
                let servers = self.all_servers();
                for node in servers {
                    if node.is_failed() {
                        let _ = node.probe_recovery_db0(&self.logger).await;
                    } else if node.is_startup_unhealthy() {
                        node.warm_server_info().await;
                        if !node.is_startup_unhealthy() {
                            node.log_startup_connectivity(&self.logger);
                        }
                    }
                }
            }
        });
        vec![recovery_handle]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::{CommonPoolConf, ServerGroupConf, ServerNodeConf};

    fn make_multi_group_conf(
        dist: DistributionMode,
        hash: HashAlgorithm,
        hash_tag: Option<&str>,
    ) -> StandalonePoolConf {
        StandalonePoolConf {
            common: CommonPoolConf {
                databases: 16,
                ..CommonPoolConf::default()
            },
            refresh_method: RefreshMethod::Fixed,
            hash: Some(hash),
            hash_tag: hash_tag.map(str::to_string),
            distribution: Some(dist),
            sentinel_password: None,
            sentinels: vec![],
            groups: vec![
                ServerGroupConf {
                    name: "shard-a".to_string(),
                    servers: vec![
                        ServerNodeConf {
                            password: None,
                            addr: "127.0.0.1:6379".to_string(),
                        },
                        ServerNodeConf {
                            password: None,
                            addr: "127.0.0.1:6380".to_string(),
                        },
                    ],
                },
                ServerGroupConf {
                    name: "shard-b".to_string(),
                    servers: vec![ServerNodeConf {
                        password: None,
                        addr: "127.0.0.1:6381".to_string(),
                    }],
                },
                ServerGroupConf {
                    name: "shard-c".to_string(),
                    servers: vec![ServerNodeConf {
                        password: None,
                        addr: "127.0.0.1:6382".to_string(),
                    }],
                },
            ],
        }
    }

    #[test]
    fn ketama_and_modula_sharding_respect_hash_tags_and_distribute_evenly() {
        let ketama_conf = make_multi_group_conf(
            DistributionMode::Ketama,
            HashAlgorithm::Crc16,
            Some("{}"),
        );
        let ketama_dist = ShardDistributor::from_conf(&ketama_conf);

        // Hash-tagged keys always hit the exact same shard
        let g1 = ketama_dist.group_index_for_key(b"order:{user42}:items");
        let g2 = ketama_dist.group_index_for_key(b"profile:{user42}:meta");
        assert_eq!(g1, g2);

        // Distribution across 3000 keys hits all 3 shards well (even with 16-bit crc16)
        let mut counts = [0usize; 3];
        for i in 0..3000 {
            let key = format!("key:{}", i);
            counts[ketama_dist.group_index_for_key(key.as_bytes())] += 1;
        }
        for c in counts {
            assert!(c > 500, "ketama shard under-populated: {:?}", counts);
        }

        // Modula with Atol maps numeric prefixes deterministically mod 3
        let modula_conf = make_multi_group_conf(
            DistributionMode::Modula,
            HashAlgorithm::Atol,
            Some("{}"),
        );
        let modula_dist = ShardDistributor::from_conf(&modula_conf);
        assert_eq!(modula_dist.group_index_for_key(b"10"), 1);
        assert_eq!(modula_dist.group_index_for_key(b"11"), 2);
        assert_eq!(modula_dist.group_index_for_key(b"12"), 0);
        assert_eq!(modula_dist.group_index_for_key(b"prefix:{11}:x"), 2);
    }

    #[test]
    fn standalone_pool_routing_and_transaction_support() {
        let single_conf = StandalonePoolConf {
            common: CommonPoolConf {
                databases: 16,
                master_read_priority: 10,
                static_slave_read_priority: 50,
                dynamic_slave_read_priority: 0,
                ..CommonPoolConf::default()
            },
            refresh_method: RefreshMethod::Fixed,
            groups: vec![ServerGroupConf {
                name: "g0".to_string(),
                servers: vec![
                    ServerNodeConf {
                        password: None,
                        addr: "127.0.0.1:6379".to_string(),
                    },
                    ServerNodeConf {
                        password: None,
                        addr: "127.0.0.1:6380".to_string(),
                    },
                ],
            }],
            ..StandalonePoolConf::default()
        };

        let dc_router = Arc::new(DataCenterRouter::default());
        let logger = Arc::new(OpsLogger::stdout_default());
        let metrics = Arc::new(ProxyMetrics::default());
        let pool = StandaloneServerPool::from_config(&single_conf, dc_router, logger, metrics).unwrap();

        assert_eq!(pool.pool_type(), PoolType::Standalone);
        assert_eq!(pool.db_num(), 16);
        assert!(pool.supports_transaction());
        assert_eq!(pool.group_count(), 1);

        let write_target = pool.select_node(Some(b"k"), false).unwrap();
        assert_eq!(write_target.node.addr, "127.0.0.1:6379");
        assert!(!write_target.is_cluster_slave);

        let read_target = pool.select_node(Some(b"k"), true).unwrap();
        assert_eq!(read_target.node.addr, "127.0.0.1:6380");
        assert!(!read_target.is_cluster_slave);

        // Multi-group pool forbids cross-shard transactions
        let multi_conf = make_multi_group_conf(
            DistributionMode::Ketama,
            HashAlgorithm::Fnv1a64,
            Some("{}"),
        );
        let multi_pool = StandaloneServerPool::from_config(
            &multi_conf,
            Arc::new(DataCenterRouter::default()),
            Arc::new(OpsLogger::stdout_default()),
            Arc::new(ProxyMetrics::default()),
        )
        .unwrap();
        assert!(!multi_pool.supports_transaction());
        assert_eq!(multi_pool.group_count(), 3);
    }
}
