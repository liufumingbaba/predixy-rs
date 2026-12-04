use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use futures::future::join_all;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::config::model::{ClusterPoolConf, CommonPoolConf};
use crate::error::ProxyError;
use crate::observability::logger::OpsLogger;
use crate::observability::metrics::ProxyMetrics;
use crate::protocol::hash::{key_slot, CLUSTER_SLOTS};
use crate::protocol::resp::RespVersion;

use super::connection::{BackendConn, BackendServerInfo, ServerNodePool};
use super::dc::DataCenterRouter;
use super::node::{format_host_port, normalize_addr, split_host_port, ReadPriorities, ServerRole};
use super::{PoolType, RouteTarget, ServerPool};

const UNASSIGNED_SLOT: u16 = u16::MAX;
const DEFAULT_CLUSTER_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Parsed single-line entry from Redis `CLUSTER NODES`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClusterNode {
    pub id: String,
    pub addr: String,
    pub is_myself: bool,
    pub is_master: bool,
    pub is_slave: bool,
    pub is_failed: bool,
    pub is_unusable: bool,
    pub link_connected: bool,
    pub master_id: Option<String>,
    pub slot_ranges: Vec<(u16, u16)>,
}

/// A single Redis Cluster shard consisting of one primary and zero or more replicas.
#[derive(Debug, Clone)]
pub struct ClusterShard {
    pub shard_index: usize,
    pub master: Arc<ServerNodePool>,
    pub slaves: Vec<Arc<ServerNodePool>>,
    pub all_nodes: Vec<Arc<ServerNodePool>>,
}

/// Lock-free immutable snapshot of the 16384-slot Redis Cluster routing table.
#[derive(Clone)]
pub struct ClusterTopology {
    pub slots: Box<[u16]>,
    pub shards: Vec<ClusterShard>,
    pub masters: Vec<Arc<ServerNodePool>>,
    pub servers: Vec<Arc<ServerNodePool>>,
}

impl Default for ClusterTopology {
    fn default() -> Self {
        Self {
            slots: vec![UNASSIGNED_SLOT; CLUSTER_SLOTS as usize].into_boxed_slice(),
            shards: Vec::new(),
            masters: Vec::new(),
            servers: Vec::new(),
        }
    }
}

/// Redis Cluster connection pool with 16384-slot `ArcSwap` routing, `MOVED`/`ASK` handling,
/// `READONLY` replica read separation, and independent DB 0 recovery probing.
pub struct ClusterServerPool {
    common: CommonPoolConf,
    read_priorities: ReadPriorities,
    dc_router: Arc<DataCenterRouter>,
    seed_addrs: Vec<String>,
    static_addrs: HashSet<String>,
    node_registry: Arc<DashMap<String, Arc<ServerNodePool>>>,
    topology: ArcSwap<ClusterTopology>,
    rr_cursor: AtomicUsize,
    refresh_notify: Arc<Notify>,
    refresh_lock: tokio::sync::Mutex<()>,
    topo_write_lock: parking_lot::Mutex<()>,
    initial_discovery_logged: AtomicBool,
    logger: Arc<OpsLogger>,
    metrics: Arc<ProxyMetrics>,
}

impl ClusterServerPool {
    /// Builds a `ClusterServerPool` synchronously from validated configuration.
    pub fn from_config(
        conf: &ClusterPoolConf,
        dc_router: Arc<DataCenterRouter>,
        logger: Arc<OpsLogger>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Self, ProxyError> {
        if conf.servers.is_empty() {
            return Err(ProxyError::Config(
                "ClusterServerPool 必须至少配置一个集群种子节点".to_string(),
            ));
        }

        let mut common = conf.common.clone();
        common.databases = 1;

        let read_priorities = ReadPriorities::from_common(&common);
        let node_registry = Arc::new(DashMap::new());
        let mut seed_addrs = Vec::with_capacity(conf.servers.len());
        let mut static_addrs = HashSet::with_capacity(conf.servers.len());

        for srv in &conf.servers {
            let norm = normalize_addr(&srv.addr);
            if static_addrs.insert(norm.clone()) {
                seed_addrs.push(norm.clone());
            }
            let dc = dc_router.resolve_dc(&norm);
            let node = ServerNodePool::from_common(
                norm.clone(),
                "cluster".to_string(),
                dc,
                srv.password.clone(),
                ServerRole::Unknown,
                &common,
                Arc::clone(&metrics),
            );
            node_registry.entry(norm).or_insert(node);
        }

        Ok(Self {
            common,
            read_priorities,
            dc_router,
            seed_addrs,
            static_addrs,
            node_registry,
            topology: ArcSwap::from_pointee(ClusterTopology::default()),
            rr_cursor: AtomicUsize::new(0),
            refresh_notify: Arc::new(Notify::new()),
            refresh_lock: tokio::sync::Mutex::new(()),
            topo_write_lock: parking_lot::Mutex::new(()),
            initial_discovery_logged: AtomicBool::new(false),
            logger,
            metrics,
        })
    }

    /// Performs initial `CLUSTER NODES` discovery and warms `INFO server` metadata.
    pub async fn init_topology(&self) {
        if let Err(err) = self.refresh_topology().await {
            self.logger.log_cluster_warn(
                &format!(
                    "启动阶段首次获取 CLUSTER NODES 拓扑失败: {}，将在后台持续重试",
                    err
                ),
                "请检查 ClusterServerPool Seeds 节点地址、网络连通性及密码配置",
            );
        }
        let servers = self.all_servers();
        let tasks = servers.iter().map(|n| n.warm_server_info());
        join_all(tasks).await;
    }

    fn cluster_timeouts(&self) -> (Duration, Duration) {
        let io = if self.common.server_timeout.is_zero() {
            DEFAULT_CLUSTER_IO_TIMEOUT
        } else {
            self.common.server_timeout
        };
        let connect = io.min(DEFAULT_CLUSTER_IO_TIMEOUT);
        (connect, io)
    }

    fn get_or_create_node(&self, addr: &str, role: ServerRole) -> Arc<ServerNodePool> {
        let norm = normalize_addr(addr);
        if let Some(existing) = self.node_registry.get(&norm) {
            return Arc::clone(existing.value());
        }
        let dc = self.dc_router.resolve_dc(&norm);
        let node = ServerNodePool::from_common(
            norm.clone(),
            "cluster".to_string(),
            dc,
            None,
            role,
            &self.common,
            Arc::clone(&self.metrics),
        );
        Arc::clone(&*self.node_registry.entry(norm).or_insert_with(|| node))
    }

    /// Queries `CLUSTER NODES` from healthy known nodes or configured seeds and atomically
    /// updates the 16384-slot routing table.
    pub async fn refresh_topology(&self) -> Result<(), ProxyError> {
        let _refresh_guard = self.refresh_lock.lock().await;
        let (connect_timeout, io_timeout) = self.cluster_timeouts();
        let keepalive_secs = if self.common.keep_alive.is_zero() {
            0
        } else {
            self.common.keep_alive.as_secs().max(1)
        };

        let candidates = self.collect_query_candidates();
        let mut last_err: Option<ProxyError> = None;

        for addr in candidates {
            let password = self.common.password.as_deref();
            let mut conn = match BackendConn::connect_and_init(
                &addr,
                0,
                password,
                RespVersion::Resp2,
                connect_timeout,
                io_timeout,
                keepalive_secs,
                false,
                None,
            )
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };

            let cmd = [Bytes::from_static(b"CLUSTER"), Bytes::from_static(b"NODES")];
            let reply = match conn.send_request(&cmd, io_timeout).await {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            if reply.is_error() {
                last_err = Some(ProxyError::Protocol(format!(
                    "节点 {} CLUSTER NODES 返回错误: {:?}",
                    addr,
                    reply.as_str().unwrap_or("")
                )));
                continue;
            }
            let Some(text) = reply.as_str() else {
                continue;
            };

            let (seed_host, _) = split_host_port(&addr);
            let parsed = parse_cluster_nodes(text, Some(seed_host));
            if parsed.iter().any(|n| n.is_master && !n.is_unusable) {
                self.apply_parsed_topology(&parsed);
                if self
                    .initial_discovery_logged
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    let topo = self.topology.load();
                    let shard_count = topo.shards.len();
                    let node_count = topo.servers.len();
                    let covered_slots = topo
                        .slots
                        .iter()
                        .filter(|&&s| s != UNASSIGNED_SLOT)
                        .count();
                    let msg = format!(
                        "已从种子节点 {} 获取 CLUSTER NODES 拓扑 | 分片数: {} | 节点数: {} | 槽位覆盖: {}/{}",
                        addr, shard_count, node_count, covered_slots, CLUSTER_SLOTS
                    );
                    if covered_slots < CLUSTER_SLOTS as usize {
                        self.logger.log_cluster_warn(
                            &msg,
                            "集群槽位未完全覆盖 16384，请检查 Redis Cluster 各主节点槽位分配状态",
                        );
                    } else {
                        self.logger.log_cluster_status(&msg);
                    }
                }
                return Ok(());
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ProxyError::NoServerAvailable("无法从集群节点获取 CLUSTER NODES 拓扑".to_string())
        }))
    }

    fn collect_query_candidates(&self) -> Vec<String> {
        let topo = self.topology.load();
        let mut healthy = Vec::new();
        let mut fallback = Vec::new();
        let mut seen = HashSet::new();

        for node in &topo.servers {
            if seen.insert(node.addr.clone()) {
                if node.is_failed() {
                    fallback.push(node.addr.clone());
                } else {
                    healthy.push(node.addr.clone());
                }
            }
        }
        for seed in &self.seed_addrs {
            if seen.insert(seed.clone()) {
                let is_failed = self
                    .node_registry
                    .get(seed)
                    .is_some_and(|n| n.is_failed());
                if is_failed {
                    fallback.push(seed.clone());
                } else {
                    healthy.push(seed.clone());
                }
            }
        }
        healthy.extend(fallback);
        healthy
    }

    /// Applies parsed `CLUSTER NODES` records into the live `ArcSwap<ClusterTopology>` snapshot.
    pub fn apply_parsed_topology(&self, records: &[ParsedClusterNode]) {
        let _write_guard = self.topo_write_lock.lock();

        let mut master_recs: Vec<&ParsedClusterNode> = records
            .iter()
            .filter(|r| r.is_master && !r.is_unusable && !r.addr.is_empty())
            .collect();

        if master_recs.is_empty() {
            return;
        }

        // Deterministic shard ordering: lowest owned slot first, then canonical addr.
        master_recs.sort_by(|a, b| {
            let a_min = a.slot_ranges.iter().map(|(s, _)| *s).min().unwrap_or(u16::MAX);
            let b_min = b.slot_ranges.iter().map(|(s, _)| *s).min().unwrap_or(u16::MAX);
            a_min.cmp(&b_min).then_with(|| a.addr.cmp(&b.addr))
        });

        let mut slots = vec![UNASSIGNED_SLOT; CLUSTER_SLOTS as usize].into_boxed_slice();
        let mut shards = Vec::with_capacity(master_recs.len());
        let mut masters = Vec::with_capacity(master_recs.len());
        let mut master_id_to_shard = HashMap::with_capacity(master_recs.len());

        for (shard_idx, mrec) in master_recs.iter().enumerate() {
            let master_node = self.get_or_create_node(&mrec.addr, ServerRole::Master);
            master_node.set_role(ServerRole::Master);
            master_id_to_shard.insert(mrec.id.as_str(), shard_idx);

            for &(start, end) in &mrec.slot_ranges {
                for slot in start..=end {
                    let idx = slot as usize;
                    if slots[idx] == UNASSIGNED_SLOT || !mrec.is_failed {
                        slots[idx] = shard_idx as u16;
                    }
                }
            }

            masters.push(Arc::clone(&master_node));
            shards.push(ClusterShard {
                shard_index: shard_idx,
                master: Arc::clone(&master_node),
                slaves: Vec::new(),
                all_nodes: vec![master_node],
            });
        }

        for rec in records {
            if !rec.is_slave || rec.is_unusable || rec.is_failed || !rec.link_connected {
                continue;
            }
            let Some(master_id) = rec.master_id.as_deref() else {
                continue;
            };
            let Some(&shard_idx) = master_id_to_shard.get(master_id) else {
                continue;
            };

            let role = if self.static_addrs.contains(&rec.addr) {
                ServerRole::StaticSlave
            } else {
                ServerRole::DynamicSlave
            };
            let slave_node = self.get_or_create_node(&rec.addr, role);
            slave_node.set_role(role);

            let shard = &mut shards[shard_idx];
            if !shard.all_nodes.iter().any(|n| n.addr == slave_node.addr) {
                shard.slaves.push(Arc::clone(&slave_node));
                shard.all_nodes.push(slave_node);
            }
        }

        let mut servers = Vec::new();
        let mut seen = HashSet::new();
        for shard in &shards {
            for node in &shard.all_nodes {
                if seen.insert(node.addr.clone()) {
                    servers.push(Arc::clone(node));
                }
            }
        }

        self.topology.store(Arc::new(ClusterTopology {
            slots,
            shards,
            masters,
            servers,
        }));
    }

    fn route_in_shard(
        &self,
        shard: &ClusterShard,
        is_read: bool,
        slot: Option<u16>,
    ) -> Result<RouteTarget, ProxyError> {
        if is_read {
            let node = self
                .dc_router
                .select_read_node(&shard.all_nodes, self.read_priorities)
                .ok_or_else(|| {
                    ProxyError::NoServerAvailable(format!(
                        "集群分片 {} (主节点 {}) 无可用读节点",
                        shard.shard_index, shard.master.addr
                    ))
                })?;
            let is_cluster_slave = node.role().is_slave();
            Ok(RouteTarget {
                node,
                is_cluster_slave,
                group_index: shard.shard_index,
                slot,
            })
        } else {
            if shard.master.is_failed() {
                return Err(ProxyError::NoServerAvailable(format!(
                    "集群分片 {} 主节点 {} 当前处于故障熔断状态",
                    shard.shard_index, shard.master.addr
                )));
            }
            Ok(RouteTarget {
                node: Arc::clone(&shard.master),
                is_cluster_slave: false,
                group_index: shard.shard_index,
                slot,
            })
        }
    }
}

#[async_trait]
impl ServerPool for ClusterServerPool {
    fn pool_type(&self) -> PoolType {
        PoolType::Cluster
    }

    fn db_num(&self) -> usize {
        1
    }

    fn supports_transaction(&self) -> bool {
        false
    }

    fn group_count(&self) -> usize {
        self.topology.load().shards.len()
    }

    fn select_node(&self, key: Option<&[u8]>, is_read: bool) -> Result<RouteTarget, ProxyError> {
        let topo = self.topology.load();
        if topo.shards.is_empty() {
            return Err(ProxyError::NoServerAvailable(
                "集群拓扑尚未就绪，无可用分片".to_string(),
            ));
        }

        match key {
            Some(k) => {
                let slot = key_slot(k);
                let shard_idx = topo.slots[slot as usize];
                if shard_idx == UNASSIGNED_SLOT {
                    return Err(ProxyError::NoServerAvailable(format!(
                        "集群槽位 {} 当前未分配主节点",
                        slot
                    )));
                }
                let shard = topo.shards.get(shard_idx as usize).ok_or_else(|| {
                    ProxyError::NoServerAvailable(format!(
                        "集群槽位 {} 分片索引无效",
                        slot
                    ))
                })?;
                self.route_in_shard(shard, is_read, Some(slot))
            }
            None => {
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % topo.shards.len();
                let shard = &topo.shards[idx];
                self.route_in_shard(shard, is_read, None)
            }
        }
    }

    fn select_master_for_key(&self, key: Option<&[u8]>) -> Result<RouteTarget, ProxyError> {
        self.select_node(key, false)
    }

    fn group_index_for_key(&self, key: &[u8]) -> usize {
        let slot = key_slot(key);
        let topo = self.topology.load();
        let shard_idx = topo.slots[slot as usize];
        if shard_idx == UNASSIGNED_SLOT {
            0
        } else {
            shard_idx as usize
        }
    }

    fn select_node_for_group(
        &self,
        group_idx: usize,
        is_read: bool,
    ) -> Result<RouteTarget, ProxyError> {
        let topo = self.topology.load();
        let shard = topo.shards.get(group_idx).ok_or_else(|| {
            ProxyError::NoServerAvailable(format!(
                "集群分片索引 {} 超出范围 (共 {} 个分片)",
                group_idx,
                topo.shards.len()
            ))
        })?;
        self.route_in_shard(shard, is_read, None)
    }

    fn all_masters(&self) -> Vec<Arc<ServerNodePool>> {
        self.topology.load().masters.clone()
    }

    fn all_servers(&self) -> Vec<Arc<ServerNodePool>> {
        let servers = self.topology.load().servers.clone();
        if !servers.is_empty() {
            return servers;
        }
        self.node_registry
            .iter()
            .map(|e| Arc::clone(e.value()))
            .collect()
    }

    fn node_by_addr(&self, addr: &str) -> Option<Arc<ServerNodePool>> {
        let norm = normalize_addr(addr);
        self.node_registry.get(&norm).map(|v| Arc::clone(v.value()))
    }

    fn on_cluster_redirect(&self, kind: &str, slot: u16, target_addr: &str) {
        let norm_target = normalize_addr(target_addr);
        if norm_target.is_empty() {
            return;
        }

        let from_addr = {
            let topo = self.topology.load();
            topo.slots
                .get(slot as usize)
                .copied()
                .filter(|&idx| idx != UNASSIGNED_SLOT)
                .and_then(|idx| topo.shards.get(idx as usize))
                .map(|s| s.master.addr.clone())
                .unwrap_or_else(|| "unassigned".to_string())
        };

        self.logger
            .log_cluster_redirect(slot, &from_addr, &norm_target, kind);
        self.metrics.inc_cluster_redirects();

        if kind.eq_ignore_ascii_case("MOVED") && (slot as usize) < CLUSTER_SLOTS as usize {
            let target_node = self.get_or_create_node(&norm_target, ServerRole::Master);
            target_node.set_role(ServerRole::Master);

            {
                let _write_guard = self.topo_write_lock.lock();
                let current = self.topology.load();
                let mut next = (**current).clone();

                let target_shard_idx = if let Some(existing_idx) = next
                    .shards
                    .iter()
                    .position(|s| s.master.addr == norm_target)
                {
                    existing_idx
                } else {
                    // Demote from any previous slave list if promoted via MOVED before refresh
                    for shard in &mut next.shards {
                        shard.slaves.retain(|n| n.addr != norm_target);
                        shard.all_nodes.retain(|n| n.addr != norm_target);
                    }
                    let new_idx = next.shards.len();
                    next.shards.push(ClusterShard {
                        shard_index: new_idx,
                        master: Arc::clone(&target_node),
                        slaves: Vec::new(),
                        all_nodes: vec![Arc::clone(&target_node)],
                    });
                    if !next.masters.iter().any(|m| m.addr == norm_target) {
                        next.masters.push(Arc::clone(&target_node));
                    }
                    if !next.servers.iter().any(|s| s.addr == norm_target) {
                        next.servers.push(Arc::clone(&target_node));
                    }
                    new_idx
                };

                if target_shard_idx < u16::MAX as usize {
                    next.slots[slot as usize] = target_shard_idx as u16;
                }
                self.topology.store(Arc::new(next));
            }

            self.refresh_notify.notify_one();
        } else if kind.eq_ignore_ascii_case("ASK") {
            let existed = self.node_registry.contains_key(&norm_target);
            let _ = self.get_or_create_node(&norm_target, ServerRole::Master);
            if !existed {
                self.refresh_notify.notify_one();
            }
        }
    }

    fn on_readonly_error(&self, _addr: &str) {
        self.refresh_notify.notify_one();
    }

    fn backend_server_info(&self) -> Option<BackendServerInfo> {
        super::pick_backend_server_info(&self.all_masters(), &self.all_servers())
    }

    fn spawn_background_tasks(self: Arc<Self>) -> Vec<JoinHandle<()>> {
        let refresh_interval = if self.common.refresh_interval.is_zero() {
            Duration::from_secs(1)
        } else {
            self.common.refresh_interval
        };

        let pool_refresh = Arc::clone(&self);
        let refresh_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(refresh_interval) => {}
                    _ = pool_refresh.refresh_notify.notified() => {}
                }
                let _ = pool_refresh.refresh_topology().await;
            }
        });

        let probe_interval = self.common.server_retry_timeout.max(Duration::from_millis(100));
        let pool_recovery = self;
        let recovery_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(probe_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                interval.tick().await;
                let mut any_recovered = false;
                let mut seen = HashSet::new();
                let mut nodes_to_probe = pool_recovery.all_servers();
                for node in &nodes_to_probe {
                    seen.insert(node.addr.clone());
                }
                let registry_snapshot: Vec<Arc<ServerNodePool>> = pool_recovery
                    .node_registry
                    .iter()
                    .map(|e| Arc::clone(e.value()))
                    .collect();
                for node in registry_snapshot {
                    if seen.insert(node.addr.clone()) {
                        nodes_to_probe.push(node);
                    }
                }

                for node in nodes_to_probe {
                    if node.is_failed() {
                        if node.probe_recovery_db0(&pool_recovery.logger).await {
                            any_recovered = true;
                        }
                    } else if node.is_startup_unhealthy() {
                        node.warm_server_info().await;
                        if !node.is_startup_unhealthy() {
                            node.log_startup_connectivity(&pool_recovery.logger);
                            any_recovered = true;
                        }
                    }
                }
                if any_recovered {
                    pool_recovery.refresh_notify.notify_one();
                }
            }
        });

        vec![refresh_handle, recovery_handle]
    }
}

/// Parses Redis `CLUSTER NODES` text into structured node entries.
///
/// Handles IPv4 (`127.0.0.1:7000@17000`), bracketed/unbracketed IPv6 (`[::1]:7000@17000`,
/// `::1:7000@17000`), Redis 7 `,hostname` suffixes, `:port@cport,hostname`, single/range slots,
/// and skips migrating/importing slot annotations (`[slot->-node]` / `[slot-<-node]`).
pub fn parse_cluster_nodes(text: &str, seed_host: Option<&str>) -> Vec<ParsedClusterNode> {
    let mut nodes = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }

        let id = fields[0].to_string();
        let flags_field = fields[2];
        let master_field = fields[3];
        let link_state = fields[7];

        let mut is_myself = false;
        let mut is_master = false;
        let mut is_slave = false;
        let mut is_failed = false;
        let mut is_unusable = false;

        for flag in flags_field.split(',') {
            match flag.trim() {
                "myself" => is_myself = true,
                "master" => is_master = true,
                "slave" | "replica" => is_slave = true,
                "fail" | "fail?" | "pfail" => is_failed = true,
                "handshake" | "noaddr" => is_unusable = true,
                _ => {}
            }
        }

        let Some(addr) = parse_cluster_node_endpoint(fields[1], seed_host, is_myself) else {
            continue;
        };

        let link_connected = link_state.eq_ignore_ascii_case("connected");
        let master_id = if master_field != "-" && !master_field.is_empty() {
            Some(master_field.to_string())
        } else {
            None
        };

        let mut slot_ranges = Vec::new();
        for tok in &fields[8..] {
            if tok.starts_with('[') {
                // Skip migrating `[slot->-node]` and importing `[slot-<-node]` markers.
                continue;
            }
            if let Some((s_str, e_str)) = tok.split_once('-') {
                if let (Ok(start), Ok(end)) = (s_str.parse::<u16>(), e_str.parse::<u16>()) {
                    if start <= end && end < CLUSTER_SLOTS {
                        slot_ranges.push((start, end));
                    }
                }
            } else if let Ok(slot) = tok.parse::<u16>() {
                if slot < CLUSTER_SLOTS {
                    slot_ranges.push((slot, slot));
                }
            }
        }

        nodes.push(ParsedClusterNode {
            id,
            addr,
            is_myself,
            is_master,
            is_slave,
            is_failed,
            is_unusable,
            link_connected,
            master_id,
            slot_ranges,
        });
    }

    nodes
}

fn parse_cluster_node_endpoint(
    raw: &str,
    seed_host: Option<&str>,
    is_myself: bool,
) -> Option<String> {
    let (addr_part, hostname_opt) = match raw.split_once(',') {
        Some((a, h)) => (a.trim(), Some(h.trim())),
        None => (raw.trim(), None),
    };
    let host_port = addr_part
        .split_once('@')
        .map(|(hp, _)| hp)
        .unwrap_or(addr_part)
        .trim();

    if host_port.is_empty() {
        return None;
    }

    if !host_port.starts_with("::") {
        if let Some(port) = host_port.strip_prefix(':') {
            if port.is_empty() || port.parse::<u16>().is_err() {
                return None;
            }
            if let Some(host) = hostname_opt.filter(|h| !h.is_empty()) {
                return Some(format_host_port(host, port));
            }
            if is_myself {
                if let Some(sh) = seed_host.filter(|s| !s.is_empty()) {
                    return Some(format_host_port(sh, port));
                }
            }
            return None;
        }
    }

    let normalized = normalize_addr(host_port);
    let (_, port_opt) = split_host_port(&normalized);
    port_opt.and_then(|p| p.parse::<u16>().ok())?;
    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::ServerNodeConf;

    #[test]
    fn parse_cluster_nodes_handles_all_formats_ipv6_hostnames_and_migrations() {
        let output = "\
m1 127.0.0.1:7000@17000 myself,master - 0 1700000000000 1 connected 0-5460 [100->-m2]\n\
m2 [::1]:7001@17001,redis-m2.internal master - 0 1700000000001 2 connected 5461-10922 12345 [100-<-m1]\n\
m3 ::1:7002@17002 master - 0 1700000000002 3 connected 10923-16383\n\
s1 :7003@17003,slave-1.internal slave m1 0 1700000000000 1 connected\n\
s2 127.0.0.1:7004@17004 slave,fail m2 0 1700000000000 2 disconnected\n\
s3 :7005@17005 slave,noaddr m3 0 0 0 disconnected\n\
m4 10.0.0.4:7006 master - 0 0 4 connected 12345\n";

        let parsed = parse_cluster_nodes(output, Some("127.0.0.1"));
        assert_eq!(parsed.len(), 6);

        assert_eq!(parsed[0].addr, "127.0.0.1:7000");
        assert!(parsed[0].is_myself);
        assert!(parsed[0].is_master);
        assert_eq!(parsed[0].slot_ranges, vec![(0, 5460)]);

        assert_eq!(parsed[1].addr, "[::1]:7001");
        assert_eq!(parsed[1].slot_ranges, vec![(5461, 10922), (12345, 12345)]);

        assert_eq!(parsed[2].addr, "[::1]:7002");
        assert_eq!(parsed[2].slot_ranges, vec![(10923, 16383)]);

        assert_eq!(parsed[3].addr, "slave-1.internal:7003");
        assert!(parsed[3].is_slave);
        assert!(!parsed[3].is_failed);
        assert_eq!(parsed[3].master_id.as_deref(), Some("m1"));

        assert_eq!(parsed[4].addr, "127.0.0.1:7004");
        assert!(parsed[4].is_failed);
        assert!(!parsed[4].link_connected);

        assert_eq!(parsed[5].addr, "10.0.0.4:7006");
        assert!(parsed[5].is_master);
    }

    #[test]
    fn cluster_pool_slot_routing_moved_redirect_and_slave_reads() {
        let conf = ClusterPoolConf {
            common: CommonPoolConf {
                databases: 1,
                master_read_priority: 10,
                static_slave_read_priority: 0,
                dynamic_slave_read_priority: 50,
                ..CommonPoolConf::default()
            },
            servers: vec![ServerNodeConf {
                password: None,
                addr: "127.0.0.1:7000".to_string(),
            }],
        };

        let (logger, log_buf) = OpsLogger::new_memory();
        let metrics = Arc::new(ProxyMetrics::default());
        let pool = ClusterServerPool::from_config(
            &conf,
            Arc::new(DataCenterRouter::default()),
            Arc::new(logger),
            Arc::clone(&metrics),
        )
        .unwrap();

        let cluster_nodes = "\
m1 127.0.0.1:7000@17000 myself,master - 0 0 1 connected 0-8191\n\
m2 127.0.0.1:7001@17001 master - 0 0 2 connected 8192-16383\n\
s1 127.0.0.1:7002@17002 slave m1 0 0 1 connected\n";
        let records = parse_cluster_nodes(cluster_nodes, None);
        pool.apply_parsed_topology(&records);

        assert_eq!(pool.pool_type(), PoolType::Cluster);
        assert_eq!(pool.db_num(), 1);
        assert!(!pool.supports_transaction());
        assert_eq!(pool.group_count(), 2);

        // `bar` has slot 5061 -> owned by m1 (7000), slave s1 (7002)
        let bar_slot = key_slot(b"bar");
        assert_eq!(bar_slot, 5061);
        let write_bar = pool.select_master_for_key(Some(b"bar")).unwrap();
        assert_eq!(write_bar.node.addr, "127.0.0.1:7000");
        assert!(!write_bar.is_cluster_slave);
        assert_eq!(write_bar.slot, Some(5061));

        let read_bar = pool.select_node(Some(b"bar"), true).unwrap();
        assert_eq!(read_bar.node.addr, "127.0.0.1:7002");
        assert!(read_bar.is_cluster_slave);
        assert_eq!(read_bar.slot, Some(5061));

        // Receive MOVED 5061 127.0.0.1:7003 (brand new node)
        pool.on_cluster_redirect("MOVED", 5061, "127.0.0.1:7003");
        assert_eq!(metrics.cluster_redirects_total.load(Ordering::Relaxed), 1);
        assert!(log_buf.lock().iter().any(|l| l.contains("[集群槽位]")));

        let after_moved = pool.select_master_for_key(Some(b"bar")).unwrap();
        assert_eq!(after_moved.node.addr, "127.0.0.1:7003");
        assert_eq!(pool.group_count(), 3);

        // Receive ASK 5061 127.0.0.1:7004 -> registers node without mutating permanent slot table
        pool.on_cluster_redirect("ASK", 5061, "127.0.0.1:7004");
        assert!(pool.node_by_addr("127.0.0.1:7004").is_some());
        assert_eq!(
            pool.select_master_for_key(Some(b"bar")).unwrap().node.addr,
            "127.0.0.1:7003"
        );
    }

    #[tokio::test]
    async fn cluster_refresh_topology_logs_initial_discovery_and_slot_coverage() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use crate::protocol::resp::RespCodec;
        use crate::protocol::resp::RespValue;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let seed_addr = listener.local_addr().unwrap();

        let srv_handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let codec = RespCodec::new();
            let mut buf = bytes::BytesMut::with_capacity(512);
            loop {
                let n = stream.read_buf(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                while let Some(frame) = codec.decode(&mut buf).unwrap() {
                    let args = frame.extract_command_args().unwrap();
                    let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                    let mut out = bytes::BytesMut::new();
                    if cmd == "CLUSTER" {
                        let nodes_txt = format!(
                            "m1 {}@17000 myself,master - 0 0 1 connected 0-8191\nm2 127.0.0.1:7001@17001 master - 0 0 2 connected 8192-16383\n",
                            seed_addr
                        );
                        RespValue::bulk(nodes_txt).encode(RespVersion::Resp2, &mut out);
                    } else {
                        RespValue::ok().encode(RespVersion::Resp2, &mut out);
                    }
                    stream.write_all(&out).await.unwrap();
                }
            }
        });

        let conf = ClusterPoolConf {
            common: CommonPoolConf {
                databases: 1,
                server_timeout: Duration::from_secs(2),
                ..CommonPoolConf::default()
            },
            servers: vec![ServerNodeConf {
                password: None,
                addr: seed_addr.to_string(),
            }],
        };

        let (logger, log_buf) = OpsLogger::new_memory();
        let pool = ClusterServerPool::from_config(
            &conf,
            Arc::new(DataCenterRouter::default()),
            Arc::new(logger),
            Arc::new(ProxyMetrics::default()),
        )
        .unwrap();

        pool.refresh_topology().await.unwrap();
        let logs = log_buf.lock();
        assert!(logs.iter().any(|l| {
            l.contains("[NOTICE] [集群]") && l.contains("分片数: 2") && l.contains("槽位覆盖: 16384/16384")
        }));

        srv_handle.abort();
    }
}
