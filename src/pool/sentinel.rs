use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use futures::future::join_all;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::config::model::StandalonePoolConf;
use crate::error::ProxyError;
use crate::observability::logger::OpsLogger;
use crate::observability::metrics::ProxyMetrics;
use crate::protocol::resp::{RespValue, RespVersion};

use super::connection::{BackendConn, BackendServerInfo, ConnState, ServerNodePool};
use super::dc::DataCenterRouter;
use super::node::{format_host_port, normalize_addr, ReadPriorities, ServerRole};
use super::standalone::{GroupTopology, ShardDistributor, ShardGroup};
use super::{PoolType, RouteTarget, ServerPool};

const DEFAULT_SENTINEL_IO_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_SENTINEL_HEARTBEAT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
struct SentinelEndpoint {
    addr: String,
    password: Option<String>,
}

/// Parsed replica metadata from `SENTINEL replicas` or `SENTINEL slaves`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentinelReplicaInfo {
    pub addr: String,
    pub is_down: bool,
}

/// Coordinates Sentinel discovery, Pub/Sub event listening, periodic polling,
/// and independent DB 0 node recovery across one or more replication groups.
pub struct SentinelCoordinator {
    sentinels: parking_lot::RwLock<Vec<SentinelEndpoint>>,
    default_sentinel_password: Option<String>,
    common: crate::config::model::CommonPoolConf,
    dc_router: Arc<DataCenterRouter>,
    groups: Vec<Arc<ShardGroup>>,
    node_registry: Arc<DashMap<String, Arc<ServerNodePool>>>,
    logger: Arc<OpsLogger>,
    metrics: Arc<ProxyMetrics>,
    refresh_notify: Arc<Notify>,
    refresh_lock: tokio::sync::Mutex<()>,
    topo_write_lock: parking_lot::Mutex<()>,
    confirmed_masters: parking_lot::Mutex<Vec<Option<String>>>,
    initial_discovery_logged: AtomicBool,
    warned_sentinels: parking_lot::Mutex<HashSet<String>>,
}

impl SentinelCoordinator {
    /// Creates a new `SentinelCoordinator` sharing the pool's `ShardGroup`s and `node_registry`.
    pub fn new(
        conf: &StandalonePoolConf,
        dc_router: Arc<DataCenterRouter>,
        groups: Vec<Arc<ShardGroup>>,
        node_registry: Arc<DashMap<String, Arc<ServerNodePool>>>,
        logger: Arc<OpsLogger>,
        metrics: Arc<ProxyMetrics>,
    ) -> Self {
        let mut sentinels = Vec::with_capacity(conf.sentinels.len());
        let mut seen = HashSet::new();
        for s in &conf.sentinels {
            let addr = normalize_addr(&s.addr);
            if seen.insert(addr.clone()) {
                sentinels.push(SentinelEndpoint {
                    addr,
                    password: s.password.clone().or_else(|| conf.sentinel_password.clone()),
                });
            }
        }

        let group_count = groups.len();
        Self {
            sentinels: parking_lot::RwLock::new(sentinels),
            default_sentinel_password: conf.sentinel_password.clone(),
            common: conf.common.clone(),
            dc_router,
            groups,
            node_registry,
            logger,
            metrics,
            refresh_notify: Arc::new(Notify::new()),
            refresh_lock: tokio::sync::Mutex::new(()),
            topo_write_lock: parking_lot::Mutex::new(()),
            confirmed_masters: parking_lot::Mutex::new(vec![None; group_count]),
            initial_discovery_logged: AtomicBool::new(false),
            warned_sentinels: parking_lot::Mutex::new(HashSet::new()),
        }
    }

    /// Triggers an immediate asynchronous topology refresh on the background refresher task.
    pub fn notify_refresh(&self) {
        self.refresh_notify.notify_one();
    }

    fn sentinel_timeouts(&self) -> (Duration, Duration) {
        let io = if self.common.server_timeout.is_zero() {
            DEFAULT_SENTINEL_IO_TIMEOUT
        } else {
            self.common.server_timeout
        };
        let connect = io.min(DEFAULT_SENTINEL_IO_TIMEOUT);
        (connect, io)
    }

    fn get_or_create_node(
        &self,
        group_name: &str,
        addr: &str,
        role: ServerRole,
    ) -> Arc<ServerNodePool> {
        let norm = normalize_addr(addr);
        if let Some(existing) = self.node_registry.get(&norm) {
            return Arc::clone(existing.value());
        }
        let dc = self.dc_router.resolve_dc(&norm);
        let node = ServerNodePool::from_common(
            norm.clone(),
            group_name.to_string(),
            dc,
            None,
            role,
            &self.common,
            Arc::clone(&self.metrics),
        );
        Arc::clone(&*self.node_registry.entry(norm).or_insert_with(|| node))
    }

    /// Refreshes all configured groups by querying available Sentinels sequentially.
    pub async fn refresh_all_groups(&self) -> Result<(), ProxyError> {
        let _refresh_guard = self.refresh_lock.lock().await;
        let sentinel_list = self.sentinels.read().clone();
        if sentinel_list.is_empty() {
            return Err(ProxyError::NoServerAvailable(
                "未配置 Sentinel 节点地址".to_string(),
            ));
        }

        let (connect_timeout, io_timeout) = self.sentinel_timeouts();
        let keepalive_secs = if self.common.keep_alive.is_zero() {
            0
        } else {
            self.common.keep_alive.as_secs().max(1)
        };

        let mut pending_indices: Vec<usize> = (0..self.groups.len()).collect();
        let mut last_err: Option<ProxyError> = None;
        let mut queried_sentinels: Vec<String> = Vec::new();
        let mut group_summaries: Vec<String> = Vec::new();
        let mut newly_discovered: Vec<String> = Vec::new();

        for ep in &sentinel_list {
            if pending_indices.is_empty() {
                break;
            }
            let mut conn = match BackendConn::connect_and_init(
                &ep.addr,
                0,
                ep.password.as_deref(),
                RespVersion::Resp2,
                connect_timeout,
                io_timeout,
                keepalive_secs,
                false,
                None,
            )
            .await
            {
                Ok(c) => {
                    self.warned_sentinels.lock().remove(&ep.addr);
                    c
                }
                Err(e) => {
                    if self.warned_sentinels.lock().insert(ep.addr.clone()) {
                        self.logger.log_sentinel_warn(
                            &format!("连接哨兵 {} 获取拓扑失败: {}，将尝试下一哨兵节点", ep.addr, e),
                            "请检查哨兵节点存活状态、端口放通及 SentinelPassword 配置",
                        );
                    }
                    last_err = Some(e);
                    continue;
                }
            };

            let mut still_pending = Vec::new();
            let mut connected_used = false;
            for group_idx in pending_indices {
                let group_name = self.groups[group_idx].name.clone();
                match self
                    .query_group_on_sentinel(&mut conn, &group_name, io_timeout)
                    .await
                {
                    Ok(Some((master_addr, replicas, peer_sentinels))) => {
                        connected_used = true;
                        let added = self.merge_peer_sentinels(peer_sentinels);
                        newly_discovered.extend(added);
                        let norm_master = normalize_addr(&master_addr);
                        let active_reps = replicas
                            .iter()
                            .filter(|r| !r.is_down && r.addr != norm_master)
                            .count();
                        group_summaries.push(format!(
                            "分组 '{}': 主={}, 在线从={}",
                            group_name, norm_master, active_reps
                        ));
                        self.apply_group_topology(group_idx, &master_addr, replicas);
                    }
                    Ok(None) => {
                        still_pending.push(group_idx);
                    }
                    Err(e) => {
                        last_err = Some(e);
                        still_pending.push(group_idx);
                    }
                }
            }
            if connected_used {
                queried_sentinels.push(ep.addr.clone());
            }
            pending_indices = still_pending;
        }

        if !queried_sentinels.is_empty()
            && self
                .initial_discovery_logged
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let all_sentinels: Vec<String> = self
                .sentinels
                .read()
                .iter()
                .map(|s| s.addr.clone())
                .collect();
            let discovered_extra = if newly_discovered.is_empty() {
                String::new()
            } else {
                format!(" | 新发现同伴哨兵: {}", newly_discovered.join(", "))
            };
            let msg = format!(
                "已连接哨兵 {} 获取初始拓扑 ({}) | 哨兵节点({}台): {}{}",
                queried_sentinels.join(", "),
                group_summaries.join("; "),
                all_sentinels.len(),
                all_sentinels.join(", "),
                discovered_extra
            );
            self.logger.log_sentinel_status(&msg);
        }

        if pending_indices.is_empty() {
            Ok(())
        } else {
            Err(last_err.unwrap_or_else(|| {
                ProxyError::NoServerAvailable("无法从 Sentinel 获取主从拓扑".to_string())
            }))
        }
    }

    async fn query_group_on_sentinel(
        &self,
        conn: &mut BackendConn,
        group_name: &str,
        io_timeout: Duration,
    ) -> Result<Option<(String, Vec<SentinelReplicaInfo>, Vec<String>)>, ProxyError> {
        let master_args = [
            Bytes::from_static(b"SENTINEL"),
            Bytes::from_static(b"get-master-addr-by-name"),
            Bytes::copy_from_slice(group_name.as_bytes()),
        ];
        let master_reply = conn.send_request(&master_args, io_timeout).await?;
        let Some(master_addr) = parse_master_addr_reply(&master_reply)? else {
            return Ok(None);
        };

        let replicas_args = [
            Bytes::from_static(b"SENTINEL"),
            Bytes::from_static(b"replicas"),
            Bytes::copy_from_slice(group_name.as_bytes()),
        ];
        let rep_reply = conn.send_request(&replicas_args, io_timeout).await?;
        let rep_reply = if is_unknown_subcommand_error(&rep_reply) {
            let legacy_args = [
                Bytes::from_static(b"SENTINEL"),
                Bytes::from_static(b"slaves"),
                Bytes::copy_from_slice(group_name.as_bytes()),
            ];
            conn.send_request(&legacy_args, io_timeout).await?
        } else {
            rep_reply
        };
        let replicas = parse_sentinel_replicas_reply(&rep_reply)?;

        let sentinels_args = [
            Bytes::from_static(b"SENTINEL"),
            Bytes::from_static(b"sentinels"),
            Bytes::copy_from_slice(group_name.as_bytes()),
        ];
        let peer_sentinels = match conn.send_request(&sentinels_args, io_timeout).await {
            Ok(reply) if !reply.is_error() => parse_sentinel_peers_reply(&reply),
            _ => Vec::new(),
        };

        Ok(Some((master_addr, replicas, peer_sentinels)))
    }

    fn merge_peer_sentinels(&self, peer_addrs: Vec<String>) -> Vec<String> {
        let mut added = Vec::new();
        if peer_addrs.is_empty() {
            return added;
        }
        let mut guard = self.sentinels.write();
        for addr in peer_addrs {
            let norm = normalize_addr(&addr);
            if !norm.is_empty() && !guard.iter().any(|s| s.addr == norm) {
                guard.push(SentinelEndpoint {
                    addr: norm.clone(),
                    password: self.default_sentinel_password.clone(),
                });
                added.push(norm);
            }
        }
        added
    }

    fn apply_group_topology(
        &self,
        group_idx: usize,
        master_addr: &str,
        replicas: Vec<SentinelReplicaInfo>,
    ) {
        let _write_guard = self.topo_write_lock.lock();
        let group = &self.groups[group_idx];

        let norm_master = normalize_addr(master_addr);
        {
            let mut confirmed = self.confirmed_masters.lock();
            if let Some(slot) = confirmed.get_mut(group_idx) {
                if let Some(ref old) = *slot {
                    if old != &norm_master {
                        self.logger
                            .log_sentinel_switch(&group.name, old, &norm_master);
                        self.metrics.inc_sentinel_failovers();
                    }
                }
                *slot = Some(norm_master.clone());
            }
        }

        let master_node = self.get_or_create_node(&group.name, &norm_master, ServerRole::Master);
        master_node.set_role(ServerRole::Master);

        let mut slaves = Vec::with_capacity(replicas.len());
        let mut all = Vec::with_capacity(1 + replicas.len());
        all.push(Arc::clone(&master_node));

        for rep in replicas {
            if rep.is_down || rep.addr == norm_master {
                continue;
            }
            let role = if group.static_addrs.contains(&rep.addr) {
                ServerRole::StaticSlave
            } else {
                ServerRole::DynamicSlave
            };
            let rep_node = self.get_or_create_node(&group.name, &rep.addr, role);
            rep_node.set_role(role);
            if !all.iter().any(|n| n.addr == rep_node.addr) {
                slaves.push(Arc::clone(&rep_node));
                all.push(rep_node);
            }
        }

        group.topology.store(Arc::new(GroupTopology {
            master: Some(master_node),
            slaves,
            all,
        }));
    }

    /// Collects all unique servers currently active across all managed groups.
    pub fn all_servers(&self) -> Vec<Arc<ServerNodePool>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for group in &self.groups {
            for node in &group.topology.load().all {
                if seen.insert(node.addr.clone()) {
                    out.push(Arc::clone(node));
                }
            }
        }
        if out.is_empty() {
            for entry in self.node_registry.iter() {
                if seen.insert(entry.key().clone()) {
                    out.push(Arc::clone(entry.value()));
                }
            }
        }
        out
    }

    /// Spawns the Sentinel Pub/Sub listener, periodic polling refresher, and DB 0 recovery loop.
    pub fn spawn_tasks(self: Arc<Self>) -> Vec<JoinHandle<()>> {
        let coord_pubsub = Arc::clone(&self);
        let pubsub_handle = tokio::spawn(async move {
            coord_pubsub.run_pubsub_loop().await;
        });

        let coord_poll = Arc::clone(&self);
        let poll_handle = tokio::spawn(async move {
            coord_poll.run_refresh_loop().await;
        });

        let coord_recovery = self;
        let recovery_handle = tokio::spawn(async move {
            coord_recovery.run_recovery_loop().await;
        });

        vec![pubsub_handle, poll_handle, recovery_handle]
    }

    async fn run_pubsub_loop(&self) {
        let mut cursor = 0usize;
        let subscribe_args = [
            Bytes::from_static(b"SUBSCRIBE"),
            Bytes::from_static(b"+switch-master"),
            Bytes::from_static(b"+sdown"),
            Bytes::from_static(b"-sdown"),
            Bytes::from_static(b"+odown"),
            Bytes::from_static(b"-odown"),
            Bytes::from_static(b"+slave"),
        ];

        loop {
            let list = self.sentinels.read().clone();
            if list.is_empty() {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            let ep = &list[cursor % list.len()];
            cursor = cursor.wrapping_add(1);

            let (connect_timeout, io_timeout) = self.sentinel_timeouts();
            let keepalive_secs = if self.common.keep_alive.is_zero() {
                0
            } else {
                self.common.keep_alive.as_secs().max(1)
            };

            let mut conn = match BackendConn::connect_and_init(
                &ep.addr,
                0,
                ep.password.as_deref(),
                RespVersion::Resp2,
                connect_timeout,
                io_timeout,
                keepalive_secs,
                false,
                None,
            )
            .await
            {
                Ok(c) => {
                    self.warned_sentinels.lock().remove(&ep.addr);
                    c
                }
                Err(e) => {
                    if self.warned_sentinels.lock().insert(ep.addr.clone()) {
                        self.logger.log_sentinel_warn(
                            &format!(
                                "哨兵 {} 订阅连接建立失败 ({})，正在切换下一个哨兵节点",
                                ep.addr, e
                            ),
                            "请检查哨兵节点存活状态、网络连通性及 SentinelPassword 配置",
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            };

            if let Err(e) = conn.send_raw_args(&subscribe_args, io_timeout).await {
                self.logger.log_sentinel_warn(
                    &format!(
                        "向哨兵 {} 发送事件订阅失败 ({})，正在切换下一个哨兵节点",
                        ep.addr, e
                    ),
                    "请检查哨兵节点连通性及 SentinelPassword 配置",
                );
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            self.logger.log_sentinel_status(&format!(
                "已订阅哨兵 {}，实时监听主从切换事件: +switch-master, +sdown, -sdown, +odown, -odown, +slave",
                ep.addr
            ));

            conn.set_state(ConnState::PubSub);
            let (mut reader, mut writer) = conn.into_split();
            let mut ping_interval = tokio::time::interval(DEFAULT_SENTINEL_HEARTBEAT);
            ping_interval.tick().await;

            let disconnect_reason: String;
            loop {
                tokio::select! {
                    _ = ping_interval.tick() => {
                        let ping = [Bytes::from_static(b"PING")];
                        if let Err(e) = writer.send_raw_args(&ping, io_timeout).await {
                            disconnect_reason = format!("心跳 PING 发送失败: {}", e);
                            break;
                        }
                    }
                    res = reader.read_next_frame(None) => {
                        match res {
                            Ok(Some(frame)) => {
                                if is_sentinel_pubsub_event(&frame) {
                                    self.notify_refresh();
                                }
                            }
                            Ok(None) => {
                                disconnect_reason = "哨兵主动关闭订阅连接 (EOF)".to_string();
                                break;
                            }
                            Err(e) => {
                                disconnect_reason = format!("读取订阅事件异常: {}", e);
                                break;
                            }
                        }
                    }
                }
            }

            self.logger.log_sentinel_warn(
                &format!(
                    "哨兵 {} 订阅连接已断开 ({})，正在切换下一个哨兵节点重连",
                    ep.addr, disconnect_reason
                ),
                "请检查该哨兵节点存活状态及网络稳定性",
            );

            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn run_refresh_loop(&self) {
        let interval_dur = if self.common.refresh_interval.is_zero() {
            Duration::from_secs(1)
        } else {
            self.common.refresh_interval
        };

        loop {
            tokio::select! {
                _ = tokio::time::sleep(interval_dur) => {}
                _ = self.refresh_notify.notified() => {}
            }
            let _ = self.refresh_all_groups().await;
        }
    }

    async fn run_recovery_loop(&self) {
        let probe_interval = self.common.server_retry_timeout.max(Duration::from_millis(100));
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
    }
}

/// Sentinel-backed backend pool supporting single or multi-group sharding,
/// real-time Pub/Sub failover tracking, and read-replica routing.
pub struct SentinelServerPool {
    db_num: usize,
    read_priorities: ReadPriorities,
    dc_router: Arc<DataCenterRouter>,
    distributor: ShardDistributor,
    groups: Vec<Arc<ShardGroup>>,
    node_registry: Arc<DashMap<String, Arc<ServerNodePool>>>,
    coordinator: Arc<SentinelCoordinator>,
}

impl SentinelServerPool {
    /// Builds a `SentinelServerPool` synchronously from validated configuration.
    pub fn from_config(
        conf: &StandalonePoolConf,
        dc_router: Arc<DataCenterRouter>,
        logger: Arc<OpsLogger>,
        metrics: Arc<ProxyMetrics>,
    ) -> Result<Self, ProxyError> {
        if conf.groups.is_empty() {
            return Err(ProxyError::Config(
                "SentinelServerPool 必须至少包含一个 Group".to_string(),
            ));
        }
        if conf.sentinels.is_empty() {
            return Err(ProxyError::Config(
                "SentinelServerPool 必须至少配置一个 Sentinel 节点".to_string(),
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

        let coordinator = Arc::new(SentinelCoordinator::new(
            conf,
            Arc::clone(&dc_router),
            groups.clone(),
            Arc::clone(&node_registry),
            logger,
            metrics,
        ));

        Ok(Self {
            db_num,
            read_priorities,
            dc_router,
            distributor,
            groups,
            node_registry,
            coordinator,
        })
    }

    /// Performs an initial Sentinel topology discovery and warms `INFO server` metadata.
    pub async fn init_topology(&self) {
        if let Err(err) = self.coordinator.refresh_all_groups().await {
            self.coordinator.logger.log_sentinel_warn(
                &format!(
                    "启动阶段首次从哨兵获取拓扑失败: {}，将回退使用静态配置并在后台持续重试",
                    err
                ),
                "请检查哨兵节点地址、端口连通性及 SentinelPassword 配置",
            );
        }
        let nodes = self.all_servers();
        let tasks = nodes.iter().map(|n| n.warm_server_info());
        join_all(tasks).await;
    }

    /// Exposes a reference to the underlying coordinator (useful in tests and diagnostics).
    pub fn coordinator(&self) -> &Arc<SentinelCoordinator> {
        &self.coordinator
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
                        "哨兵分组 '{}' 当前无可用读节点",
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
                ProxyError::NoServerAvailable(format!(
                    "哨兵分组 '{}' 尚未发现可用主节点",
                    group.name
                ))
            })?;
            if master.is_failed() {
                return Err(ProxyError::NoServerAvailable(format!(
                    "哨兵分组 '{}' 主节点 {} 当前处于故障熔断状态",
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
impl ServerPool for SentinelServerPool {
    fn pool_type(&self) -> PoolType {
        PoolType::Sentinel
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
        self.coordinator.all_servers()
    }

    fn node_by_addr(&self, addr: &str) -> Option<Arc<ServerNodePool>> {
        let norm = normalize_addr(addr);
        self.node_registry.get(&norm).map(|v| Arc::clone(v.value()))
    }

    fn on_cluster_redirect(&self, _kind: &str, _slot: u16, _target_addr: &str) {}

    fn on_readonly_error(&self, _addr: &str) {
        self.coordinator.notify_refresh();
    }

    fn backend_server_info(&self) -> Option<BackendServerInfo> {
        super::pick_backend_server_info(&self.all_masters(), &self.all_servers())
    }

    fn spawn_background_tasks(self: Arc<Self>) -> Vec<JoinHandle<()>> {
        Arc::clone(&self.coordinator).spawn_tasks()
    }
}

fn is_unknown_subcommand_error(reply: &RespValue) -> bool {
    match reply {
        RespValue::SimpleError(b) | RespValue::BlobError(b) => {
            let msg = String::from_utf8_lossy(b).to_ascii_lowercase();
            msg.contains("unknown") || msg.contains("subcommand") || msg.contains("syntax")
        }
        _ => false,
    }
}

fn parse_master_addr_reply(reply: &RespValue) -> Result<Option<String>, ProxyError> {
    match reply.clone().into_inner() {
        RespValue::Null | RespValue::NullArray => Ok(None),
        RespValue::SimpleError(e) | RespValue::BlobError(e) => Err(ProxyError::Protocol(format!(
            "SENTINEL get-master-addr-by-name 返回错误: {}",
            String::from_utf8_lossy(&e)
        ))),
        RespValue::Array(items) if items.len() >= 2 => {
            let Some(ip) = items[0].as_str() else {
                return Err(ProxyError::Protocol(
                    "SENTINEL get-master-addr-by-name IP 字段无效".to_string(),
                ));
            };
            let Some(port) = items[1].as_str() else {
                return Err(ProxyError::Protocol(
                    "SENTINEL get-master-addr-by-name port 字段无效".to_string(),
                ));
            };
            if ip.is_empty() || port.is_empty() {
                return Ok(None);
            }
            Ok(Some(format_host_port(ip, port)))
        }
        other => Err(ProxyError::Protocol(format!(
            "SENTINEL get-master-addr-by-name 返回非预期格式: {:?}",
            other
        ))),
    }
}

fn parse_sentinel_kv_entry(entry: &RespValue) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    match entry {
        RespValue::Array(items) => {
            for chunk in items.chunks_exact(2) {
                if let (Some(k), Some(v)) = (chunk[0].as_str(), chunk[1].as_str()) {
                    pairs.push((k.to_string(), v.to_string()));
                }
            }
        }
        RespValue::Map(map_pairs) => {
            for (k, v) in map_pairs {
                if let (Some(ks), Some(vs)) = (k.as_str(), v.as_str()) {
                    pairs.push((ks.to_string(), vs.to_string()));
                }
            }
        }
        RespValue::Attributed { value, .. } => return parse_sentinel_kv_entry(value),
        _ => {}
    }
    pairs
}

fn has_down_flag(flags: &str) -> bool {
    flags.split(',').any(|f| {
        let t = f.trim();
        t == "s_down" || t == "o_down" || t == "disconnected" || t == "fail"
    })
}

/// Parses `SENTINEL replicas` / `SENTINEL slaves` responses into replica endpoints and health flags.
pub fn parse_sentinel_replicas_reply(
    reply: &RespValue,
) -> Result<Vec<SentinelReplicaInfo>, ProxyError> {
    match reply.clone().into_inner() {
        RespValue::SimpleError(e) | RespValue::BlobError(e) => Err(ProxyError::Protocol(format!(
            "SENTINEL replicas/slaves 返回错误: {}",
            String::from_utf8_lossy(&e)
        ))),
        RespValue::Null | RespValue::NullArray => Ok(Vec::new()),
        RespValue::Array(entries) => {
            let mut out = Vec::with_capacity(entries.len());
            for entry in &entries {
                let kvs = parse_sentinel_kv_entry(entry);
                let mut ip = "";
                let mut port = "";
                let mut flags = "";
                for (k, v) in &kvs {
                    match k.as_str() {
                        "ip" => ip = v.as_str(),
                        "port" => port = v.as_str(),
                        "flags" => flags = v.as_str(),
                        _ => {}
                    }
                }
                if ip.is_empty() || port.is_empty() {
                    continue;
                }
                out.push(SentinelReplicaInfo {
                    addr: format_host_port(ip, port),
                    is_down: has_down_flag(flags),
                });
            }
            Ok(out)
        }
        other => Err(ProxyError::Protocol(format!(
            "SENTINEL replicas/slaves 返回非预期格式: {:?}",
            other
        ))),
    }
}

fn parse_sentinel_peers_reply(reply: &RespValue) -> Vec<String> {
    let RespValue::Array(entries) = reply else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let kvs = parse_sentinel_kv_entry(entry);
        let mut ip = "";
        let mut port = "";
        let mut flags = "";
        for (k, v) in &kvs {
            match k.as_str() {
                "ip" => ip = v.as_str(),
                "port" => port = v.as_str(),
                "flags" => flags = v.as_str(),
                _ => {}
            }
        }
        if !ip.is_empty() && !port.is_empty() && !has_down_flag(flags) {
            out.push(format_host_port(ip, port));
        }
    }
    out
}

fn is_sentinel_pubsub_event(frame: &RespValue) -> bool {
    let channel = match frame {
        RespValue::Array(items) => {
            if !items
                .first()
                .and_then(|v| v.as_str())
                .is_some_and(|kind| kind.eq_ignore_ascii_case("message"))
            {
                return false;
            }
            items.get(1).and_then(|v| v.as_str())
        }
        RespValue::Push { kind, items } => {
            if !kind.eq_ignore_ascii_case(b"message") {
                return false;
            }
            items.first().and_then(|v| v.as_str())
        }
        RespValue::Attributed { value, .. } => return is_sentinel_pubsub_event(value),
        _ => return false,
    };

    matches!(
        channel,
        Some("+switch-master" | "+sdown" | "-sdown" | "+odown" | "-odown" | "+slave")
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use bytes::BytesMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::config::model::{CommonPoolConf, ServerGroupConf, ServerNodeConf};
    use crate::protocol::resp::RespCodec;

    use super::*;

    #[test]
    fn parse_sentinel_replicas_handles_ipv6_and_down_flags() {
        let reply = RespValue::Array(vec![
            RespValue::Array(vec![
                RespValue::bulk("ip"),
                RespValue::bulk("::1"),
                RespValue::bulk("port"),
                RespValue::bulk("6380"),
                RespValue::bulk("flags"),
                RespValue::bulk("slave"),
            ]),
            RespValue::Array(vec![
                RespValue::bulk("ip"),
                RespValue::bulk("10.0.0.5"),
                RespValue::bulk("port"),
                RespValue::bulk("6381"),
                RespValue::bulk("flags"),
                RespValue::bulk("s_down,slave,disconnected"),
            ]),
        ]);

        let parsed = parse_sentinel_replicas_reply(&reply).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].addr, "[::1]:6380");
        assert!(!parsed[0].is_down);
        assert_eq!(parsed[1].addr, "10.0.0.5:6381");
        assert!(parsed[1].is_down);
    }

    #[tokio::test]
    async fn sentinel_refresh_fallback_to_slaves_and_failover_tracking() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sentinel_addr = listener.local_addr().unwrap();
        let switched = Arc::new(AtomicBool::new(false));
        let switched_srv = Arc::clone(&switched);

        let srv_handle = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let switched_conn = Arc::clone(&switched_srv);
                tokio::spawn(async move {
                    let codec = RespCodec::new();
                    let mut buf = BytesMut::with_capacity(512);
                    loop {
                        let n = stream.read_buf(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        while let Some(frame) = codec.decode(&mut buf).unwrap() {
                            let args = frame.extract_command_args().unwrap();
                            let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                            let sub = args
                                .get(1)
                                .map(|b| String::from_utf8_lossy(b).to_ascii_lowercase())
                                .unwrap_or_default();
                            let mut out = BytesMut::new();
                            if cmd == "AUTH" {
                                RespValue::ok().encode(RespVersion::Resp2, &mut out);
                            } else if cmd == "SENTINEL" && sub == "get-master-addr-by-name" {
                                let port = if switched_conn.load(Ordering::Acquire) {
                                    "6380"
                                } else {
                                    "6379"
                                };
                                RespValue::Array(vec![
                                    RespValue::bulk("127.0.0.1"),
                                    RespValue::bulk(port),
                                ])
                                .encode(RespVersion::Resp2, &mut out);
                            } else if cmd == "SENTINEL" && sub == "replicas" {
                                RespValue::error("ERR Unknown subcommand 'replicas'")
                                    .encode(RespVersion::Resp2, &mut out);
                            } else if cmd == "SENTINEL" && sub == "slaves" {
                                let (rep_port, dyn_flags) =
                                    if switched_conn.load(Ordering::Acquire) {
                                        ("6379", "s_down,slave,disconnected")
                                    } else {
                                        ("6380", "slave")
                                    };
                                RespValue::Array(vec![
                                    RespValue::Array(vec![
                                        RespValue::bulk("ip"),
                                        RespValue::bulk("127.0.0.1"),
                                        RespValue::bulk("port"),
                                        RespValue::bulk(rep_port),
                                        RespValue::bulk("flags"),
                                        RespValue::bulk("slave"),
                                    ]),
                                    RespValue::Array(vec![
                                        RespValue::bulk("ip"),
                                        RespValue::bulk("127.0.0.1"),
                                        RespValue::bulk("port"),
                                        RespValue::bulk("6381"),
                                        RespValue::bulk("flags"),
                                        RespValue::bulk(dyn_flags),
                                    ]),
                                ])
                                .encode(RespVersion::Resp2, &mut out);
                            } else if cmd == "SENTINEL" && sub == "sentinels" {
                                RespValue::Array(vec![]).encode(RespVersion::Resp2, &mut out);
                            } else {
                                RespValue::ok().encode(RespVersion::Resp2, &mut out);
                            }
                            stream.write_all(&out).await.unwrap();
                        }
                    }
                });
            }
        });

        let conf = StandalonePoolConf {
            common: CommonPoolConf {
                master_read_priority: 10,
                static_slave_read_priority: 50,
                dynamic_slave_read_priority: 30,
                server_timeout: Duration::from_secs(2),
                ..CommonPoolConf::default()
            },
            refresh_method: crate::config::model::RefreshMethod::Sentinel,
            sentinel_password: Some("sentpwd".to_string()),
            sentinels: vec![ServerNodeConf {
                password: None,
                addr: sentinel_addr.to_string(),
            }],
            groups: vec![ServerGroupConf {
                name: "mymaster".to_string(),
                servers: vec![ServerNodeConf {
                    password: None,
                    addr: "127.0.0.1:6380".to_string(),
                }],
            }],
            ..StandalonePoolConf::default()
        };

        let (logger, log_buf) = OpsLogger::new_memory();
        let logger = Arc::new(logger);
        let metrics = Arc::new(ProxyMetrics::default());
        let pool = SentinelServerPool::from_config(
            &conf,
            Arc::new(DataCenterRouter::default()),
            Arc::clone(&logger),
            Arc::clone(&metrics),
        )
        .unwrap();

        pool.coordinator().refresh_all_groups().await.unwrap();
        let m1 = pool.select_master_for_key(Some(b"k")).unwrap().node;
        assert_eq!(m1.addr, "127.0.0.1:6379");

        // StaticSlave (6380, configured in Group) has priority 50 > DynamicSlave (6381, priority 30)
        let r1 = pool.select_node(Some(b"k"), true).unwrap().node;
        assert_eq!(r1.addr, "127.0.0.1:6380");
        assert_eq!(r1.role(), ServerRole::StaticSlave);

        let dyn_node = pool.node_by_addr("127.0.0.1:6381").unwrap();
        assert_eq!(dyn_node.role(), ServerRole::DynamicSlave);
        assert_eq!(metrics.sentinel_failovers_total.load(Ordering::Relaxed), 0);

        // Simulate failover: 6380 promoted to Master, 6379 demoted to DynamicSlave, 6381 s_down
        switched.store(true, Ordering::Release);
        pool.coordinator().refresh_all_groups().await.unwrap();

        let m2 = pool.select_master_for_key(Some(b"k")).unwrap().node;
        assert_eq!(m2.addr, "127.0.0.1:6380");
        assert_eq!(m2.role(), ServerRole::Master);
        // Existing ServerNodePool Arc is reused across topology refresh without connection churn!
        assert!(Arc::ptr_eq(&r1, &m2));
        assert_eq!(metrics.sentinel_failovers_total.load(Ordering::Relaxed), 1);
        assert!(log_buf.lock().iter().any(|l| l.contains("[NOTICE] [哨兵]")));
        assert!(log_buf.lock().iter().any(|l| l.contains("[哨兵切换]")));

        srv_handle.abort();
    }
}
