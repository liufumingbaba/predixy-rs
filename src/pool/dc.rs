use std::sync::atomic::Ordering;
use std::sync::Arc;

use rand::Rng;

use crate::config::model::DataCenterConf;

use super::connection::ServerNodePool;
use super::node::{normalize_addr, split_host_port, ReadPriorities, ServerRole};

#[derive(Debug, Clone)]
struct DcPolicyEntry {
    dc_name: String,
    priority: i32,
    weight: i32,
}

#[derive(Debug, Clone)]
struct DcPrefixRule {
    dc_name: String,
    prefix: String,
}

/// Multi-datacenter address resolver and read-traffic router implementing Predixy `DataCenter` rules.
#[derive(Debug, Clone, Default)]
pub struct DataCenterRouter {
    local_dc: Option<String>,
    prefixes: Vec<DcPrefixRule>,
    local_read_policies: Vec<DcPolicyEntry>,
}

impl DataCenterRouter {
    /// Builds a `DataCenterRouter` from global `LocalDC` and `DataCenter` configuration blocks.
    pub fn new(local_dc: Option<String>, dcs: &[DataCenterConf]) -> Self {
        let mut prefixes = Vec::new();
        let mut local_read_policies = Vec::new();

        for dc in dcs {
            for prefix in &dc.addr_prefixes {
                prefixes.push(DcPrefixRule {
                    dc_name: dc.name.clone(),
                    prefix: prefix.clone(),
                });
            }
            if local_dc.as_deref() == Some(dc.name.as_str()) {
                for rp in &dc.read_policies {
                    local_read_policies.push(DcPolicyEntry {
                        dc_name: rp.dc_name.clone(),
                        priority: rp.priority,
                        weight: rp.weight,
                    });
                }
            }
        }

        // Longest prefix match takes precedence regardless of declaration order.
        prefixes.sort_by(|a, b| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then_with(|| a.dc_name.cmp(&b.dc_name))
        });

        Self {
            local_dc,
            prefixes,
            local_read_policies,
        }
    }

    pub fn local_dc(&self) -> Option<&str> {
        self.local_dc.as_deref()
    }

    /// Resolves which data center `addr` belongs to using longest `AddrPrefix` matching.
    /// Returns an empty string if no `AddrPrefix` matches.
    pub fn resolve_dc(&self, addr: &str) -> String {
        let trimmed = addr.trim();
        let normalized = normalize_addr(trimmed);
        let (host, _) = split_host_port(&normalized);

        for rule in &self.prefixes {
            if normalized.starts_with(&rule.prefix)
                || trimmed.starts_with(&rule.prefix)
                || host.starts_with(&rule.prefix)
            {
                return rule.dc_name.clone();
            }
        }
        String::new()
    }

    /// Selects the optimal backend node for a read operation according to node health,
    /// `ReadPolicy` DC priority/weight, role read priorities, and least pending requests.
    pub fn select_read_node(
        &self,
        candidates: &[Arc<ServerNodePool>],
        prio: ReadPriorities,
    ) -> Option<Arc<ServerNodePool>> {
        if candidates.is_empty() {
            return None;
        }

        let healthy: Vec<&Arc<ServerNodePool>> = candidates
            .iter()
            .filter(|node| !node.is_failed() && prio.priority_for(node.role()) > 0)
            .collect();

        if !healthy.is_empty() {
            if self.local_dc.is_some() && !self.local_read_policies.is_empty() {
                if let Some(chosen) = self.select_by_dc_policy(&healthy, prio) {
                    return Some(chosen);
                }
            }
            return Self::select_by_role_and_pending(&healthy, prio);
        }

        // Step 5 fallback: all healthy eligible nodes are unavailable.
        // First try any non-disabled node (role read priority > 0) so the caller can retry or
        // surface an explicit backend error.
        let enabled_fallback: Vec<&Arc<ServerNodePool>> = candidates
            .iter()
            .filter(|node| prio.priority_for(node.role()) > 0)
            .collect();
        if !enabled_fallback.is_empty() {
            return Self::select_by_role_and_pending(&enabled_fallback, prio);
        }

        // Last resort when no node has priority > 0 (e.g., shard has no slaves while
        // MasterReadPriority == 0): prefer healthy Master, then healthy Slave, then any node.
        if let Some(node) = Self::pick_preferred_fallback(candidates) {
            return Some(node);
        }

        None
    }

    fn select_by_dc_policy(
        &self,
        healthy: &[&Arc<ServerNodePool>],
        prio: ReadPriorities,
    ) -> Option<Arc<ServerNodePool>> {
        let mut max_dc_priority: Option<i32> = None;
        let mut eligible_dcs: Vec<(&str, i32)> = Vec::new();

        for node in healthy {
            let Some(policy) = self
                .local_read_policies
                .iter()
                .rfind(|p| p.dc_name == node.dc && p.weight > 0)
            else {
                continue;
            };

            match max_dc_priority {
                None => {
                    max_dc_priority = Some(policy.priority);
                    eligible_dcs.push((policy.dc_name.as_str(), policy.weight));
                }
                Some(curr_max) if policy.priority > curr_max => {
                    max_dc_priority = Some(policy.priority);
                    eligible_dcs.clear();
                    eligible_dcs.push((policy.dc_name.as_str(), policy.weight));
                }
                Some(curr_max) if policy.priority == curr_max => {
                    if !eligible_dcs.iter().any(|(name, _)| *name == policy.dc_name) {
                        eligible_dcs.push((policy.dc_name.as_str(), policy.weight));
                    }
                }
                _ => {}
            }
        }

        if eligible_dcs.is_empty() {
            return None;
        }

        let target_dc = Self::select_weighted_dc(&eligible_dcs)?;
        let dc_nodes: Vec<&Arc<ServerNodePool>> = healthy
            .iter()
            .copied()
            .filter(|n| n.dc == target_dc)
            .collect();

        Self::select_by_role_and_pending(&dc_nodes, prio)
    }

    fn select_weighted_dc<'a>(dcs: &[(&'a str, i32)]) -> Option<&'a str> {
        if dcs.is_empty() {
            return None;
        }
        if dcs.len() == 1 {
            return Some(dcs[0].0);
        }

        let total_weight: u64 = dcs.iter().map(|(_, w)| (*w).max(0) as u64).sum();
        if total_weight == 0 {
            let idx = rand::thread_rng().gen_range(0..dcs.len());
            return Some(dcs[idx].0);
        }

        let pick = rand::thread_rng().gen_range(0..total_weight);
        let mut acc = 0u64;
        for &(name, weight) in dcs {
            acc = acc.saturating_add(weight.max(0) as u64);
            if pick < acc {
                return Some(name);
            }
        }
        Some(dcs[0].0)
    }

    fn select_by_role_and_pending(
        nodes: &[&Arc<ServerNodePool>],
        prio: ReadPriorities,
    ) -> Option<Arc<ServerNodePool>> {
        let max_role_prio = nodes
            .iter()
            .map(|n| prio.priority_for(n.role()))
            .max()?;

        let top_group: Vec<&Arc<ServerNodePool>> = nodes
            .iter()
            .copied()
            .filter(|n| prio.priority_for(n.role()) == max_role_prio)
            .collect();

        Self::select_least_pending(&top_group)
    }

    /// Selects a node from `nodes` with the lowest `pending_requests`, breaking ties randomly.
    pub fn select_least_pending(nodes: &[&Arc<ServerNodePool>]) -> Option<Arc<ServerNodePool>> {
        if nodes.is_empty() {
            return None;
        }
        if nodes.len() == 1 {
            return Some(Arc::clone(nodes[0]));
        }

        let mut min_pending = usize::MAX;
        let mut tied: Vec<&Arc<ServerNodePool>> = Vec::with_capacity(nodes.len());

        for &node in nodes {
            let pending = node.pending_requests.load(Ordering::Relaxed);
            match pending.cmp(&min_pending) {
                std::cmp::Ordering::Less => {
                    min_pending = pending;
                    tied.clear();
                    tied.push(node);
                }
                std::cmp::Ordering::Equal => {
                    tied.push(node);
                }
                std::cmp::Ordering::Greater => {}
            }
        }

        if tied.len() == 1 {
            Some(Arc::clone(tied[0]))
        } else {
            let idx = rand::thread_rng().gen_range(0..tied.len());
            Some(Arc::clone(tied[idx]))
        }
    }

    fn pick_preferred_fallback(candidates: &[Arc<ServerNodePool>]) -> Option<Arc<ServerNodePool>> {
        let healthy_masters: Vec<&Arc<ServerNodePool>> = candidates
            .iter()
            .filter(|n| !n.is_failed() && n.role() == ServerRole::Master)
            .collect();
        if !healthy_masters.is_empty() {
            return Self::select_least_pending(&healthy_masters);
        }

        let healthy_slaves: Vec<&Arc<ServerNodePool>> = candidates
            .iter()
            .filter(|n| !n.is_failed() && n.role().is_slave())
            .collect();
        if !healthy_slaves.is_empty() {
            return Self::select_least_pending(&healthy_slaves);
        }

        let all_masters: Vec<&Arc<ServerNodePool>> = candidates
            .iter()
            .filter(|n| n.role() == ServerRole::Master)
            .collect();
        if !all_masters.is_empty() {
            return Self::select_least_pending(&all_masters);
        }

        let refs: Vec<&Arc<ServerNodePool>> = candidates.iter().collect();
        Self::select_least_pending(&refs)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::config::model::ReadPolicyConf;
    use crate::observability::logger::OpsLogger;
    use crate::observability::metrics::ProxyMetrics;

    use super::*;

    fn make_node(addr: &str, dc: &str, role: ServerRole) -> Arc<ServerNodePool> {
        ServerNodePool::new(
            addr.to_string(),
            "g0".to_string(),
            dc.to_string(),
            None,
            role,
            1,
            Duration::from_secs(1),
            Duration::from_secs(1),
            0,
            1,
            Duration::from_secs(1),
            Arc::new(ProxyMetrics::default()),
        )
    }

    #[test]
    fn longest_addr_prefix_resolves_dc_accurately() {
        let dcs = vec![
            DataCenterConf {
                name: "bj".to_string(),
                addr_prefixes: vec!["10.1.".to_string()],
                read_policies: vec![],
            },
            DataCenterConf {
                name: "bj-az2".to_string(),
                addr_prefixes: vec!["10.1.2.".to_string(), "::1".to_string()],
                read_policies: vec![],
            },
        ];
        let router = DataCenterRouter::new(Some("bj".to_string()), &dcs);
        assert_eq!(router.resolve_dc("10.1.5.8:6379"), "bj");
        assert_eq!(router.resolve_dc("10.1.2.8:6379"), "bj-az2");
        assert_eq!(router.resolve_dc("[::1]:6379"), "bj-az2");
        assert_eq!(router.resolve_dc("192.168.1.1:6379"), "");
    }

    #[test]
    fn dc_priority_failover_and_weighted_selection() {
        let dcs = vec![
            DataCenterConf {
                name: "bj".to_string(),
                addr_prefixes: vec!["10.1.".to_string()],
                read_policies: vec![
                    ReadPolicyConf {
                        dc_name: "bj".to_string(),
                        priority: 100,
                        weight: 10,
                    },
                    ReadPolicyConf {
                        dc_name: "sh".to_string(),
                        priority: 50,
                        weight: 1,
                    },
                    ReadPolicyConf {
                        dc_name: "gz".to_string(),
                        priority: 50,
                        weight: 9,
                    },
                ],
            },
            DataCenterConf {
                name: "sh".to_string(),
                addr_prefixes: vec!["10.2.".to_string()],
                read_policies: vec![],
            },
            DataCenterConf {
                name: "gz".to_string(),
                addr_prefixes: vec!["10.3.".to_string()],
                read_policies: vec![],
            },
        ];

        let router = DataCenterRouter::new(Some("bj".to_string()), &dcs);
        let prio = ReadPriorities {
            master_read_priority: 10,
            static_slave_read_priority: 50,
            dynamic_slave_read_priority: 40,
        };

        let bj_master = make_node("10.1.0.1:6379", "bj", ServerRole::Master);
        let bj_slave = make_node("10.1.0.2:6379", "bj", ServerRole::StaticSlave);
        let sh_slave = make_node("10.2.0.2:6379", "sh", ServerRole::StaticSlave);
        let gz_slave = make_node("10.3.0.2:6379", "gz", ServerRole::StaticSlave);

        let candidates = vec![
            Arc::clone(&bj_master),
            Arc::clone(&bj_slave),
            Arc::clone(&sh_slave),
            Arc::clone(&gz_slave),
        ];

        // Local DC `bj` (priority 100) wins, and inside `bj` StaticSlave (50) beats Master (10).
        for _ in 0..20 {
            let chosen = router.select_read_node(&candidates, prio).unwrap();
            assert_eq!(chosen.addr, "10.1.0.2:6379");
        }

        // Mark `bj` slave failed -> still stays in `bj` via `bj_master` because DC priority 100 > 50.
        let logger = OpsLogger::stdout_default();
        bj_slave.record_failure("down", &logger);
        for _ in 0..10 {
            let chosen = router.select_read_node(&candidates, prio).unwrap();
            assert_eq!(chosen.addr, "10.1.0.1:6379");
        }

        // Mark `bj` master failed too -> fails over to priority 50 (`sh` weight 1 vs `gz` weight 9).
        bj_master.record_failure("down", &logger);
        let mut sh_hits = 0usize;
        let mut gz_hits = 0usize;
        for _ in 0..500 {
            let chosen = router.select_read_node(&candidates, prio).unwrap();
            if chosen.dc == "sh" {
                sh_hits += 1;
            } else if chosen.dc == "gz" {
                gz_hits += 1;
            } else {
                panic!("unexpected dc {}", chosen.dc);
            }
        }
        assert!(gz_hits > sh_hits * 2, "gz_hits={}, sh_hits={}", gz_hits, sh_hits);
        assert!(sh_hits > 0);
    }

    #[test]
    fn role_priority_least_pending_and_degraded_fallback() {
        let router = DataCenterRouter::default();
        let prio = ReadPriorities {
            master_read_priority: 10,
            static_slave_read_priority: 50,
            dynamic_slave_read_priority: 30,
        };

        let master = make_node("10.0.0.1:6379", "", ServerRole::Master);
        let s1 = make_node("10.0.0.2:6379", "", ServerRole::StaticSlave);
        let s2 = make_node("10.0.0.3:6379", "", ServerRole::StaticSlave);
        let d1 = make_node("10.0.0.4:6379", "", ServerRole::DynamicSlave);

        s1.pending_requests.store(5, Ordering::Relaxed);
        s2.pending_requests.store(1, Ordering::Relaxed);

        let all = vec![
            Arc::clone(&master),
            Arc::clone(&s1),
            Arc::clone(&s2),
            Arc::clone(&d1),
        ];

        // StaticSlave (50) wins, and s2 (pending=1) beats s1 (pending=5).
        for _ in 0..10 {
            assert_eq!(router.select_read_node(&all, prio).unwrap().addr, s2.addr);
        }

        // Fail both StaticSlaves -> degrades to DynamicSlave (30).
        let logger = OpsLogger::stdout_default();
        s1.record_failure("down", &logger);
        s2.record_failure("down", &logger);
        assert_eq!(router.select_read_node(&all, prio).unwrap().addr, d1.addr);

        // Fail DynamicSlave -> degrades to Master (10).
        d1.record_failure("down", &logger);
        assert_eq!(router.select_read_node(&all, prio).unwrap().addr, master.addr);

        // Fail Master too -> fallback still returns an enabled node so caller triggers retry/error.
        master.record_failure("down", &logger);
        assert!(router.select_read_node(&all, prio).is_some());

        // When MasterReadPriority == 0 and no slaves exist, fallback still returns healthy master
        // rather than silently breaking slave-less shards.
        let master_only = make_node("10.0.0.9:6379", "", ServerRole::Master);
        let slave_only_prio = ReadPriorities {
            master_read_priority: 0,
            static_slave_read_priority: 50,
            dynamic_slave_read_priority: 50,
        };
        assert_eq!(
            router
                .select_read_node(&[Arc::clone(&master_only)], slave_only_prio)
                .unwrap()
                .addr,
            master_only.addr
        );
    }
}
