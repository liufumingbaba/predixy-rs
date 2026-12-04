use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::model::{CommandFilterRule, LatencyMonitorConf};

/// Snapshot of one latency bucket (`<= bound_us`, or overflow when `bound_us` is `None`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatencyBucketSnapshot {
    pub bound_us: Option<u64>,
    pub count: u64,
    pub total_us: u64,
}

/// Point-in-time snapshot of a single configured `LatencyMonitor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatencyMonitorSnapshot {
    pub name: String,
    pub buckets: Vec<LatencyBucketSnapshot>,
    pub total_count: u64,
    pub total_us: u64,
}

struct LatencyMonitorState {
    name: String,
    command_rules: Vec<CommandFilterRule>,
    bounds_us: Vec<u64>,
    bucket_counts: Vec<AtomicU64>,
    bucket_totals_us: Vec<AtomicU64>,
    total_count: AtomicU64,
    total_us: AtomicU64,
}

impl LatencyMonitorState {
    fn from_conf(conf: &LatencyMonitorConf) -> Self {
        let mut bounds_us = conf.time_spans_us.clone();
        bounds_us.sort_unstable();
        bounds_us.dedup();

        let bucket_len = bounds_us.len() + 1;
        let bucket_counts = (0..bucket_len).map(|_| AtomicU64::new(0)).collect();
        let bucket_totals_us = (0..bucket_len).map(|_| AtomicU64::new(0)).collect();

        Self {
            name: conf.name.clone(),
            command_rules: conf.command_rules.clone(),
            bounds_us,
            bucket_counts,
            bucket_totals_us,
            total_count: AtomicU64::new(0),
            total_us: AtomicU64::new(0),
        }
    }

    fn matches_command(&self, cmd_name: &str) -> bool {
        let mut matched = false;
        for rule in &self.command_rules {
            match rule {
                CommandFilterRule::IncludeAll => matched = true,
                CommandFilterRule::ExcludeAll => matched = false,
                CommandFilterRule::Include(target) if target.eq_ignore_ascii_case(cmd_name) => {
                    matched = true;
                }
                CommandFilterRule::Exclude(target) if target.eq_ignore_ascii_case(cmd_name) => {
                    matched = false;
                }
                _ => {}
            }
        }
        matched
    }

    fn record(&self, elapsed_us: u64) {
        let idx = self.bounds_us.partition_point(|&bound| bound < elapsed_us);
        self.bucket_counts[idx].fetch_add(1, Ordering::Relaxed);
        self.bucket_totals_us[idx].fetch_add(elapsed_us, Ordering::Relaxed);
        self.total_count.fetch_add(1, Ordering::Relaxed);
        self.total_us.fetch_add(elapsed_us, Ordering::Relaxed);
    }

    fn reset(&self) {
        for c in &self.bucket_counts {
            c.store(0, Ordering::Relaxed);
        }
        for t in &self.bucket_totals_us {
            t.store(0, Ordering::Relaxed);
        }
        self.total_count.store(0, Ordering::Relaxed);
        self.total_us.store(0, Ordering::Relaxed);
    }

    fn snapshot(&self) -> LatencyMonitorSnapshot {
        let mut buckets = Vec::with_capacity(self.bucket_counts.len());
        let mut total_count = 0u64;
        let mut total_us = 0u64;

        for (i, count_atom) in self.bucket_counts.iter().enumerate() {
            let count = count_atom.load(Ordering::Relaxed);
            let sum_us = self.bucket_totals_us[i].load(Ordering::Relaxed);
            let bound_us = self.bounds_us.get(i).copied();
            total_count = total_count.saturating_add(count);
            total_us = total_us.saturating_add(sum_us);
            buckets.push(LatencyBucketSnapshot {
                bound_us,
                count,
                total_us: sum_us,
            });
        }

        LatencyMonitorSnapshot {
            name: self.name.clone(),
            buckets,
            total_count,
            total_us,
        }
    }

    fn format_into(&self, out: &mut String) {
        let snap = self.snapshot();
        let _ = writeln!(out, "LatencyMonitorName:{}", snap.name);
        if snap.total_count == 0 {
            out.push('\n');
            return;
        }

        let tc = snap.total_count;
        let te = snap.total_us;
        let mut cum_count = 0u64;

        for (i, b) in snap.buckets.iter().enumerate() {
            if b.count == 0 {
                continue;
            }
            cum_count = cum_count.saturating_add(b.count);
            if let Some(bound) = b.bound_us {
                let pct = (cum_count as f64) * 100.0 / (tc as f64);
                let _ = writeln!(
                    out,
                    "<= {:12} {:20} {:16} {:.2}%",
                    bound, b.total_us, b.count, pct
                );
            } else {
                let last_bound = if i > 0 {
                    self.bounds_us.last().copied().unwrap_or(0)
                } else {
                    0
                };
                let _ = writeln!(
                    out,
                    ">  {:12} {:20} {:16} 100.00%",
                    last_bound, b.total_us, b.count
                );
            }
        }
        let avg = te / tc;
        let _ = writeln!(out, "T  {:12} {:20} {:16}", avg, te, tc);
        out.push('\n');
    }
}

/// Lock-free atomic latency histogram tracker across all configured `LatencyMonitor`s.
pub struct LatencyTracker {
    monitors: Vec<LatencyMonitorState>,
}

impl LatencyTracker {
    /// Builds a `LatencyTracker` from parsed `LatencyMonitorConf` definitions.
    pub fn from_configs(configs: &[LatencyMonitorConf]) -> Self {
        let monitors = configs.iter().map(LatencyMonitorState::from_conf).collect();
        Self { monitors }
    }

    /// Creates an empty tracker with no monitors.
    pub fn empty() -> Self {
        Self {
            monitors: Vec::new(),
        }
    }

    /// Returns `true` if a monitor with `name` exists (exact or case-insensitive match).
    pub fn has_monitor(&self, name: &str) -> bool {
        self.find_index(name).is_some()
    }

    /// Returns all configured monitor names in definition order.
    pub fn monitor_names(&self) -> Vec<&str> {
        self.monitors.iter().map(|m| m.name.as_str()).collect()
    }

    /// Records a command execution latency in microseconds into every matching monitor.
    pub fn record(&self, cmd_name: &str, elapsed_us: u64) {
        for monitor in &self.monitors {
            if monitor.matches_command(cmd_name) {
                monitor.record(elapsed_us);
            }
        }
    }

    /// Formats latency statistics compatible with Redis `INFO` / `INFO Latency <name>`.
    pub fn format_info(&self, filter_name: Option<&str>) -> String {
        let mut out = String::new();
        match filter_name {
            Some(name) => {
                if let Some(idx) = self.find_index(name) {
                    self.monitors[idx].format_into(&mut out);
                }
            }
            None => {
                for m in &self.monitors {
                    m.format_into(&mut out);
                }
            }
        }
        out
    }

    /// Resets all latency bucket counters and totals to zero (for `CONFIG ResetStat`).
    pub fn reset(&self) {
        for monitor in &self.monitors {
            monitor.reset();
        }
    }

    /// Returns atomic snapshots of all configured monitors (e.g. for Prometheus export).
    pub fn snapshot(&self) -> Vec<LatencyMonitorSnapshot> {
        self.monitors.iter().map(LatencyMonitorState::snapshot).collect()
    }

    /// Returns `(total_count, total_us)` recorded for monitor `name`.
    pub fn totals(&self, name: &str) -> Option<(u64, u64)> {
        self.find_index(name).map(|idx| {
            let m = &self.monitors[idx];
            (
                m.total_count.load(Ordering::Relaxed),
                m.total_us.load(Ordering::Relaxed),
            )
        })
    }

    fn find_index(&self, name: &str) -> Option<usize> {
        self.monitors
            .iter()
            .position(|m| m.name == name)
            .or_else(|| {
                self.monitors
                    .iter()
                    .position(|m| m.name.eq_ignore_ascii_case(name))
            })
    }
}

impl Default for LatencyTracker {
    fn default() -> Self {
        Self::empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_configs() -> Vec<LatencyMonitorConf> {
        vec![
            LatencyMonitorConf {
                name: "all".to_string(),
                command_rules: vec![
                    CommandFilterRule::IncludeAll,
                    CommandFilterRule::Exclude("blpop".to_string()),
                ],
                time_spans_us: vec![100, 500, 1000],
            },
            LatencyMonitorConf {
                name: "get".to_string(),
                command_rules: vec![CommandFilterRule::Include("get".to_string())],
                time_spans_us: vec![100, 200],
            },
        ]
    }

    #[test]
    fn record_buckets_format_and_reset() {
        let tracker = LatencyTracker::from_configs(&sample_configs());
        tracker.record("GET", 80);
        tracker.record("get", 100);
        tracker.record("SET", 350);
        tracker.record("SET", 1500);
        tracker.record("BLPOP", 2500);

        assert_eq!(tracker.totals("all"), Some((4, 80 + 100 + 350 + 1500)));
        assert_eq!(tracker.totals("get"), Some((2, 180)));

        let info_all = tracker.format_info(None);
        assert!(info_all.contains("LatencyMonitorName:all"));
        assert!(info_all.contains("LatencyMonitorName:get"));
        assert!(info_all.contains("<=          100"));
        assert!(info_all.contains(">          1000"));
        assert!(info_all.contains("100.00%"));

        let info_get = tracker.format_info(Some("get"));
        assert!(info_get.contains("LatencyMonitorName:get"));
        assert!(!info_get.contains("LatencyMonitorName:all"));
        assert_eq!(tracker.format_info(Some("missing")), "");

        tracker.reset();
        assert_eq!(tracker.totals("all"), Some((0, 0)));
        assert_eq!(tracker.totals("get"), Some((0, 0)));
    }
}
