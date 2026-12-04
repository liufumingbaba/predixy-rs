use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::error::ProxyError;

use super::latency::LatencyTracker;

/// Callback returning current backend snapshots: `(addr, role, is_up, connections)`.
pub type BackendStateProvider =
    Arc<dyn Fn() -> Vec<(String, String, bool, usize)> + Send + Sync>;

/// Lock-free operational and Prometheus metrics registry for `predixy-rs`.
pub struct ProxyMetrics {
    pub accept_total: AtomicU64,
    pub client_connections: AtomicU64,
    pub requests_total: AtomicU64,
    pub responses_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub recv_client_bytes: AtomicU64,
    pub send_client_bytes: AtomicU64,
    pub recv_server_bytes: AtomicU64,
    pub send_server_bytes: AtomicU64,
    pub sentinel_failovers_total: AtomicU64,
    pub cluster_redirects_total: AtomicU64,
    pub auth_failures_total: AtomicU64,
    pub latency: LatencyTracker,
}

impl ProxyMetrics {
    /// Creates a new `ProxyMetrics` wrapping the configured `LatencyTracker`.
    pub fn new(latency: LatencyTracker) -> Self {
        Self {
            accept_total: AtomicU64::new(0),
            client_connections: AtomicU64::new(0),
            requests_total: AtomicU64::new(0),
            responses_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            recv_client_bytes: AtomicU64::new(0),
            send_client_bytes: AtomicU64::new(0),
            recv_server_bytes: AtomicU64::new(0),
            send_server_bytes: AtomicU64::new(0),
            sentinel_failovers_total: AtomicU64::new(0),
            cluster_redirects_total: AtomicU64::new(0),
            auth_failures_total: AtomicU64::new(0),
            latency,
        }
    }

    pub fn inc_accept(&self) {
        self.accept_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_client_connections(&self) {
        self.client_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_client_connections(&self) {
        let _ = self.client_connections.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |curr| Some(curr.saturating_sub(1)),
        );
    }

    pub fn inc_requests(&self) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_requests(&self, count: u64) {
        self.requests_total.fetch_add(count, Ordering::Relaxed);
    }

    pub fn inc_responses(&self) {
        self.responses_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_errors(&self) {
        self.errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_recv_client_bytes(&self, bytes: u64) {
        self.recv_client_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_send_client_bytes(&self, bytes: u64) {
        self.send_client_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_recv_server_bytes(&self, bytes: u64) {
        self.recv_server_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_send_server_bytes(&self, bytes: u64) {
        self.send_server_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn inc_sentinel_failovers(&self) {
        self.sentinel_failovers_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_cluster_redirects(&self) {
        self.cluster_redirects_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_auth_failures(&self) {
        self.auth_failures_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn latency(&self) -> &LatencyTracker {
        &self.latency
    }

    /// Resets cumulative traffic/error/latency statistics (for `CONFIG ResetStat`).
    pub fn reset_stats(&self) {
        self.accept_total.store(0, Ordering::Relaxed);
        self.requests_total.store(0, Ordering::Relaxed);
        self.responses_total.store(0, Ordering::Relaxed);
        self.errors_total.store(0, Ordering::Relaxed);
        self.recv_client_bytes.store(0, Ordering::Relaxed);
        self.send_client_bytes.store(0, Ordering::Relaxed);
        self.recv_server_bytes.store(0, Ordering::Relaxed);
        self.send_server_bytes.store(0, Ordering::Relaxed);
        self.sentinel_failovers_total.store(0, Ordering::Relaxed);
        self.cluster_redirects_total.store(0, Ordering::Relaxed);
        self.auth_failures_total.store(0, Ordering::Relaxed);
        self.latency.reset();
    }

    /// Renders all proxy metrics, backend state gauges, and latency histograms
    /// in Prometheus text exposition format (0.0.4).
    pub fn render_prometheus(&self, backend_states: &[(String, String, bool, usize)]) -> String {
        let mut out = String::with_capacity(2048);

        write_scalar_metric(
            &mut out,
            "predixy_accept_total",
            "Total number of accepted client TCP connections.",
            "counter",
            self.accept_total.load(Ordering::Relaxed),
        );
        write_scalar_metric(
            &mut out,
            "predixy_client_connections",
            "Current number of active client connections.",
            "gauge",
            self.client_connections.load(Ordering::Relaxed),
        );
        write_scalar_metric(
            &mut out,
            "predixy_requests_total",
            "Total number of client requests processed.",
            "counter",
            self.requests_total.load(Ordering::Relaxed),
        );
        write_scalar_metric(
            &mut out,
            "predixy_responses_total",
            "Total number of responses sent back to clients.",
            "counter",
            self.responses_total.load(Ordering::Relaxed),
        );
        write_scalar_metric(
            &mut out,
            "predixy_errors_total",
            "Total number of failed requests or backend/client errors.",
            "counter",
            self.errors_total.load(Ordering::Relaxed),
        );
        write_scalar_metric(
            &mut out,
            "predixy_recv_client_bytes_total",
            "Total bytes received from clients.",
            "counter",
            self.recv_client_bytes.load(Ordering::Relaxed),
        );
        write_scalar_metric(
            &mut out,
            "predixy_send_client_bytes_total",
            "Total bytes sent to clients.",
            "counter",
            self.send_client_bytes.load(Ordering::Relaxed),
        );
        write_scalar_metric(
            &mut out,
            "predixy_recv_server_bytes_total",
            "Total bytes received from backend Redis servers.",
            "counter",
            self.recv_server_bytes.load(Ordering::Relaxed),
        );
        write_scalar_metric(
            &mut out,
            "predixy_send_server_bytes_total",
            "Total bytes sent to backend Redis servers.",
            "counter",
            self.send_server_bytes.load(Ordering::Relaxed),
        );
        write_scalar_metric(
            &mut out,
            "predixy_sentinel_failovers_total",
            "Total number of Sentinel master switchovers detected.",
            "counter",
            self.sentinel_failovers_total.load(Ordering::Relaxed),
        );
        write_scalar_metric(
            &mut out,
            "predixy_cluster_redirects_total",
            "Total number of Redis Cluster MOVED/ASK redirects handled.",
            "counter",
            self.cluster_redirects_total.load(Ordering::Relaxed),
        );
        write_scalar_metric(
            &mut out,
            "predixy_auth_failures_total",
            "Total number of client AUTH or ACL permission failures.",
            "counter",
            self.auth_failures_total.load(Ordering::Relaxed),
        );

        if !backend_states.is_empty() {
            let _ = writeln!(
                out,
                "# HELP predixy_backend_up Backend server availability (1 = up, 0 = down)."
            );
            let _ = writeln!(out, "# TYPE predixy_backend_up gauge");
            for (addr, role, is_up, _) in backend_states {
                let _ = writeln!(
                    out,
                    "predixy_backend_up{{addr=\"{}\",role=\"{}\"}} {}",
                    escape_label(addr),
                    escape_label(role),
                    if *is_up { 1 } else { 0 }
                );
            }

            let _ = writeln!(
                out,
                "# HELP predixy_backend_connections Active pooled connections per backend server."
            );
            let _ = writeln!(out, "# TYPE predixy_backend_connections gauge");
            for (addr, role, _, conns) in backend_states {
                let _ = writeln!(
                    out,
                    "predixy_backend_connections{{addr=\"{}\",role=\"{}\"}} {}",
                    escape_label(addr),
                    escape_label(role),
                    conns
                );
            }
        }

        let latency_snaps = self.latency.snapshot();
        if !latency_snaps.is_empty() {
            let _ = writeln!(
                out,
                "# HELP predixy_latency_microseconds Command latency histogram in microseconds."
            );
            let _ = writeln!(out, "# TYPE predixy_latency_microseconds histogram");
            for mon in latency_snaps {
                let monitor_label = escape_label(&mon.name);
                let mut cumulative = 0u64;
                for bucket in &mon.buckets {
                    cumulative = cumulative.saturating_add(bucket.count);
                    match bucket.bound_us {
                        Some(bound) => {
                            let _ = writeln!(
                                out,
                                "predixy_latency_microseconds_bucket{{monitor=\"{}\",le=\"{}\"}} {}",
                                monitor_label, bound, cumulative
                            );
                        }
                        None => {
                            let _ = writeln!(
                                out,
                                "predixy_latency_microseconds_bucket{{monitor=\"{}\",le=\"+Inf\"}} {}",
                                monitor_label, cumulative
                            );
                        }
                    }
                }
                let _ = writeln!(
                    out,
                    "predixy_latency_microseconds_sum{{monitor=\"{}\"}} {}",
                    monitor_label, mon.total_us
                );
                let _ = writeln!(
                    out,
                    "predixy_latency_microseconds_count{{monitor=\"{}\"}} {}",
                    monitor_label, mon.total_count
                );
            }
        }

        out
    }
}

impl Default for ProxyMetrics {
    fn default() -> Self {
        Self::new(LatencyTracker::empty())
    }
}

fn write_scalar_metric(out: &mut String, name: &str, help: &str, kind: &str, value: u64) {
    let _ = writeln!(out, "# HELP {} {}", name, help);
    let _ = writeln!(out, "# TYPE {} {}", name, kind);
    let _ = writeln!(out, "{} {}", name, value);
}

fn escape_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// Spawns a lightweight asynchronous HTTP/1.1 metrics & health-check server over `TcpListener`.
///
/// Serves:
/// - `GET <path>` (default `/metrics`): Prometheus text format
/// - `GET /healthz`: JSON health status (`200 OK` if healthy or empty, `503` if all backends down)
pub async fn spawn_metrics_server(
    bind_addr: String,
    path: String,
    metrics: Arc<ProxyMetrics>,
    backend_provider: BackendStateProvider,
) -> Result<(SocketAddr, JoinHandle<()>), ProxyError> {
    let listener = TcpListener::bind(&bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let metrics_path = if path.starts_with('/') {
        path
    } else {
        format!("/{}", path)
    };

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let metrics = Arc::clone(&metrics);
            let provider = Arc::clone(&backend_provider);
            let path_clone = metrics_path.clone();

            tokio::spawn(async move {
                let _ = handle_http_connection(stream, &path_clone, &metrics, &provider).await;
            });
        }
    });

    Ok((local_addr, handle))
}

async fn handle_http_connection(
    mut stream: TcpStream,
    metrics_path: &str,
    metrics: &ProxyMetrics,
    backend_provider: &BackendStateProvider,
) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    let mut received = Vec::with_capacity(512);

    let read_result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
            if received.windows(4).any(|w| w == b"\r\n\r\n")
                || received.windows(2).any(|w| w == b"\n\n")
                || received.len() >= 8192
            {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    match read_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Ok(()),
    }

    let req_text = String::from_utf8_lossy(&received);
    let first_line = req_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let target = raw_target.split('?').next().unwrap_or("");

    if method != "GET" && method != "HEAD" {
        return write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "Method Not Allowed\n",
            false,
        )
        .await;
    }

    let is_head = method == "HEAD";
    if target == metrics_path {
        let states = (backend_provider)();
        let body = metrics.render_prometheus(&states);
        write_http_response(
            &mut stream,
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            &body,
            is_head,
        )
        .await
    } else if target == "/healthz" {
        let states = (backend_provider)();
        let total = states.len();
        let up = states.iter().filter(|s| s.2).count();
        let healthy = total == 0 || up > 0;
        let status = if healthy {
            "200 OK"
        } else {
            "503 Service Unavailable"
        };
        let body = format!(
            "{{\"status\":\"{}\",\"up_backends\":{},\"total_backends\":{}}}\n",
            if healthy { "ok" } else { "unhealthy" },
            up,
            total
        );
        write_http_response(
            &mut stream,
            status,
            "application/json; charset=utf-8",
            &body,
            is_head,
        )
        .await
    } else {
        write_http_response(
            &mut stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            "Not Found\n",
            is_head,
        )
        .await
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
    head_only: bool,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(body.as_bytes()).await?;
    }
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::{CommandFilterRule, LatencyMonitorConf};

    #[test]
    fn prometheus_rendering_contains_counters_backends_and_histograms() {
        let tracker = LatencyTracker::from_configs(&[LatencyMonitorConf {
            name: "all".to_string(),
            command_rules: vec![CommandFilterRule::IncludeAll],
            time_spans_us: vec![100, 500],
        }]);
        let metrics = ProxyMetrics::new(tracker);
        metrics.inc_accept();
        metrics.inc_client_connections();
        metrics.inc_client_connections();
        metrics.dec_client_connections();
        metrics.add_requests(5);
        metrics.inc_responses();
        metrics.inc_errors();
        metrics.add_recv_client_bytes(128);
        metrics.add_send_client_bytes(256);
        metrics.add_recv_server_bytes(512);
        metrics.add_send_server_bytes(64);
        metrics.inc_sentinel_failovers();
        metrics.inc_cluster_redirects();
        metrics.inc_auth_failures();
        metrics.latency().record("GET", 80);
        metrics.latency().record("SET", 700);

        let rendered = metrics.render_prometheus(&[
            ("127.0.0.1:6379".to_string(), "master".to_string(), true, 4),
            ("127.0.0.1:6380".to_string(), "slave".to_string(), false, 0),
        ]);

        assert!(rendered.contains("predixy_accept_total 1\n"));
        assert!(rendered.contains("predixy_client_connections 1\n"));
        assert!(rendered.contains("predixy_requests_total 5\n"));
        assert!(rendered.contains("predixy_auth_failures_total 1\n"));
        assert!(rendered.contains("predixy_backend_up{addr=\"127.0.0.1:6379\",role=\"master\"} 1\n"));
        assert!(rendered.contains("predixy_backend_up{addr=\"127.0.0.1:6380\",role=\"slave\"} 0\n"));
        assert!(rendered.contains("predixy_backend_connections{addr=\"127.0.0.1:6379\",role=\"master\"} 4\n"));
        assert!(rendered.contains("predixy_latency_microseconds_bucket{monitor=\"all\",le=\"100\"} 1\n"));
        assert!(rendered.contains("predixy_latency_microseconds_bucket{monitor=\"all\",le=\"+Inf\"} 2\n"));
        assert!(rendered.contains("predixy_latency_microseconds_sum{monitor=\"all\"} 780\n"));
        assert!(rendered.contains("predixy_latency_microseconds_count{monitor=\"all\"} 2\n"));
    }

    #[tokio::test]
    async fn metrics_http_server_serves_metrics_and_healthz() {
        let metrics = Arc::new(ProxyMetrics::default());
        metrics.add_requests(42);
        let provider: BackendStateProvider =
            Arc::new(|| vec![("127.0.0.1:6379".to_string(), "master".to_string(), true, 3)]);

        let (addr, handle) = spawn_metrics_server(
            "127.0.0.1:0".to_string(),
            "/metrics".to_string(),
            metrics,
            provider,
        )
        .await
        .expect("server should bind");

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("predixy_requests_total 42"));

        let mut health_stream = TcpStream::connect(addr).await.unwrap();
        health_stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut health_resp = String::new();
        health_stream.read_to_string(&mut health_resp).await.unwrap();
        assert!(health_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(health_resp.contains("\"status\":\"ok\""));

        handle.abort();
    }
}
