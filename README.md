# predixy-rs

[![CI](https://github.com/liufumingbaba/predixy-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/liufumingbaba/predixy-rs/actions/workflows/ci.yml)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MIT%20%2B%20NO%20CLAUDE%20(MITNC--1.0)-crimson.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-orange.svg)](https://www.rust-lang.org/)
[![Redis](https://img.shields.io/badge/Redis-6%20%2F%207%20(RESP2%20%26%20RESP3)-red.svg)](https://redis.io/)

English | [简体中文](./README_CN.md)

**predixy-rs** is a full-featured, pure-Rust (Tokio) rewrite of the classic C++ Redis proxy **[Predixy](https://github.com/joyieldInc/predixy)**. It keeps **100% configuration compatibility** with original Predixy `.conf` files while adding native **Redis 7 (RESP2 & RESP3)** support, human-readable categorized operational logs, a zero-zombie built-in healthcheck probe, and Prometheus observability.

---

## Attribution & License

- **Author**: Google Gemini (Antigravity)
- **Upstream Reference**: Inspired by and configuration-compatible with [joyieldInc/predixy](https://github.com/joyieldInc/predixy) (originally licensed under the **BSD 3-Clause License**).
- **License**: Released under the **BSD 3-Clause License** to honor and remain aligned with the original project.

---

## Key Features

1. **100% Architecture & Config Compatibility**
   - **`StandaloneServerPool`**: Fixed master/replica or Sentinel-backed sharding (`crc16` / `atol` / `fnv1a64` / `crc32` / `murmur` with `modula` / `random` / `ketama` consistent hashing).
   - **`SentinelServerPool`**: Dual-guard Sentinel Pub/Sub subscription + periodic polling, read/write priority routing with graceful fallback, and automatic `-READONLY` topology refresh & retry.
   - **`ClusterServerPool`**: 16,384-slot routing, transparent `MOVED` / `ASK` redirection, IPv4/IPv6/hostname `CLUSTER NODES` parsing, cross-slot `MGET` / `MSET` / `DEL` / `EXISTS` / `TOUCH` scatter-gather, and 128-bit aggregated `SCAN` cursor.
   - **Full Feature Set**: `DataCenter` proximity read weights, `Authority` (`read` / `write` / `admin` + `KeyPrefix` / `ReadKeyPrefix` / `WriteKeyPrefix`), `CustomCommand`, `LatencyMonitor`, and `CONFIG GET/SET/RESETSTAT`.
2. **Native Redis 7 (RESP2 & RESP3) & GUI Client Compatibility**
   - Zero-copy RESP2 + RESP3 + Inline codec with strict out-of-band Push (`>`) frame isolation.
   - Full support for `HELLO 2` / `HELLO 3` (`AUTH [username] password`, `SETNAME`), `CLIENT SETINFO`, `COMMAND` (245 Redis 6/7 command specs), and backend-probed `INFO` (exposes the real backend `redis_version`, e.g., `7.4.11`, fixing GUI tools like Navicat showing `6.0.0`).
   - Isolated state machines for `MULTI`/`EXEC`/`WATCH`, `SUBSCRIBE`/`PSUBSCRIBE`/`SSUBSCRIBE`, blocking commands (`BLPOP`/`BRPOP`/`BLMOVE`/`BZMPOP`/`XREAD BLOCK`), and Redis 7 Functions (`FUNCTION`/`FCALL`/`FCALL_RO`).
3. **Non-DB-0 Outage Auto-Recovery**
   - Even when applications exclusively use non-zero databases (e.g., `SELECT 6`), backend failure circuit-breaking runs an independent DB 0 recovery probe and automatically flushes stale connections once the backend recovers.
4. **Zero-Zombie Health Probe & Observability**
   - Built-in `predixy-rs --healthcheck 127.0.0.1:7617` (supports `PREDIXY_HEALTHCHECK_PASSWORD` env var and unauthenticated `NOAUTH` detection) — no BusyBox `timeout` or `nc` needed inside containers.
   - Optional `MetricsBind 0.0.0.0:9121` exposes Prometheus `/metrics` and `/healthz`.
   - Categorized SRE logs with loopback probe silencing (`ProbeSilent true`) and periodic status heartbeats (`StatusLogInterval 300s`).

---

## Quick Start

### Build from Source
```bash
cargo build --release
./target/release/predixy-rs --check-config ./conf/predixy.conf
./target/release/predixy-rs ./conf/predixy.conf
```

### Pull Prebuilt Image or Build with Docker
```bash
# Pull multi-arch image (linux/amd64 & linux/arm64) from GHCR
docker pull ghcr.io/liufumingbaba/predixy-rs:latest

# Or build locally
docker build -t predixy-rs:1.0.0 .

# Validate configuration before starting
docker run --rm --entrypoint /usr/local/bin/predixy-rs \
  -v $(pwd)/conf:/etc/predixy:ro \
  ghcr.io/liufumingbaba/predixy-rs:latest --check-config /etc/predixy/predixy.conf

# Start with Docker Compose
docker compose -f compose.yaml up -d
```

> Tip for users in mainland China: you can pass `--build-arg CARGO_MIRROR="sparse+https://rsproxy.cn/index/"` to `docker build` to accelerate crate downloads.

### Optional New Configuration Directives
Fully backward-compatible with legacy `predixy.conf`:
```conf
# Enable Prometheus /metrics and /healthz endpoint (disabled by default)
MetricsBind 0.0.0.0:9121
MetricsPath /metrics

# Silence high-frequency loopback healthcheck logs (default: true)
ProbeSilent true

# Periodic operational status heartbeat interval (default: 300s; set 0 to disable)
StatusLogInterval 300s

# Slow command warning threshold in milliseconds (default: 100)
SlowLogThresholdMs 100
```

---

## Testing

- **Unit tests** (62 tests):
  ```bash
  cargo test --lib --bins
  cargo clippy --lib --bins -- -D warnings
  ```
- **End-to-End Redis 7 suite**: See [`tests/e2e_redis7_suite.py`](./tests/e2e_redis7_suite.py) covering RESP2/RESP3, Navicat handshake, DB 6 outage auto-recovery, 3-node Sentinel failover, 3-shard Cluster cross-slot/SCAN, and zero-zombie `--healthcheck` verification.

## License

Licensed under the **[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)** (`LicenseRef-MITNC-1.0`).
