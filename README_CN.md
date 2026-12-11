# predixy-rs v1.0.0（Rust 全量重写 · Redis 7 / RESP2 & RESP3 高性能代理）

[![CI](https://github.com/liufumingbaba/predixy-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/liufumingbaba/predixy-rs/actions/workflows/ci.yml)
[![License: BSD-3-Clause](https://img.shields.io/badge/License-BSD%203--Clause-blue.svg)](https://opensource.org/licenses/BSD-3-Clause)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-orange.svg)](https://www.rust-lang.org/)

[English](./README.md) | 简体中文

`predixy-rs` 是使用纯 Rust（Tokio 异步运行时）对原版 C++ **[Predixy](https://github.com/joyieldInc/predixy)** 进行的**全量重写与现代化升级版**，100% 保留原有 `.conf` 配置风格，同时全面适配 **Redis 7（RESP2 & RESP3）**、提供**运维一眼看懂的中文分类日志**、内置**零僵尸健康探针**与 **Prometheus 监控端点**。

---

## 作者与开源致谢

- **作者**：Google Gemini (Antigravity)
- **致谢与引用**：本项目设计理念与配置语法参考并兼容原版 C++ 项目 [joyieldInc/predixy](https://github.com/joyieldInc/predixy)（BSD 3-Clause License）。
- **开源协议**：沿用 **BSD 3-Clause License**。

---

## 核心特性

1. **100% 全模式架构覆盖**：
   - `StandaloneServerPool`（`fixed` 固定主从 / `sentinel` 模式，支持 `crc16`/`atol`/`fnv1a64`/`crc32`/`murmur` + `modula`/`random`/`ketama` 一致性哈希分片）
   - `SentinelServerPool`（Sentinel Pub/Sub 实时监听 + 定时轮询双保险、主从读写优先级与降级、`-READONLY` 自动刷新重试）
   - `ClusterServerPool`（16384 槽位表、`MOVED`/`ASK` 自动透明重定向、`CLUSTER NODES` 兼容 IPv4/IPv6/Hostname 解析、跨槽 `MGET`/`MSET`/`DEL`/`EXISTS`/`TOUCH` 拆分聚合、128 位聚合 `SCAN` 游标）
   - `DataCenter` 多机房就近读权重路由、`Authority`（多密码 + `read`/`write`/`admin` + `KeyPrefix`/`ReadKeyPrefix`/`WriteKeyPrefix`）、`CustomCommand`、`LatencyMonitor`、`CONFIG GET/SET/RESETSTAT`
2. **原生适配 Redis 7（RESP2 & RESP3）与 GUI 客户端**：
   - 零拷贝 RESP2 + RESP3 + Inline 编解码器，严格隔离带外 Push（`>`）帧。
   - 完整支持 `HELLO 2` / `HELLO 3`（含 `AUTH [username] password`、`SETNAME`）、`CLIENT SETINFO`、`COMMAND`（245 条 Redis 6/7 命令元数据）、`INFO`（自动探测并输出后端真实 `redis_version`，如 `7.4.11`，彻底解决 Navicat 显示 `6.0.0` 的问题）。
   - 独立状态机隔离 `MULTI`/`EXEC`/`WATCH`、`SUBSCRIBE`/`PSUBSCRIBE`/`SSUBSCRIBE`、`BLPOP`/`BRPOP`/`BLMOVE`/`BZMPOP`/`XREAD BLOCK` 与 Redis 7 `FUNCTION`/`FCALL`/`FCALL_RO`。
3. **非 DB 0 故障自愈**：
   - 无论业务是否访问 DB 0（例如全程只用 `SELECT 6`），后端故障熔断后均由独立 DB 0 探针周期性检测恢复，恢复后自动清零旧连接并恢复业务流量，无需重启代理。
4. **人类可读中文运维日志**：
   - 清晰分类：`[启动]`、`[配置]`、`[鉴权]`、`[后端故障]`、`[后端恢复]`、`[哨兵切换]`、`[集群槽位]`、`[连接异常]`、`[慢查询]`、`[配置变更]`、`[关停]`。
   - 异常与告警附带精确节点地址与**排查建议**；默认 `ProbeSilent true` 静默本地高频健康探针，杜绝刷屏。
5. **零僵尸容器运行与可观测性**：
   - 内置 `predixy-rs --healthcheck 127.0.0.1:7617`（无需 `nc`/BusyBox `timeout`），无密码模式下自动识别 `+PONG` 与 `-NOAUTH`。
   - 可选配置 `MetricsBind 0.0.0.0:9121` 开启 Prometheus `/metrics` 与 `/healthz`。

---

## 快速上线（零修改兼容现有 `/usr/local/predixy/conf`）

### 1. 拉取预构建镜像或本地构建
```bash
# 直接拉取 GHCR 多架构镜像（自动匹配 linux/amd64 与 linux/arm64）
docker pull ghcr.io/liufumingbaba/predixy-rs:latest

# 或本地 Rust 编译 / Docker 构建（国内环境可加 --build-arg CARGO_MIRROR="sparse+https://rsproxy.cn/index/"）
cargo build --release
docker build -t predixy-rs:1.0.0 .
```

### 2. 上线前配置预检（不启动服务）
```bash
docker run --rm --entrypoint /usr/local/bin/predixy-rs \
  -v /usr/local/predixy/conf:/etc/predixy:ro \
  predixy-rs:1.0.0 --check-config /etc/predixy/predixy.conf
```

### 3. 启动服务（使用随附 `compose.yaml`）
```bash
# 建议先在备机（BACKUP）切换并观察，确认健康后再切主机（MASTER）
docker compose -f compose.yaml up -d
docker logs -f predixy
```

### 4. 可选新增配置项（写在 `predixy.conf` 中，完全兼容旧配置）
```conf
# 开启 Prometheus /metrics 与 /healthz 监控端点（默认不开启）
MetricsBind 0.0.0.0:9121
MetricsPath /metrics

# 静默本地回环高频健康检查连接日志（默认 true）
ProbeSilent true

# 定时输出 [运行状态] 心跳摘要间隔（默认 300s，支持 60s/5m，设为 0 关闭）
StatusLogInterval 300s

# 慢查询告警阈值（毫秒，默认 100）
SlowLogThresholdMs 100
```
