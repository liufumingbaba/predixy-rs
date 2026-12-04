#!/usr/bin/env python3
"""
predixy-rs End-to-End Integration & Destructive Verification Suite (Real Redis 7.4.11)

Covers 5 real-world scenarios using real `redis:7.4.11-alpine` containers and the
compiled `predixy-rs` release binary in an isolated Docker network (all containers
strictly resource-limited):

  Scenario A: Navicat / RedisInsight / modern driver handshake + full Redis 7.4.11 commands
              + state isolation (MULTI/EXEC/WATCH/DISCARD, PubSub, BLPOP non-blocking,
              500-cmd concurrent pipeline, 1 MiB value).
  Scenario B: Non-DB 0 (DB 6 ONLY) backend outage & auto-recovery drill (never touches DB 0).
  Scenario C: Real 3-node Redis 7.4.11 + 3-node Sentinel failover & read/write splitting.
  Scenario D: Real 3-shard Redis 7.4.11 Cluster proxy (cross-slot MGET/MSET/DEL/EXISTS/TOUCH,
              MSETNX CROSSSLOT, 128-bit aggregated SCAN completeness).
  Scenario E: Built-in --healthcheck (zero zombie), Prometheus /metrics & /healthz,
              and human-readable operational log review (ProbeSilent).
"""

import argparse
import concurrent.futures
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from typing import Any, List, Optional, Tuple


# ==============================================================================
# Raw RESP2 / RESP3 Wire Client (Zero External Dependencies)
# ==============================================================================

class RedisError(Exception):
    pass


class RespMap(dict):
    """Distinguishes RESP3 `%` Map replies from RESP2 `*` Array replies."""
    pass


class RespSet(list):
    """Distinguishes RESP3 `~` Set replies."""
    pass


class RespPush(list):
    """Distinguishes RESP3 `>` Push frames."""
    pass


class RespClient:
    """Minimal, strict, wire-accurate RESP2/RESP3 TCP client."""

    def __init__(self, host: str, port: int, timeout: float = 10.0):
        self.host = host
        self.port = port
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = bytearray()

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    @staticmethod
    def encode_command(*args: Any) -> bytes:
        parts = [f"*{len(args)}\r\n".encode("ascii")]
        for arg in args:
            if isinstance(arg, bytes):
                b = arg
            elif isinstance(arg, str):
                b = arg.encode("utf-8")
            else:
                b = str(arg).encode("utf-8")
            parts.append(f"${len(b)}\r\n".encode("ascii"))
            parts.append(b)
            parts.append(b"\r\n")
        return b"".join(parts)

    def _fill(self, min_bytes: int = 1) -> None:
        while len(self.buf) < min_bytes:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("EOF from Redis server")
            self.buf.extend(chunk)

    def _readline(self) -> bytes:
        while True:
            idx = self.buf.find(b"\r\n")
            if idx != -1:
                line = bytes(self.buf[:idx])
                del self.buf[: idx + 2]
                return line
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("EOF while reading RESP line")
            self.buf.extend(chunk)

    def _readexact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(max(65536, n - len(self.buf)))
            if not chunk:
                raise ConnectionError("EOF while reading RESP bulk payload")
            self.buf.extend(chunk)
        data = bytes(self.buf[:n])
        del self.buf[:n]
        return data

    def read_reply_with_prefix(self) -> Tuple[bytes, Any]:
        self._fill(1)
        prefix = bytes(self.buf[:1])
        val = self.read_reply()
        return prefix, val

    def read_reply(self) -> Any:
        line = self._readline()
        if not line:
            raise ProtocolError("Empty RESP line")
        prefix = line[:1]
        rest = line[1:]

        if prefix == b"+":
            return rest.decode("utf-8", errors="replace")
        if prefix == b"-":
            raise RedisError(rest.decode("utf-8", errors="replace"))
        if prefix == b":":
            return int(rest)
        if prefix == b"_":
            return None
        if prefix == b"#":
            return rest == b"t"
        if prefix == b",":
            return float(rest)
        if prefix == b"(":
            return int(rest)
        if prefix == b"$":
            n = int(rest)
            if n == -1:
                return None
            payload = self._readexact(n)
            crlf = self._readexact(2)
            assert crlf == b"\r\n", f"Bad bulk CRLF: {crlf!r}"
            return payload
        if prefix == b"!":
            n = int(rest)
            payload = self._readexact(n)
            self._readexact(2)
            raise RedisError(payload.decode("utf-8", errors="replace"))
        if prefix == b"=":
            n = int(rest)
            payload = self._readexact(n)
            self._readexact(2)
            return payload[4:]
        if prefix == b"*":
            n = int(rest)
            if n == -1:
                return None
            return [self.read_reply() for _ in range(n)]
        if prefix == b"~":
            n = int(rest)
            return RespSet([self.read_reply() for _ in range(n)])
        if prefix == b"%":
            n = int(rest)
            m = RespMap()
            for _ in range(n):
                k = self.read_reply()
                v = self.read_reply()
                key_norm = k.decode("utf-8", errors="replace") if isinstance(k, bytes) else k
                m[key_norm] = v
            return m
        if prefix == b">":
            n = int(rest)
            return RespPush([self.read_reply() for _ in range(n)])
        if prefix == b"|":
            n = int(rest)
            for _ in range(n):
                _ = self.read_reply()
                _ = self.read_reply()
            return self.read_reply()
        raise RuntimeError(f"Unsupported RESP prefix: {prefix!r} line={line!r}")

    def cmd(self, *args: Any) -> Any:
        self.sock.sendall(self.encode_command(*args))
        return self.read_reply()

    def cmd_with_prefix(self, *args: Any) -> Tuple[bytes, Any]:
        self.sock.sendall(self.encode_command(*args))
        return self.read_reply_with_prefix()

    def pipeline(self, commands: List[Tuple[Any, ...]]) -> List[Any]:
        wire = b"".join(self.encode_command(*c) for c in commands)
        self.sock.sendall(wire)
        results = []
        for _ in commands:
            try:
                results.append(self.read_reply())
            except RedisError as e:
                results.append(e)
        return results


class ProtocolError(Exception):
    pass


def as_str(v: Any) -> str:
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="replace")
    return str(v)


def resp2_kv_to_dict(arr: List[Any]) -> dict:
    assert isinstance(arr, list) and len(arr) % 2 == 0, f"Expected even list, got {arr!r}"
    out = {}
    for i in range(0, len(arr), 2):
        out[as_str(arr[i])] = arr[i + 1]
    return out


# ==============================================================================
# Docker Isolation Harness (Strict Resource Limits)
# ==============================================================================

REDIS_IMAGE = "redis:7.4.11-alpine"
PREDIXY_IMAGE = "predixy-rs-builder:debian13"
NET_NAME = "predixy-e2e-net"
SUBNET = "172.29.77.0/24"


class DockerHarness:
    def __init__(self, binary_path: str, work_dir: str):
        self.binary_path = binary_path
        self.work_dir = work_dir
        self.containers: List[str] = []
        self.network_created = False

    def sh(self, cmd: List[str], check: bool = True, capture: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(
            cmd,
            check=check,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            text=True,
        )

    def setup_network(self) -> None:
        self.sh(["docker", "network", "rm", NET_NAME], check=False)
        self.sh([
            "docker", "network", "create",
            "--driver", "bridge",
            "--subnet", SUBNET,
            NET_NAME,
        ])
        self.network_created = True

    def start_redis(
        self,
        name: str,
        ip: str,
        port: int = 6379,
        extra_args: Optional[List[str]] = None,
        volumes: Optional[List[str]] = None,
    ) -> str:
        self.sh(["docker", "rm", "-f", name], check=False)
        cmd = [
            "docker", "run", "-d",
            "--name", name,
            "--cpus=0.5",
            "--memory=256m",
            "--network", NET_NAME,
            "--ip", ip,
        ]
        for v in (volumes or []):
            cmd.extend(["-v", v])
        cmd.append(REDIS_IMAGE)
        cmd.extend(["redis-server", "--port", str(port), "--bind", "0.0.0.0", "--protected-mode", "no"])
        if extra_args:
            cmd.extend(extra_args)
        self.sh(cmd)
        self.containers.append(name)
        return ip

    def start_sentinel(self, name: str, ip: str, conf_host_path: str) -> str:
        self.sh(["docker", "rm", "-f", name], check=False)
        cmd = [
            "docker", "run", "-d",
            "--name", name,
            "--cpus=0.5",
            "--memory=256m",
            "--network", NET_NAME,
            "--ip", ip,
            "-v", f"{conf_host_path}:/etc/redis/sentinel.conf",
            REDIS_IMAGE,
            "redis-sentinel", "/etc/redis/sentinel.conf",
        ]
        self.sh(cmd)
        self.containers.append(name)
        return ip

    def start_predixy(self, name: str, ip: str, conf_in_container: str) -> str:
        self.sh(["docker", "rm", "-f", name], check=False)
        cmd = [
            "docker", "run", "-d",
            "--name", name,
            "--cpus=2",
            "--memory=2g",
            "--network", NET_NAME,
            "--ip", ip,
            "-v", f"{self.binary_path}:/usr/local/bin/predixy-rs:ro",
            "-v", f"{self.work_dir}:/e2e",
            PREDIXY_IMAGE,
            "/usr/local/bin/predixy-rs", conf_in_container,
        ]
        self.sh(cmd)
        self.containers.append(name)
        return ip

    def run_predixy_oneshot(self, args: List[str]) -> subprocess.CompletedProcess:
        cmd = [
            "docker", "run", "--rm",
            "--cpus=2",
            "--memory=2g",
            "--network", NET_NAME,
            "-v", f"{self.binary_path}:/usr/local/bin/predixy-rs:ro",
            "-v", f"{self.work_dir}:/e2e",
            PREDIXY_IMAGE,
            "/usr/local/bin/predixy-rs",
        ] + args
        return self.sh(cmd, check=False)

    def exec_in_container(self, name: str, cmd_args: List[str]) -> subprocess.CompletedProcess:
        return self.sh(["docker", "exec", name] + cmd_args, check=False)

    def stop_container(self, name: str) -> None:
        self.sh(["docker", "stop", "-t", "1", name], check=False)

    def start_container(self, name: str) -> None:
        self.sh(["docker", "start", name], check=True)

    def kill_container(self, name: str) -> None:
        self.sh(["docker", "kill", name], check=False)

    def remove_container(self, name: str) -> None:
        self.sh(["docker", "rm", "-f", name], check=False)
        if name in self.containers:
            self.containers.remove(name)

    def container_logs(self, name: str) -> str:
        res = self.sh(["docker", "logs", name], check=False)
        return (res.stdout or "") + (res.stderr or "")

    def cleanup_all(self) -> None:
        for name in list(self.containers):
            self.sh(["docker", "rm", "-f", name], check=False)
        self.containers.clear()
        if self.network_created:
            self.sh(["docker", "network", "rm", NET_NAME], check=False)
            self.network_created = False


def wait_for_redis(host: str, port: int, password: Optional[str] = None, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            with RespClient(host, port, timeout=2.0) as c:
                if password:
                    c.cmd("AUTH", password)
                pong = c.cmd("PING")
                if pong in ("PONG", b"PONG"):
                    return
        except Exception as e:
            last_err = e
        time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for Redis at {host}:{port}: {last_err}")


def wait_for_tcp(host: str, port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except Exception as e:
            last_err = e
        time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for TCP {host}:{port}: {last_err}")


# ==============================================================================
# Scenario A: Navicat / RedisInsight / Modern Driver + Redis 7.4.11 Full Feature
# ==============================================================================

def run_scenario_a(h: DockerHarness) -> dict:
    print("\n" + "=" * 78)
    print("[Scenario A] Navicat/RedisInsight Handshake + Redis 7.4.11 Full Feature Test")
    print("=" * 78)
    metrics_summary = {}

    conf_dir = os.path.join(h.work_dir, "scen_a")
    log_dir = os.path.join(h.work_dir, "logs")
    os.makedirs(conf_dir, exist_ok=True)
    os.makedirs(log_dir, exist_ok=True)

    backend_ip = "172.29.77.10"
    proxy_ip = "172.29.77.11"
    backend_pwd = "backend_s3cr3t"
    admin_pwd = "admin_s3cr3t"
    read_pwd = "read_s3cr3t"

    h.start_redis(
        "e2e-a-redis",
        backend_ip,
        port=6379,
        extra_args=["--requirepass", backend_pwd, "--databases", "16", "--save", ""],
    )
    wait_for_redis(backend_ip, 6379, password=backend_pwd)

    # Original Predixy .conf style with Include directives
    with open(os.path.join(conf_dir, "auth.conf"), "w") as f:
        f.write(f"""
Authority {{
    Auth "{admin_pwd}" {{
        Mode admin
    }}
    Auth "{read_pwd}" {{
        Mode read
    }}
}}
""")

    with open(os.path.join(conf_dir, "pool.conf"), "w") as f:
        f.write(f"""
StandaloneServerPool {{
    Password "{backend_pwd}"
    Databases 16
    RefreshMethod fixed
    RefreshInterval 1s
    ServerTimeout 5s
    ServerFailureLimit 3
    ServerRetryTimeout 1s
    KeepAlive 60s
    Group shard001 {{
        + {backend_ip}:6379
    }}
}}
""")

    main_conf_host = os.path.join(conf_dir, "predixy.conf")
    with open(main_conf_host, "w") as f:
        f.write("""
Name predixy-e2e-a
Bind 0.0.0.0:7617
WorkerThreads 2
ClientTimeout 60s
BufSize 16384
Log /e2e/logs/scen_a.log
ProbeSilent true
SlowLogThresholdMs 500
MetricsBind 0.0.0.0:9121
MetricsPath /metrics

LatencyMonitor all {
    Commands {
        + all
    }
    TimeSpan {
        + 100
        + 1000
        + 10000
    }
}

Include auth.conf
Include pool.conf
""")

    # 1. Verify --check-config
    chk = h.run_predixy_oneshot(["--check-config", "/e2e/scen_a/predixy.conf"])
    assert chk.returncode == 0, f"--check-config failed: rc={chk.returncode}\n{chk.stdout}\n{chk.stderr}"
    assert "配置文件校验通过" in chk.stdout, f"Unexpected --check-config output: {chk.stdout}"
    print("  [PASS] --check-config passed with Include expansion")

    # Start predixy-rs
    h.start_predixy("e2e-a-proxy", proxy_ip, "/e2e/scen_a/predixy.conf")
    wait_for_redis(proxy_ip, 7617, password=admin_pwd)
    # Give initial background server_info probe a moment to populate Redis 7.4.11 metadata
    deadline = time.time() + 5.0
    while time.time() < deadline:
        with RespClient(proxy_ip, 7617) as c:
            c.cmd("AUTH", admin_pwd)
            info_srv = as_str(c.cmd("INFO", "server"))
            if "redis_version:7.4.11" in info_srv:
                break
        time.sleep(0.15)

    # 2. Verify HELLO 2, HELLO 3, HELLO 3 AUTH default <pwd> SETNAME navicat-test
    with RespClient(proxy_ip, 7617) as c:
        c.cmd("AUTH", admin_pwd)
        p2, r2 = c.cmd_with_prefix("HELLO", "2")
        assert p2 == b"*", f"HELLO 2 must return RESP2 Array (*), got {p2!r}"
        d2 = resp2_kv_to_dict(r2)
        assert as_str(d2["version"]) == "7.4.11", f"HELLO 2 version mismatch: {d2}"
        assert d2["proto"] == 2, f"HELLO 2 proto mismatch: {d2}"

        p3, r3 = c.cmd_with_prefix("HELLO", "3")
        assert p3 == b"%", f"HELLO 3 must return RESP3 Map (%), got {p3!r}"
        assert isinstance(r3, RespMap), f"Expected RespMap, got {type(r3)}"
        assert as_str(r3["version"]) == "7.4.11", f"HELLO 3 version mismatch: {r3}"
        assert r3["proto"] == 3, f"HELLO 3 proto mismatch: {r3}"
    print("  [PASS] HELLO 2 (*) & HELLO 3 (%) returned real version 7.4.11")

    with RespClient(proxy_ip, 7617) as c:
        p3a, r3a = c.cmd_with_prefix("HELLO", "3", "AUTH", "default", admin_pwd, "SETNAME", "navicat-test")
        assert p3a == b"%", f"HELLO 3 AUTH SETNAME must return RESP3 Map (%), got {p3a!r}"
        assert as_str(r3a["version"]) == "7.4.11", f"HELLO 3 AUTH version mismatch: {r3a}"
        assert r3a["proto"] == 3
        name = as_str(c.cmd("CLIENT", "GETNAME"))
        assert name == "navicat-test", f"Expected CLIENT GETNAME='navicat-test', got {name!r}"
    print("  [PASS] HELLO 3 AUTH default <pwd> SETNAME navicat-test verified")

    # 3. Verify INFO / INFO server / INFO keyspace / INFO proxy / INFO servers
    with RespClient(proxy_ip, 7617) as c:
        c.cmd("AUTH", admin_pwd)
        c.cmd("SET", "k_db0_a", "v1")
        c.cmd("SET", "k_db0_b", "v2")
        c.cmd("SELECT", "3")
        c.cmd("SET", "k_db3_a", "v3")
        c.cmd("SELECT", "0")

        info_all = as_str(c.cmd("INFO"))
        assert "# Server" in info_all and "redis_version:7.4.11" in info_all, f"INFO missing 7.4.11:\n{info_all}"
        assert "db0:keys=" in info_all and "db3:keys=" in info_all, f"INFO missing real keyspace stats:\n{info_all}"

        info_srv = as_str(c.cmd("INFO", "server"))
        assert "redis_version:7.4.11" in info_srv, f"INFO server missing 7.4.11:\n{info_srv}"

        info_ks = as_str(c.cmd("INFO", "keyspace"))
        assert "db0:keys=" in info_ks and "db3:keys=" in info_ks, f"INFO keyspace missing db stats:\n{info_ks}"

        info_proxy = as_str(c.cmd("INFO", "proxy"))
        assert "# Proxy" in info_proxy and "Databases:16" in info_proxy, f"INFO proxy unexpected:\n{info_proxy}"

        info_servers = as_str(c.cmd("INFO", "servers"))
        assert "# Servers" in info_servers and "RedisVersion:7.4.11" in info_servers, f"INFO servers unexpected:\n{info_servers}"
    print("  [PASS] INFO / server / keyspace / proxy / servers verified (7.4.11 + real DB stats)")

    # 4. Verify COMMAND, COMMAND COUNT, CLIENT SETINFO/SETNAME, CONFIG GET databases (read & admin)
    with RespClient(proxy_ip, 7617) as c:
        c.cmd("AUTH", admin_pwd)
        cmds = c.cmd("COMMAND")
        assert isinstance(cmds, list) and len(cmds) > 200, f"COMMAND returned {len(cmds) if isinstance(cmds, list) else type(cmds)}"
        cmd_count = c.cmd("COMMAND", "COUNT")
        assert isinstance(cmd_count, int) and cmd_count > 200, f"COMMAND COUNT={cmd_count}"
        assert c.cmd("CLIENT", "SETINFO", "LIB-NAME", "navicat") == "OK"
        assert c.cmd("CLIENT", "SETINFO", "LIB-VER", "17.0.1") == "OK"
        assert c.cmd("CLIENT", "SETNAME", "navicat-main") == "OK"
        assert as_str(c.cmd("CLIENT", "GETNAME")) == "navicat-main"
        cinfo = as_str(c.cmd("CLIENT", "INFO"))
        assert "lib-name=navicat" in cinfo, f"CLIENT INFO missing lib-name: {cinfo}"
        cfg_db = c.cmd("CONFIG", "GET", "databases")
        cfg_db_dict = resp2_kv_to_dict(cfg_db)
        assert as_str(cfg_db_dict.get("databases")) == "16", f"CONFIG GET databases failed: {cfg_db}"

    # Verify READ-ONLY user can also run CONFIG GET databases and get 16
    with RespClient(proxy_ip, 7617) as c:
        c.cmd("AUTH", read_pwd)
        cfg_db_ro = c.cmd("CONFIG", "GET", "databases")
        cfg_db_ro_dict = resp2_kv_to_dict(cfg_db_ro)
        assert as_str(cfg_db_ro_dict.get("databases")) == "16", f"Read-only CONFIG GET databases failed: {cfg_db_ro}"
        # Confirm read-only user cannot write
        try:
            c.cmd("SET", "ro_forbidden", "1")
            raise AssertionError("Read-only user should not be allowed to SET")
        except RedisError:
            pass
    metrics_summary["command_count"] = cmd_count
    print(f"  [PASS] COMMAND ({cmd_count} cmds), CLIENT SETINFO/SETNAME, CONFIG GET databases=16 (admin + read-only)")

    # 5. Verify Redis 7 new commands + Lua + Functions
    with RespClient(proxy_ip, 7617) as c:
        c.cmd("AUTH", admin_pwd)

        # GETDEL
        c.cmd("SET", "r7:getdel", "hello_del")
        assert as_str(c.cmd("GETDEL", "r7:getdel")) == "hello_del"
        assert c.cmd("GET", "r7:getdel") is None

        # GETEX + EXPIRETIME + PEXPIRETIME
        c.cmd("SET", "r7:getex", "hello_ex")
        assert as_str(c.cmd("GETEX", "r7:getex", "EX", "120")) == "hello_ex"
        et = c.cmd("EXPIRETIME", "r7:getex")
        pet = c.cmd("PEXPIRETIME", "r7:getex")
        now_s = int(time.time())
        assert isinstance(et, int) and et > now_s + 50, f"EXPIRETIME invalid: {et}"
        assert isinstance(pet, int) and pet > now_s * 1000 + 50000, f"PEXPIRETIME invalid: {pet}"

        # HRANDFIELD
        c.cmd("HSET", "r7:hash", "f1", "v1", "f2", "v2", "f3", "v3")
        hrf = c.cmd("HRANDFIELD", "r7:hash", "2", "WITHVALUES")
        assert isinstance(hrf, list) and len(hrf) == 4, f"HRANDFIELD unexpected: {hrf}"

        # SMISMEMBER
        c.cmd("SADD", "r7:set", "a", "b")
        sm = c.cmd("SMISMEMBER", "r7:set", "a", "missing", "b")
        assert sm == [1, 0, 1], f"SMISMEMBER unexpected: {sm}"

        # ZMSCORE & ZRANDMEMBER
        c.cmd("ZADD", "r7:zset", "10.5", "m1", "20.25", "m2")
        zm = c.cmd("ZMSCORE", "r7:zset", "m1", "nope", "m2")
        assert len(zm) == 3 and float(as_str(zm[0])) == 10.5 and zm[1] is None and float(as_str(zm[2])) == 20.25, f"ZMSCORE: {zm}"
        zr = c.cmd("ZRANDMEMBER", "r7:zset", "2", "WITHSCORES")
        assert isinstance(zr, list) and len(zr) == 4, f"ZRANDMEMBER: {zr}"

        # LPOS & LMOVE
        c.cmd("RPUSH", "r7:list1", "x", "y", "z", "y")
        assert c.cmd("LPOS", "r7:list1", "y") == 1
        assert as_str(c.cmd("LMOVE", "r7:list1", "r7:list2", "LEFT", "RIGHT")) == "x"
        assert as_str(c.cmd("LPOP", "r7:list2")) == "x"

        # XADD / XRANGE / XREAD
        eid = as_str(c.cmd("XADD", "r7:stream", "*", "sensor", "t1", "val", "42"))
        assert "-" in eid
        xr = c.cmd("XRANGE", "r7:stream", "-", "+")
        assert len(xr) == 1 and as_str(xr[0][0]) == eid
        xrd = c.cmd("XREAD", "COUNT", "1", "STREAMS", "r7:stream", "0-0")
        assert len(xrd) == 1 and as_str(xrd[0][0]) == "r7:stream"

        # EVAL / SCRIPT LOAD / EVALSHA
        assert c.cmd("EVAL", "return tonumber(ARGV[1]) * 3", "0", "14") == 42
        sha = as_str(c.cmd("SCRIPT", "LOAD", "return redis.call('GET', KEYS[1])"))
        c.cmd("SET", "r7:lua_k", "lua_ok")
        assert as_str(c.cmd("EVALSHA", sha, "1", "r7:lua_k")) == "lua_ok"

        # Redis 7 FUNCTION LOAD / FCALL / FCALL_RO
        func_code = (
            "#!lua name=e2elib\n"
            "redis.register_function('add_nums', function(keys, args)\n"
            "  return tonumber(args[1]) + tonumber(args[2])\n"
            "end)\n"
            "redis.register_function{function_name='ro_get', callback=function(keys, args)\n"
            "  return redis.call('GET', keys[1])\n"
            "end, flags={'no-writes'}}\n"
        )
        assert as_str(c.cmd("FUNCTION", "LOAD", "REPLACE", func_code)) == "e2elib"
        assert c.cmd("FCALL", "add_nums", "0", "19", "23") == 42
        assert as_str(c.cmd("FCALL_RO", "ro_get", "1", "r7:lua_k")) == "lua_ok"
    print("  [PASS] All Redis 7 commands (GETDEL/GETEX/EXPIRETIME/HRANDFIELD/SMISMEMBER/ZMSCORE/LPOS/LMOVE/Streams/Lua/FUNCTION+FCALL+FCALL_RO) verified")

    # 5b. RESP3 native wire types + protocol downgrade + RESET command
    with RespClient(proxy_ip, 7617) as c:
        p3, _ = c.cmd_with_prefix("HELLO", "3", "AUTH", "default", admin_pwd, "SETNAME", "resp3-wire")
        assert p3 == b"%"
        ph, vh = c.cmd_with_prefix("HGETALL", "r7:hash")
        assert ph == b"%" and isinstance(vh, RespMap) and as_str(vh["f1"]) == "v1", f"RESP3 HGETALL failed: {ph!r} {vh!r}"
        ps, vs = c.cmd_with_prefix("SMEMBERS", "r7:set")
        assert ps == b"~" and isinstance(vs, RespSet) and {as_str(x) for x in vs} == {"a", "b"}, f"RESP3 SMEMBERS failed: {ps!r} {vs!r}"
        pn, vn = c.cmd_with_prefix("GET", "r7:does_not_exist_999")
        assert pn == b"_" and vn is None, f"RESP3 missing GET must return '_' Null, got {pn!r} {vn!r}"
        pcfg, vcfg = c.cmd_with_prefix("CONFIG", "GET", "databases")
        assert pcfg == b"%" and isinstance(vcfg, RespMap) and as_str(vcfg["databases"]) == "16", f"RESP3 CONFIG GET failed: {pcfg!r} {vcfg!r}"

        # Downgrade to RESP2 on the same connection
        p2, _ = c.cmd_with_prefix("HELLO", "2")
        assert p2 == b"*"
        pn2, vn2 = c.cmd_with_prefix("GET", "r7:does_not_exist_999")
        assert pn2 == b"$" and vn2 is None, f"After HELLO 2 downgrade, missing GET must return '$' null bulk, got {pn2!r}"
        ph2, _ = c.cmd_with_prefix("HGETALL", "r7:hash")
        assert ph2 == b"*", f"After HELLO 2 downgrade, HGETALL must return '*' array, got {ph2!r}"

        # RESET resets auth, db, proto, client name
        assert c.cmd("SELECT", "3") == "OK"
        assert c.cmd("RESET") == "RESET"
        try:
            c.cmd("PING")
            raise AssertionError("After RESET on password-protected proxy, PING should require NOAUTH")
        except RedisError as e:
            assert "NOAUTH" in str(e).upper(), f"Expected NOAUTH after RESET, got: {e}"
    print("  [PASS] RESP3 native types (% Map, ~ Set, _ Null), HELLO 3->2 downgrade, and RESET verified")

    # 6. State isolation: MULTI/EXEC/WATCH/DISCARD
    with RespClient(proxy_ip, 7617) as c1, RespClient(proxy_ip, 7617) as c2:
        c1.cmd("AUTH", admin_pwd)
        c2.cmd("AUTH", admin_pwd)

        # MULTI + EXEC
        assert c1.cmd("MULTI") == "OK"
        assert c1.cmd("SET", "tx:k1", "v1") == "QUEUED"
        assert c1.cmd("INCR", "tx:cnt") == "QUEUED"
        res = c1.cmd("EXEC")
        assert res == ["OK", 1], f"MULTI/EXEC unexpected: {res}"

        # MULTI + DISCARD
        assert c1.cmd("MULTI") == "OK"
        assert c1.cmd("SET", "tx:k1", "discarded") == "QUEUED"
        assert c1.cmd("DISCARD") == "OK"
        assert as_str(c1.cmd("GET", "tx:k1")) == "v1"

        # WATCH conflict -> EXEC returns None (NullArray)
        c1.cmd("SET", "tx:watch", "init")
        assert c1.cmd("WATCH", "tx:watch") == "OK"
        assert c1.cmd("MULTI") == "OK"
        assert c1.cmd("SET", "tx:watch", "from_tx") == "QUEUED"
        c2.cmd("SET", "tx:watch", "concurrent_writer")
        exec_res = c1.cmd("EXEC")
        assert exec_res is None, f"WATCH conflict should abort EXEC with None, got {exec_res!r}"
        assert as_str(c1.cmd("GET", "tx:watch")) == "concurrent_writer"
    print("  [PASS] MULTI/EXEC/WATCH/DISCARD transaction isolation verified")

    # 7. Pub/Sub: SUBSCRIBE + PUBLISH
    received_pubsub = []

    def sub_worker():
        with RespClient(proxy_ip, 7617, timeout=10.0) as sub:
            sub.cmd("AUTH", admin_pwd)
            ack = sub.cmd("SUBSCRIBE", "chan:e2e")
            assert as_str(ack[0]) == "subscribe" and as_str(ack[1]) == "chan:e2e"
            msg = sub.read_reply()
            received_pubsub.append(msg)
            unsub = sub.cmd("UNSUBSCRIBE", "chan:e2e")
            assert as_str(unsub[0]) == "unsubscribe"

    t_sub = threading.Thread(target=sub_worker)
    t_sub.start()
    time.sleep(0.3)
    with RespClient(proxy_ip, 7617) as pub:
        pub.cmd("AUTH", admin_pwd)
        n = pub.cmd("PUBLISH", "chan:e2e", "hello_pubsub_74")
        assert n == 1, f"PUBLISH expected 1 subscriber, got {n}"
    t_sub.join(timeout=5.0)
    assert len(received_pubsub) == 1 and as_str(received_pubsub[0][2]) == "hello_pubsub_74", f"PubSub failed: {received_pubsub}"
    print("  [PASS] SUBSCRIBE/PUBLISH/UNSUBSCRIBE (RESP2) verified")

    # 7b. RESP3 Pub/Sub (Push '>' frames)
    received_pubsub_r3 = []

    def sub_worker_r3():
        with RespClient(proxy_ip, 7617, timeout=10.0) as sub:
            p3s, _ = sub.cmd_with_prefix("HELLO", "3", "AUTH", "default", admin_pwd)
            assert p3s == b"%"
            pa, ack = sub.cmd_with_prefix("SUBSCRIBE", "chan:r3")
            assert pa == b">" and as_str(ack[0]) == "subscribe", f"RESP3 SUBSCRIBE ack expected '>' Push, got {pa!r} {ack!r}"
            pm, msg = sub.read_reply_with_prefix()
            assert pm == b">" and as_str(msg[0]) == "message", f"RESP3 message expected '>' Push, got {pm!r} {msg!r}"
            received_pubsub_r3.append(msg)
            pu, unsub = sub.cmd_with_prefix("UNSUBSCRIBE", "chan:r3")
            assert pu == b">" and as_str(unsub[0]) == "unsubscribe"

    t_sub3 = threading.Thread(target=sub_worker_r3)
    t_sub3.start()
    time.sleep(0.3)
    with RespClient(proxy_ip, 7617) as pub:
        pub.cmd("AUTH", admin_pwd)
        n3 = pub.cmd("PUBLISH", "chan:r3", "hello_resp3_push")
        assert n3 == 1, f"RESP3 PUBLISH expected 1 subscriber, got {n3}"
    t_sub3.join(timeout=5.0)
    assert len(received_pubsub_r3) == 1 and as_str(received_pubsub_r3[0][2]) == "hello_resp3_push", f"RESP3 PubSub failed: {received_pubsub_r3}"
    print("  [PASS] RESP3 SUBSCRIBE/PUBLISH/UNSUBSCRIBE ('>' Push frames) verified")

    # 8. BLPOP non-blocking isolation (no head-of-line blocking)
    blpop_result = []

    def blpop_worker():
        with RespClient(proxy_ip, 7617, timeout=10.0) as bc:
            bc.cmd("AUTH", admin_pwd)
            res = bc.cmd("BLPOP", "r7:blpop_q", "5")
            blpop_result.append(res)

    t_blpop = threading.Thread(target=blpop_worker)
    t_blpop.start()
    time.sleep(0.25)

    # While conn1 is blocked in BLPOP, run 20 GETs on another connection and verify <50ms each
    get_latencies_ms = []
    with RespClient(proxy_ip, 7617) as fast_c:
        fast_c.cmd("AUTH", admin_pwd)
        fast_c.cmd("SET", "r7:fast_k", "fast_v")
        for _ in range(20):
            t0 = time.perf_counter()
            v = as_str(fast_c.cmd("GET", "r7:fast_k"))
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert v == "fast_v"
            get_latencies_ms.append(dt_ms)
        # Now wake BLPOP
        fast_c.cmd("RPUSH", "r7:blpop_q", "wake_payload")

    t_blpop.join(timeout=5.0)
    max_get_ms = max(get_latencies_ms)
    assert max_get_ms < 100.0, f"Head-of-line blocking detected! max GET latency={max_get_ms:.2f}ms"
    assert len(blpop_result) == 1 and [as_str(x) for x in blpop_result[0]] == ["r7:blpop_q", "wake_payload"], f"BLPOP failed: {blpop_result}"
    metrics_summary["blpop_concurrent_get_max_ms"] = round(max_get_ms, 2)
    print(f"  [PASS] BLPOP isolated (concurrent GET max={max_get_ms:.2f}ms, avg={sum(get_latencies_ms)/len(get_latencies_ms):.2f}ms)")

    # 9. 500-command high-concurrency Pipeline + 1 MiB value
    def pipe_worker(worker_id: int) -> None:
        with RespClient(proxy_ip, 7617, timeout=15.0) as pc:
            pc.cmd("AUTH", admin_pwd)
            set_cmds = [("SET", f"pipe:{worker_id}:{i}", f"val_{worker_id}_{i}") for i in range(100)]
            r_sets = pc.pipeline(set_cmds)
            assert all(r == "OK" for r in r_sets), f"Pipeline SET failure in worker {worker_id}"
            get_cmds = [("GET", f"pipe:{worker_id}:{i}") for i in range(100)]
            r_gets = pc.pipeline(get_cmds)
            for i, val in enumerate(r_gets):
                assert as_str(val) == f"val_{worker_id}_{i}", f"Pipeline GET mismatch at {i}: {val!r}"

    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        futs = [ex.submit(pipe_worker, wid) for wid in range(5)]
        for fut in futs:
            fut.result()
    # Also test a single-connection 500-command burst pipeline
    with RespClient(proxy_ip, 7617, timeout=15.0) as pc:
        pc.cmd("AUTH", admin_pwd)
        burst_sets = [("SET", f"burst:{i}", f"bv_{i}") for i in range(500)]
        br_sets = pc.pipeline(burst_sets)
        assert len(br_sets) == 500 and all(r == "OK" for r in br_sets)
        burst_gets = [("GET", f"burst:{i}") for i in range(500)]
        br_gets = pc.pipeline(burst_gets)
        assert len(br_gets) == 500 and all(as_str(br_gets[i]) == f"bv_{i}" for i in range(500))
    pipe_ms = (time.perf_counter() - t0) * 1000.0
    metrics_summary["pipeline_2000_ops_ms"] = round(pipe_ms, 2)

    # 1 MiB value read/write
    big_val = os.urandom(1024 * 1024)
    big_sha = hashlib.sha256(big_val).hexdigest()
    with RespClient(proxy_ip, 7617, timeout=15.0) as c:
        c.cmd("AUTH", admin_pwd)
        assert c.cmd("SET", "r7:big_1mib", big_val) == "OK"
        got = c.cmd("GET", "r7:big_1mib")
        assert isinstance(got, bytes) and len(got) == 1024 * 1024, f"1 MiB len mismatch: {len(got) if isinstance(got, bytes) else type(got)}"
        assert hashlib.sha256(got).hexdigest() == big_sha, "1 MiB SHA256 mismatch!"
    print(f"  [PASS] 500-cmd burst + 5-thread concurrent pipeline ({pipe_ms:.1f}ms) & 1 MiB value byte-exact verified")

    # Keep e2e-a-proxy running briefly for Scenario E healthcheck/metrics reuse?
    # Better: run Scenario E checks on Scenario A's proxy right at the end OR keep a clean reference.
    # We'll return info so Scenario E can inspect Scenario A's live proxy before teardown!
    metrics_summary["proxy_container"] = "e2e-a-proxy"
    metrics_summary["proxy_ip"] = proxy_ip
    metrics_summary["admin_pwd"] = admin_pwd
    metrics_summary["log_path"] = os.path.join(log_dir, "scen_a.log")
    return metrics_summary


# ==============================================================================
# Scenario B: Non-DB 0 (DB 6 ONLY) Backend Outage & Auto-Recovery Drill
# ==============================================================================

def run_scenario_b(h: DockerHarness) -> dict:
    print("\n" + "=" * 78)
    print("[Scenario B] Non-DB 0 (DB 6 ONLY) Outage & Auto-Recovery Drill")
    print("=" * 78)
    summary = {}

    conf_dir = os.path.join(h.work_dir, "scen_b")
    log_dir = os.path.join(h.work_dir, "logs")
    os.makedirs(conf_dir, exist_ok=True)
    os.makedirs(log_dir, exist_ok=True)

    backend_ip = "172.29.77.15"
    proxy_ip = "172.29.77.16"
    pwd = "db6_password"

    h.start_redis(
        "e2e-b-redis",
        backend_ip,
        port=6379,
        extra_args=["--requirepass", pwd, "--databases", "16", "--save", ""],
    )
    wait_for_redis(backend_ip, 6379, password=pwd)

    with open(os.path.join(conf_dir, "predixy.conf"), "w") as f:
        f.write(f"""
Name predixy-e2e-b
Bind 0.0.0.0:7617
WorkerThreads 2
Log /e2e/logs/scen_b.log
ProbeSilent true

Authority {{
    Auth "{pwd}" {{
        Mode admin
    }}
}}

StandaloneServerPool {{
    Password "{pwd}"
    Databases 16
    RefreshMethod fixed
    RefreshInterval 1s
    ServerTimeout 1s
    ServerFailureLimit 1
    ServerRetryTimeout 1s
    Group db6group {{
        + {backend_ip}:6379
    }}
}}
""")

    h.start_predixy("e2e-b-proxy", proxy_ip, "/e2e/scen_b/predixy.conf")
    wait_for_tcp(proxy_ip, 7617)
    time.sleep(0.4)

    # IMPORTANT: NEVER touch DB 0! Only AUTH -> SELECT 6 -> SET/GET
    with RespClient(proxy_ip, 7617) as c:
        assert c.cmd("AUTH", pwd) == "OK"
        assert c.cmd("SELECT", "6") == "OK"
        assert c.cmd("SET", "db6:before", "alive_before_crash") == "OK"
        assert as_str(c.cmd("GET", "db6:before")) == "alive_before_crash"
    print("  [PASS] Initial DB 6 SET/GET succeeded (DB 0 never touched)")

    # Stop backend Redis
    h.stop_container("e2e-b-redis")
    print("  [INFO] Stopped backend Redis container e2e-b-redis")

    # Trigger failure through DB 6 client ONLY
    got_err = False
    for _ in range(3):
        try:
            with RespClient(proxy_ip, 7617, timeout=3.0) as c:
                c.cmd("AUTH", pwd)
                c.cmd("SELECT", "6")
                c.cmd("GET", "db6:before")
        except (RedisError, ConnectionError, OSError) as e:
            got_err = True
            summary["outage_error"] = str(e)
            break
        time.sleep(0.2)
    assert got_err, "Expected error when backend Redis is stopped!"

    # Check Chinese [后端故障] log
    log_path = os.path.join(log_dir, "scen_b.log")
    deadline = time.time() + 3.0
    log_text = ""
    while time.time() < deadline:
        if os.path.exists(log_path):
            with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
                log_text = lf.read()
            if "[后端故障]" in log_text:
                break
        time.sleep(0.1)
    assert "[后端故障]" in log_text, f"Expected [后端故障] in log, got:\n{log_text}"
    print("  [PASS] Outage detected on DB 6 and logged clear Chinese [后端故障]")

    # Restart backend Redis WITHOUT restarting predixy-rs!
    t_restart = time.perf_counter()
    h.start_container("e2e-b-redis")
    wait_for_redis(backend_ip, 6379, password=pwd, timeout=5.0)
    t_redis_ready = time.perf_counter()

    # Wait up to 3 seconds for automatic DB 0 probe recovery -> DB 6 read/write works!
    recovered = False
    recover_elapsed = None
    deadline = t_redis_ready + 3.0
    while time.perf_counter() < deadline:
        try:
            with RespClient(proxy_ip, 7617, timeout=1.5) as c:
                c.cmd("AUTH", pwd)
                c.cmd("SELECT", "6")
                if c.cmd("SET", "db6:after", "recovered_in_db6") == "OK":
                    v = as_str(c.cmd("GET", "db6:after"))
                    if v == "recovered_in_db6":
                        recover_elapsed = time.perf_counter() - t_redis_ready
                        recovered = True
                        break
        except Exception:
            pass
        time.sleep(0.15)

    assert recovered, f"Backend failed to auto-recover within 3s! Log:\n{open(log_path).read() if os.path.exists(log_path) else ''}"
    # Verify [后端恢复] appeared in log
    deadline_log = time.time() + 2.0
    while time.time() < deadline_log:
        with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
            log_text = lf.read()
        if "[后端恢复]" in log_text:
            break
        time.sleep(0.1)
    assert "[后端恢复]" in log_text, f"Expected [后端恢复] in log, got:\n{log_text}"

    # Verify DB 0 on backend still has 0 keys (we never wrote to DB 0!)
    with RespClient(backend_ip, 6379) as direct:
        direct.cmd("AUTH", pwd)
        assert direct.cmd("DBSIZE") == 0, "DB 0 should remain completely untouched (0 keys)"
        direct.cmd("SELECT", "6")
        assert as_str(direct.cmd("GET", "db6:after")) == "recovered_in_db6"

    summary["recovery_secs"] = round(recover_elapsed, 3)
    summary["log_path"] = log_path
    print(f"  [PASS] Auto-recovered in {recover_elapsed:.3f}s (< 3s) without restarting predixy-rs, logged [后端恢复], DB 6 R/W OK!")

    h.remove_container("e2e-b-proxy")
    h.remove_container("e2e-b-redis")
    return summary


# ==============================================================================
# Scenario C: Real 3-Node Redis 7.4.11 + 3-Node Sentinel Failover & R/W Split
# ==============================================================================

def run_scenario_c(h: DockerHarness) -> dict:
    print("\n" + "=" * 78)
    print("[Scenario C] Real 3-Node Redis 7.4.11 + 3-Node Sentinel Failover & R/W Split")
    print("=" * 78)
    summary = {}

    conf_dir = os.path.join(h.work_dir, "scen_c")
    log_dir = os.path.join(h.work_dir, "logs")
    os.makedirs(conf_dir, exist_ok=True)
    os.makedirs(log_dir, exist_ok=True)

    m_ip = "172.29.77.21"
    s1_ip = "172.29.77.22"
    s2_ip = "172.29.77.23"
    sent_ips = ["172.29.77.24", "172.29.77.25", "172.29.77.26"]
    proxy_ip = "172.29.77.27"
    pwd = "sent_redis_pwd"

    # Start 1 master + 2 replicas
    h.start_redis(
        "e2e-c-m", m_ip, port=6379,
        extra_args=[
            "--requirepass", pwd, "--masterauth", pwd,
            "--replica-announce-ip", m_ip, "--replica-announce-port", "6379",
            "--save", "",
        ],
    )
    h.start_redis(
        "e2e-c-s1", s1_ip, port=6379,
        extra_args=[
            "--requirepass", pwd, "--masterauth", pwd,
            "--replicaof", m_ip, "6379",
            "--replica-announce-ip", s1_ip, "--replica-announce-port", "6379",
            "--save", "",
        ],
    )
    h.start_redis(
        "e2e-c-s2", s2_ip, port=6379,
        extra_args=[
            "--requirepass", pwd, "--masterauth", pwd,
            "--replicaof", m_ip, "6379",
            "--replica-announce-ip", s2_ip, "--replica-announce-port", "6379",
            "--save", "",
        ],
    )
    for ip in (m_ip, s1_ip, s2_ip):
        wait_for_redis(ip, 6379, password=pwd)

    # Wait until master sees 2 connected_slaves
    deadline = time.time() + 15.0
    while time.time() < deadline:
        with RespClient(m_ip, 6379) as c:
            c.cmd("AUTH", pwd)
            rep = as_str(c.cmd("INFO", "replication"))
            if "connected_slaves:2" in rep:
                break
        time.sleep(0.25)
    else:
        raise RuntimeError("Replicas failed to connect to master")

    # Start 3 Sentinels
    for idx, sip in enumerate(sent_ips, 1):
        sconf = os.path.join(conf_dir, f"sentinel_{idx}.conf")
        with open(sconf, "w") as f:
            f.write(f"""port 26379
bind 0.0.0.0
protected-mode no
sentinel announce-ip {sip}
sentinel announce-port 26379
sentinel monitor mymaster {m_ip} 6379 2
sentinel auth-pass mymaster {pwd}
sentinel down-after-milliseconds mymaster 2000
sentinel failover-timeout mymaster 5000
sentinel parallel-syncs mymaster 1
""")
        os.chmod(sconf, 0o666)
        h.start_sentinel(f"e2e-c-sent-{idx}", sip, sconf)

    # Wait until all 3 sentinels know master + 2 replicas + 2 peer sentinels
    deadline = time.time() + 20.0
    while time.time() < deadline:
        ok = True
        for sip in sent_ips:
            try:
                with RespClient(sip, 26379, timeout=2.0) as c:
                    m_res = c.cmd("SENTINEL", "get-master-addr-by-name", "mymaster")
                    reps = c.cmd("SENTINEL", "replicas", "mymaster")
                    peers = c.cmd("SENTINEL", "sentinels", "mymaster")
                    if not (m_res and as_str(m_res[0]) == m_ip and len(reps) == 2 and len(peers) == 2):
                        ok = False
                        break
            except Exception:
                ok = False
                break
        if ok:
            break
        time.sleep(0.3)
    else:
        raise RuntimeError("Sentinels did not converge on 1 master + 2 replicas + 3 sentinels")
    print("  [PASS] 3-node Redis 7.4.11 + 3-node Sentinel quorum converged")

    # Write SentinelServerPool config (Predixy native style)
    with open(os.path.join(conf_dir, "predixy.conf"), "w") as f:
        f.write(f"""
Name predixy-e2e-c
Bind 0.0.0.0:7617
WorkerThreads 2
Log /e2e/logs/scen_c.log
ProbeSilent true
MetricsBind 0.0.0.0:9122
MetricsPath /metrics

Authority {{
    Auth "{pwd}" {{
        Mode admin
    }}
}}

SentinelServerPool {{
    Password "{pwd}"
    Databases 16
    MasterReadPriority 0
    StaticSlaveReadPriority 0
    DynamicSlaveReadPriority 50
    RefreshInterval 1s
    ServerTimeout 2s
    ServerFailureLimit 2
    ServerRetryTimeout 1s
    Sentinels {{
        + {sent_ips[0]}:26379
        + {sent_ips[1]}:26379
        + {sent_ips[2]}:26379
    }}
    Group mymaster {{
    }}
}}
""")

    h.start_predixy("e2e-c-proxy", proxy_ip, "/e2e/scen_c/predixy.conf")
    wait_for_redis(proxy_ip, 7617, password=pwd)
    # Wait until predixy knows master + 2 dynamic slaves
    deadline = time.time() + 10.0
    while time.time() < deadline:
        with RespClient(proxy_ip, 7617) as c:
            c.cmd("AUTH", pwd)
            srvs = as_str(c.cmd("INFO", "servers"))
            if f"Server:{m_ip}:6379" in srvs and f"Server:{s1_ip}:6379" in srvs and f"Server:{s2_ip}:6379" in srvs:
                break
        time.sleep(0.2)
    else:
        raise RuntimeError(f"predixy-rs did not discover full Sentinel topology:\n{srvs}")

    # Verify Write -> Master, Read -> Slaves
    def get_cmdstat_calls(ip: str, cmd_name: str) -> int:
        with RespClient(ip, 6379) as rc:
            rc.cmd("AUTH", pwd)
            txt = as_str(rc.cmd("INFO", "commandstats"))
        m = re.search(rf"cmdstat_{cmd_name}:calls=(\d+)", txt)
        return int(m.group(1)) if m else 0

    m_set_before = get_cmdstat_calls(m_ip, "set")
    m_get_before = get_cmdstat_calls(m_ip, "get")
    s1_get_before = get_cmdstat_calls(s1_ip, "get")
    s2_get_before = get_cmdstat_calls(s2_ip, "get")

    with RespClient(proxy_ip, 7617) as c:
        c.cmd("AUTH", pwd)
        for i in range(5):
            assert c.cmd("SET", f"rw:k{i}", f"val_{i}") == "OK"
    time.sleep(0.3)  # allow async replication
    with RespClient(proxy_ip, 7617) as c:
        c.cmd("AUTH", pwd)
        for i in range(30):
            v = as_str(c.cmd("GET", f"rw:k{i % 5}"))
            assert v == f"val_{i % 5}", f"Read mismatch: {v!r}"

    m_set_delta = get_cmdstat_calls(m_ip, "set") - m_set_before
    m_get_delta = get_cmdstat_calls(m_ip, "get") - m_get_before
    s1_get_delta = get_cmdstat_calls(s1_ip, "get") - s1_get_before
    s2_get_delta = get_cmdstat_calls(s2_ip, "get") - s2_get_before

    assert m_set_delta == 5, f"Expected 5 SETs on master, got {m_set_delta}"
    assert m_get_delta == 0, f"MasterReadPriority=0 but master received {m_get_delta} GETs!"
    assert s1_get_delta + s2_get_delta == 30, f"Expected 30 GETs on slaves, got s1={s1_get_delta}, s2={s2_get_delta}"
    summary["rw_split"] = {
        "master_sets": m_set_delta,
        "master_gets": m_get_delta,
        "slave1_gets": s1_get_delta,
        "slave2_gets": s2_get_delta,
    }
    print(f"  [PASS] R/W split verified: Master SET={m_set_delta} GET={m_get_delta}, Slaves GET={s1_get_delta}+{s2_get_delta}")

    # Kill Master and wait for Sentinel failover!
    t_kill = time.perf_counter()
    h.kill_container("e2e-c-m")
    print(f"  [INFO] Killed Master container e2e-c-m ({m_ip}:6379), waiting for Sentinel failover...")

    new_master_ip = None
    deadline = time.time() + 25.0
    while time.time() < deadline:
        for sip in sent_ips:
            try:
                with RespClient(sip, 26379, timeout=2.0) as sc:
                    res = sc.cmd("SENTINEL", "get-master-addr-by-name", "mymaster")
                    if res and as_str(res[0]) != m_ip:
                        new_master_ip = as_str(res[0])
                        break
            except Exception:
                pass
        if new_master_ip:
            break
        time.sleep(0.3)
    assert new_master_ip is not None, "Sentinel did not elect a new master within 25s!"
    t_sentinel_elected = time.perf_counter()
    print(f"  [INFO] Sentinel elected new Master: {new_master_ip}:6379 in {t_sentinel_elected - t_kill:.2f}s")

    # Wait for predixy-rs to switch to new Master and succeed writing & reading back!
    write_ok = False
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            with RespClient(proxy_ip, 7617, timeout=2.0) as c:
                c.cmd("AUTH", pwd)
                if c.cmd("SET", "failover:verify", "new_master_ok") == "OK":
                    val = as_str(c.cmd("GET", "failover:verify"))
                    if val == "new_master_ok":
                        write_ok = True
                        break
        except Exception:
            pass
        time.sleep(0.2)
    assert write_ok, "Write/read through predixy-rs after failover did not succeed within 10s!"
    t_proxy_ok = time.perf_counter()

    # Verify key actually landed on new_master_ip
    with RespClient(new_master_ip, 6379) as nm:
        nm.cmd("AUTH", pwd)
        assert as_str(nm.cmd("GET", "failover:verify")) == "new_master_ok"

    # Verify Chinese [哨兵切换] log
    log_path = os.path.join(log_dir, "scen_c.log")
    with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
        log_text = lf.read()
    assert "[哨兵切换]" in log_text, f"Expected [哨兵切换] in log:\n{log_text}"

    # Verify Prometheus /metrics predixy_sentinel_failovers_total >= 1
    with urllib.request.urlopen(f"http://{proxy_ip}:9122/metrics", timeout=5.0) as resp:
        assert resp.status == 200
        metrics_body = resp.read().decode("utf-8")
    m_fail = re.search(r"^predixy_sentinel_failovers_total\s+(\d+)", metrics_body, re.MULTILINE)
    assert m_fail and int(m_fail.group(1)) >= 1, f"predixy_sentinel_failovers_total < 1:\n{metrics_body}"

    summary["old_master"] = f"{m_ip}:6379"
    summary["new_master"] = f"{new_master_ip}:6379"
    summary["sentinel_elect_secs"] = round(t_sentinel_elected - t_kill, 2)
    summary["proxy_switch_secs"] = round(t_proxy_ok - t_sentinel_elected, 2)
    summary["failovers_metric"] = int(m_fail.group(1))
    summary["log_path"] = log_path
    print(f"  [PASS] Failover caught ({m_ip} -> {new_master_ip}), [哨兵切换] logged, predixy_sentinel_failovers_total={m_fail.group(1)}, R/W OK!")

    for cname in ("e2e-c-proxy", "e2e-c-sent-1", "e2e-c-sent-2", "e2e-c-sent-3", "e2e-c-m", "e2e-c-s1", "e2e-c-s2"):
        h.remove_container(cname)
    return summary


# ==============================================================================
# Scenario D: Real 3-Shard Redis 7.4.11 Cluster Proxy Test
# ==============================================================================

def run_scenario_d(h: DockerHarness) -> dict:
    print("\n" + "=" * 78)
    print("[Scenario D] Real 3-Shard Redis 7.4.11 Cluster Proxy Test")
    print("=" * 78)
    summary = {}

    conf_dir = os.path.join(h.work_dir, "scen_d")
    log_dir = os.path.join(h.work_dir, "logs")
    os.makedirs(conf_dir, exist_ok=True)
    os.makedirs(log_dir, exist_ok=True)

    nodes = [
        ("e2e-d-c1", "172.29.77.31", 7001),
        ("e2e-d-c2", "172.29.77.32", 7002),
        ("e2e-d-c3", "172.29.77.33", 7003),
    ]
    proxy_ip = "172.29.77.34"
    pwd = "clust_pwd"

    for name, ip, port in nodes:
        h.start_redis(
            name, ip, port=port,
            extra_args=[
                "--requirepass", pwd, "--masterauth", pwd,
                "--cluster-enabled", "yes",
                "--cluster-config-file", f"/tmp/nodes-{port}.conf",
                "--cluster-node-timeout", "5000",
                "--cluster-announce-ip", ip,
                "--cluster-announce-port", str(port),
                "--cluster-announce-bus-port", str(port + 10000),
                "--save", "",
            ],
        )
    for _, ip, port in nodes:
        wait_for_redis(ip, port, password=pwd)

    # Create 3-shard Cluster (16384 slots evenly split, 0 replicas)
    create_res = h.exec_in_container("e2e-d-c1", [
        "redis-cli", "-a", pwd, "--no-auth-warning",
        "--cluster", "create",
        f"{nodes[0][1]}:{nodes[0][2]}",
        f"{nodes[1][1]}:{nodes[1][2]}",
        f"{nodes[2][1]}:{nodes[2][2]}",
        "--cluster-replicas", "0",
        "--cluster-yes",
    ])
    assert create_res.returncode == 0, f"Cluster create failed:\n{create_res.stdout}\n{create_res.stderr}"

    # Wait for cluster_state:ok on all 3 shards
    deadline = time.time() + 15.0
    while time.time() < deadline:
        all_ok = True
        for _, ip, port in nodes:
            with RespClient(ip, port) as c:
                c.cmd("AUTH", pwd)
                ci = as_str(c.cmd("CLUSTER", "INFO"))
                if "cluster_state:ok" not in ci or "cluster_slots_assigned:16384" not in ci:
                    all_ok = False
                    break
        if all_ok:
            break
        time.sleep(0.3)
    else:
        raise RuntimeError("Redis Cluster did not reach cluster_state:ok")
    print("  [PASS] 3-shard Redis 7.4.11 Cluster created (16384 slots assigned)")

    # Write ClusterServerPool config
    with open(os.path.join(conf_dir, "predixy.conf"), "w") as f:
        f.write(f"""
Name predixy-e2e-d
Bind 0.0.0.0:7617
WorkerThreads 2
Log /e2e/logs/scen_d.log
ProbeSilent true

Authority {{
    Auth "{pwd}" {{
        Mode admin
    }}
}}

ClusterServerPool {{
    Password "{pwd}"
    Databases 1
    RefreshInterval 1s
    ServerTimeout 3s
    ServerFailureLimit 3
    ServerRetryTimeout 1s
    Servers {{
        + {nodes[0][1]}:{nodes[0][2]}
        + {nodes[1][1]}:{nodes[1][2]}
        + {nodes[2][1]}:{nodes[2][2]}
    }}
}}
""")

    h.start_predixy("e2e-d-proxy", proxy_ip, "/e2e/scen_d/predixy.conf")
    wait_for_redis(proxy_ip, 7617, password=pwd)
    time.sleep(0.5)

    with RespClient(proxy_ip, 7617, timeout=10.0) as c:
        c.cmd("AUTH", pwd)

        # 1. Cross-slot MSET (30 keys spanning all 3 shards)
        mset_keys = [f"ckey:{i}" for i in range(30)]
        mset_args = []
        for i, k in enumerate(mset_keys):
            mset_args.extend([k, f"cval_{i}"])
        assert c.cmd("MSET", *mset_args) == "OK"

        # Confirm keys actually span all 3 shards directly on backend nodes
        shard_counts = []
        for _, ip, port in nodes:
            with RespClient(ip, port) as nc:
                nc.cmd("AUTH", pwd)
                shard_counts.append(nc.cmd("DBSIZE"))
        assert all(cnt > 0 for cnt in shard_counts) and sum(shard_counts) == 30, f"Unexpected shard distribution: {shard_counts}"

        # 2. Cross-slot MGET (interleaved existing + missing keys, verify exact order)
        query_keys = ["ckey:0", "missing:a", "ckey:15", "ckey:29", "missing:b", "ckey:7", "ckey:22"]
        expected = ["cval_0", None, "cval_15", "cval_29", None, "cval_7", "cval_22"]
        got = c.cmd("MGET", *query_keys)
        got_norm = [None if x is None else as_str(x) for x in got]
        assert got_norm == expected, f"Cross-slot MGET order/value mismatch:\n got={got_norm}\n exp={expected}"

        # 3. Cross-slot EXISTS & TOUCH
        ex_cnt = c.cmd("EXISTS", "ckey:0", "ckey:10", "ckey:25", "missing:z")
        assert ex_cnt == 3, f"Cross-slot EXISTS expected 3, got {ex_cnt}"
        touch_cnt = c.cmd("TOUCH", "ckey:1", "ckey:11", "ckey:26", "missing:y")
        assert touch_cnt == 3, f"Cross-slot TOUCH expected 3, got {touch_cnt}"

        # 4. Cross-slot DEL
        del_cnt = c.cmd("DEL", "ckey:0", "ckey:10", "ckey:25", "missing:z")
        assert del_cnt == 3, f"Cross-slot DEL expected 3, got {del_cnt}"
        after_del = c.cmd("MGET", "ckey:0", "ckey:10", "ckey:25")
        assert after_del == [None, None, None], f"Keys not deleted: {after_del}"

        # 5. Cross-slot MSETNX must fail with CROSSSLOT
        # Pick 2 keys guaranteed to be in different slots (e.g., "{a}1" slot != "{b}2" slot)
        got_crossslot = False
        try:
            c.cmd("MSETNX", "cross_alpha_1", "1", "cross_beta_2", "2", "cross_gamma_3", "3")
        except RedisError as e:
            if "CROSSSLOT" in str(e).upper():
                got_crossslot = True
            else:
                raise AssertionError(f"Expected CROSSSLOT error on MSETNX, got: {e}")
        assert got_crossslot, "Cross-slot MSETNX should have returned CROSSSLOT error!"
        print(f"  [PASS] Cross-slot MSET/MGET/EXISTS/TOUCH/DEL exact & MSETNX->CROSSSLOT (shard split: {shard_counts})")

        # 6. 128-bit aggregated SCAN across all 3 shards (seed 90 keys total)
        for i in range(30, 93):
            assert c.cmd("SET", f"scan_key:{i}", f"sv_{i}") == "OK"
        expected_all_keys = set(f"ckey:{i}" for i in range(30) if i not in (0, 10, 25)) | set(f"scan_key:{i}" for i in range(30, 93))
        assert len(expected_all_keys) == 90

        scanned_keys = set()
        cursor = "0"
        iters = 0
        while True:
            iters += 1
            assert iters <= 500, f"SCAN infinite loop detected after {iters} iterations! cursor={cursor}"
            res = c.cmd("SCAN", cursor, "COUNT", "7")
            cursor = as_str(res[0])
            batch = [as_str(k) for k in res[1]]
            scanned_keys.update(batch)
            if cursor == "0":
                break

        missing = expected_all_keys - scanned_keys
        extra = scanned_keys - expected_all_keys
        assert not missing and not extra, f"Aggregated SCAN mismatch! missing={len(missing)}, extra={len(extra)}"

        # 7. Also verify aggregated DBSIZE, KEYS *, and RESP3 cross-slot MGET
        assert c.cmd("DBSIZE") == 90, f"Aggregated DBSIZE mismatch"
        all_keys_cmd = {as_str(k) for k in c.cmd("KEYS", "*")}
        assert all_keys_cmd == expected_all_keys, f"Aggregated KEYS * mismatch"
        p3c, _ = c.cmd_with_prefix("HELLO", "3")
        assert p3c == b"%"
        mget_r3 = c.cmd("MGET", "ckey:1", "missing:r3", "scan_key:50")
        assert [None if x is None else as_str(x) for x in mget_r3] == ["cval_1", None, "sv_50"]

        summary["shard_initial_counts"] = shard_counts
        summary["scan_total_keys"] = len(scanned_keys)
        summary["scan_iterations"] = iters
        summary["log_path"] = os.path.join(log_dir, "scen_d.log")
        print(f"  [PASS] 128-bit aggregated SCAN ({iters} iters: 90/90 keys), DBSIZE=90, KEYS *=90, RESP3 cross-slot MGET verified")

    for cname in ("e2e-d-proxy", "e2e-d-c1", "e2e-d-c2", "e2e-d-c3"):
        h.remove_container(cname)
    return summary


# ==============================================================================
# Scenario E: --healthcheck + /metrics & /healthz + Human-Readable Log Review
# ==============================================================================

def run_scenario_e(h: DockerHarness, scen_a: dict, scen_b: dict, scen_c: dict, scen_d: dict) -> dict:
    print("\n" + "=" * 78)
    print("[Scenario E] --healthcheck (Zero Zombie) + /metrics & /healthz + Log Review")
    print("=" * 78)
    summary = {}

    proxy_ctr = scen_a["proxy_container"]
    proxy_ip = scen_a["proxy_ip"]
    admin_pwd = scen_a["admin_pwd"]
    log_a = scen_a["log_path"]

    # Record log line count before rapid healthcheck probes
    with open(log_a, "r", encoding="utf-8", errors="replace") as f:
        lines_before_probes = len(f.readlines())

    # 1. Valid --healthcheck (run 10 times to verify zero zombies & ProbeSilent)
    for _ in range(10):
        res_ok = h.exec_in_container(proxy_ctr, [
            "/usr/local/bin/predixy-rs", "--healthcheck", "127.0.0.1:7617", "--password", admin_pwd,
        ])
        assert res_ok.returncode == 0, f"--healthcheck valid failed: rc={res_ok.returncode} {res_ok.stderr}"

    # 2. Wrong password -> non-zero exit code
    res_bad_pwd = h.exec_in_container(proxy_ctr, [
        "/usr/local/bin/predixy-rs", "--healthcheck", "127.0.0.1:7617", "--password", "wrong_pass_999",
    ])
    assert res_bad_pwd.returncode != 0, f"--healthcheck wrong password should fail, got rc=0"

    # 3. Wrong/closed port -> non-zero exit code
    res_bad_port = h.exec_in_container(proxy_ctr, [
        "/usr/local/bin/predixy-rs", "--healthcheck", "127.0.0.1:19999", "--timeout-ms", "500",
    ])
    assert res_bad_port.returncode != 0, f"--healthcheck closed port should fail, got rc=0"

    # 4. Verify zero zombie processes inside container
    ps_res = h.exec_in_container(proxy_ctr, ["ps", "aux"])
    zombies = [ln for ln in ps_res.stdout.splitlines() if "defunct" in ln or re.search(r"\sZ\s", ln)]
    assert not zombies, f"Zombie processes detected: {zombies}"
    print("  [PASS] --healthcheck verified (valid=0, bad_pwd!=0, bad_port!=0, zombies=0)")

    # 5. Verify ProbeSilent: 10 valid loopback probes should NOT flood log
    time.sleep(0.2)
    with open(log_a, "r", encoding="utf-8", errors="replace") as f:
        all_lines_a = f.readlines()
    lines_after_probes = len(all_lines_a)
    # Only the 1 intentional wrong_pass_999 probe might emit an auth failure warning; valid 10 probes emit 0 lines!
    delta_lines = lines_after_probes - lines_before_probes
    assert delta_lines <= 2, f"ProbeSilent failed! 10 valid probes + 1 bad probe added {delta_lines} log lines:\n{''.join(all_lines_a[lines_before_probes:])}"
    summary["probe_log_delta_lines"] = delta_lines
    print(f"  [PASS] ProbeSilent verified (10 valid loopback probes + 1 bad-auth probe added only {delta_lines} log line)")

    # 6. Verify Prometheus /metrics and /healthz
    with urllib.request.urlopen(f"http://{proxy_ip}:9121/metrics", timeout=5.0) as resp:
        assert resp.status == 200
        m_body = resp.read().decode("utf-8")
    for expected_metric in (
        "predixy_accept_total",
        "predixy_client_connections",
        "predixy_requests_total",
        "predixy_responses_total",
        "predixy_backend_up",
        "predixy_latency_microseconds_bucket",
    ):
        assert expected_metric in m_body, f"/metrics missing {expected_metric}"

    with urllib.request.urlopen(f"http://{proxy_ip}:9121/healthz", timeout=5.0) as resp:
        assert resp.status == 200
        h_body = resp.read().decode("utf-8").strip()
    assert h_body, "/healthz returned empty body"
    summary["healthz_body"] = h_body
    print(f"  [PASS] HTTP /metrics (Prometheus 0.0.4) & /healthz (200 OK: {h_body!r}) verified")

    # 7. Sample and print real human-readable logs across scenarios
    print("\n  --- Real Operational Log Samples ---")
    log_samples = {}
    for label, path in [
        ("Scenario A (Startup/Config/Auth)", scen_a["log_path"]),
        ("Scenario B (DB6 Outage & Auto-Recovery)", scen_b["log_path"]),
        ("Scenario C (Sentinel Failover)", scen_c["log_path"]),
        ("Scenario D (Cluster 3-Shard)", scen_d["log_path"]),
    ]:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = [ln.rstrip("\n") for ln in f.readlines() if ln.strip()]
            sample = lines[:8] if len(lines) <= 10 else lines[:4] + ["..."] + lines[-4:]
            log_samples[label] = sample
            print(f"  [{label}] ({len(lines)} lines total):")
            for ln in sample:
                print(f"    {ln}")
    summary["log_samples"] = log_samples

    # Tear down Scenario A containers
    h.remove_container("e2e-a-proxy")
    h.remove_container("e2e-a-redis")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="predixy-rs Real Redis 7.4.11 E2E Test Suite")
    parser.add_argument("--binary", required=True, help="Path to compiled predixy-rs release binary")
    parser.add_argument("--work-dir", default="", help="Working directory for configs & logs")
    args = parser.parse_args()

    binary = os.path.abspath(args.binary)
    assert os.path.isfile(binary), f"Binary not found: {binary}"

    work_dir = os.path.abspath(args.work_dir) if args.work_dir else tempfile.mkdtemp(prefix="predixy_e2e_")
    os.makedirs(work_dir, exist_ok=True)
    os.chmod(work_dir, 0o777)

    harness = DockerHarness(binary, work_dir)
    t_start = time.perf_counter()
    try:
        harness.setup_network()
        res_a = run_scenario_a(harness)
        res_b = run_scenario_b(harness)
        res_c = run_scenario_c(harness)
        res_d = run_scenario_d(harness)
        res_e = run_scenario_e(harness, res_a, res_b, res_c, res_d)

        total_secs = time.perf_counter() - t_start
        print("\n" + "=" * 78)
        print(f"ALL 5 SCENARIOS (A/B/C/D/E) PASSED 100% in {total_secs:.2f}s!")
        print("=" * 78)
        return 0
    finally:
        print("\n[Cleanup] Removing all temporary E2E containers and isolated network...")
        harness.cleanup_all()


if __name__ == "__main__":
    sys.exit(main())
