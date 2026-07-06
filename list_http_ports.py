#!/usr/bin/env python3
"""列出 TCP 监听端口 → 检测 HTTP/HTTPS → 显示命令行 | 默认 60s 轮询刷新"""

import ipaddress
import psutil
import socket
import ssl
import sys
import time
from datetime import datetime


def _try_http(port: int, timeout: float) -> str | None:
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        resp = sock.recv(4096)
        sock.close()
        if resp.startswith(b"HTTP/"):
            return resp[: resp.index(b" ")].decode("utf-8", errors="replace")
    except Exception:
        pass
    return None


def _try_https(port: int, timeout: float) -> str | None:
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ssock = ctx.wrap_socket(sock, server_hostname="localhost")
        ssock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        resp = ssock.recv(4096)
        ssock.close()
        if resp.startswith(b"HTTP/"):
            return "HTTPS"
    except Exception:
        pass
    return None


def check_http(port: int, timeout: float = 1.0) -> str | None:
    result = _try_http(port, timeout)
    if result:
        return result
    return _try_https(port, timeout)


def _get_proc_name(pid: int) -> str | None:
    if pid is None:
        return None
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


_SKIP_PROC_NAMES = frozenset({"docker-proxy", "containerd"})
_IGNORE_IFACE_PREFIXES = ("br-", "he", "docker")


def _should_skip(pid: int) -> bool:
    name = _get_proc_name(pid)
    return name is not None and name in _SKIP_PROC_NAMES


def scan_http_ports() -> tuple[list[dict], int, int]:
    raw = [
        conn
        for conn in psutil.net_connections(kind="tcp")
        if conn.status == psutil.CONN_LISTEN and conn.laddr
    ]
    filtered = [c for c in raw if not _should_skip(c.pid)]
    skip_proc = len(raw) - len(filtered)

    results = []
    for conn in filtered:
        port = conn.laddr.port
        bound_ip = conn.laddr.ip
        pid = conn.pid

        if bound_ip == "127.0.0.1":
            continue

        http_ver = check_http(port)
        if http_ver is None:
            continue

        cmdline = ""
        if pid:
            try:
                proc = psutil.Process(pid)
                raw_cl = proc.cmdline()
                cmdline = " ".join(raw_cl) if raw_cl else ""
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                cmdline = "(权限不足 / 进程已消失)"
        else:
            cmdline = "(pid 未知)"

        results.append({
            "pid": pid if pid is not None else 0,
            "port": port,
            "ip": bound_ip,
            "http_ver": http_ver,
            "cmdline": cmdline,
        })

    return results, len(raw), skip_proc


def print_nics():
    nics = []
    for iface, addrs in psutil.net_if_addrs().items():
        if iface.startswith(_IGNORE_IFACE_PREFIXES):
            continue
        for addr in addrs:
            if addr.family == socket.AF_INET:
                nics.append(f"{iface}: {addr.address}")
    if nics:
        print("本机网卡 IP:")
        for line in nics:
            print(f"  {line}")


def _format_row(p: dict) -> str:
    return f"{p['pid']:>8} {p['port']:>6} {p['ip']:>16} {'HTTP':>6} ✓ {p['http_ver']:>8}  {p['cmdline']}"


def print_table(ports: list[dict], total_raw: int, skip_proc: int):
    print(f"{'PID':>8} {'端口':>6} {'IP':>16} {'协议':>6} {'HTTP?':>8}  命令行", flush=True)
    print(f"{'─' * 8} {'─' * 6} {'─' * 16} {'─' * 6} {'─' * 8}  {'─' * 60}", flush=True)

    for p in ports:
        print(_format_row(p), flush=True)

    non_http = total_raw - skip_proc - len(ports)
    print(f"\n{'─' * 60}", flush=True)
    print(f"总计端口: {total_raw}  (过滤 {skip_proc} 系统进程 + {non_http} 非HTTP)", flush=True)
    print(f"HTTP/HTTPS: {len(ports)}", flush=True)


def one_shot():
    ports, total_raw, skip_proc = scan_http_ports()
    print_table(ports, total_raw, skip_proc)
    print()
    print_nics()


def polling_mode(interval: int):
    prev_keys: set[tuple[str, int]] = set()
    cycle = 0

    while True:
        ports, total_raw, skip_proc = scan_http_ports()
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        current_keys = {(p["ip"], p["port"]) for p in ports}

        new_keys = current_keys - prev_keys
        gone_keys = prev_keys - current_keys

        if cycle == 0:
            print(f"\n=== 初始扫描 ({now}) ===", flush=True)
            print_table(ports, total_raw, skip_proc)
            print(flush=True)
            print_nics()
            print(f"\n进入轮询模式，每 {interval}s 刷新  —  Ctrl+C 退出", flush=True)
        else:
            print(f"\n=== 第 {cycle} 轮扫描 ({now}) ===", flush=True)

            if new_keys or gone_keys:
                for key in sorted(new_keys):
                    p = next(x for x in ports if (x["ip"], x["port"]) == key)
                    print(f"  ➜ 新增  {_format_row(p)}", flush=True)
                for key in sorted(gone_keys):
                    print(f"  ✗ 关闭  {key[0]}:{key[1]}", flush=True)

            print_table(ports, total_raw, skip_proc)

        prev_keys = current_keys
        cycle += 1
        time.sleep(interval)


def main():
    args = [a for a in sys.argv[1:] if a]

    if "--once" in args:
        one_shot()
        return

    interval = 60
    for a in args:
        if a not in ("--once", "--watch", "-w") and a.isdigit():
            interval = int(a)
            break

    polling_mode(interval)


if __name__ == "__main__":
    main()
