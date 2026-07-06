#!/usr/bin/env python3
"""FastAPI Web 服务 — 扫描结果可视化 + WebSocket 实时推送"""

import asyncio
import json
import os
import sys
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

import psutil
import socket
import uvicorn
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from fastapi.templating import Jinja2Templates

# ── 复用 list_http_ports.py 的扫描逻辑 ──
sys.path.insert(0, str(Path(__file__).parent))
from list_http_ports import scan_http_ports, _IGNORE_IFACE_PREFIXES

# ── 捕获主事件循环（后台线程靠它推 WebSocket）──
_main_loop_ready = threading.Event()


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _main_loop
    _main_loop = asyncio.get_running_loop()
    _main_loop_ready.set()
    yield


app = FastAPI(title="HTTP Port Monitor", lifespan=lifespan)

# ── 模板 ──
templates_dir = Path(__file__).parent / "templates"
templates_dir.mkdir(exist_ok=True)
jinja = Jinja2Templates(directory=str(templates_dir))


# ═══════════════════════════════════════════════════════════
#  WebSocket 连接管理
# ═══════════════════════════════════════════════════════════

class WSManager:
    """管理所有 WebSocket 客户端连接."""

    def __init__(self):
        self._connections: set[WebSocket] = set()
        self._lock = threading.Lock()

    async def connect(self, ws: WebSocket):
        await ws.accept()
        with self._lock:
            self._connections.add(ws)

    def disconnect(self, ws: WebSocket):
        with self._lock:
            self._connections.discard(ws)

    async def broadcast(self, data: dict):
        """向所有连接的客户端推送 JSON 消息."""
        payload = json.dumps(data, ensure_ascii=False)
        dead: list[WebSocket] = []
        with self._lock:
            conns = list(self._connections)
        for ws in conns:
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        with self._lock:
            for ws in dead:
                self._connections.discard(ws)


ws_manager = WSManager()


# ── 全局状态 ──
scan_result: dict = {"ports": [], "total_raw": 0, "skip_proc": 0, "time": ""}
config = {"interval": 60}
_lock = threading.Lock()
_main_loop: asyncio.AbstractEventLoop | None = None


def _get_first_nic_ip() -> str:
    for iface, addrs in psutil.net_if_addrs().items():
        if iface.startswith(_IGNORE_IFACE_PREFIXES) or iface == "lo":
            continue
        for addr in addrs:
            if addr.family == socket.AF_INET:
                return addr.address
    return "127.0.0.1"


def _get_nic_list() -> list[dict]:
    nics = []
    for iface, addrs in psutil.net_if_addrs().items():
        if iface.startswith(_IGNORE_IFACE_PREFIXES):
            continue
        for addr in addrs:
            if addr.family == socket.AF_INET:
                nics.append({"name": iface, "ip": addr.address})
    return nics


_PREV_SNAPSHOT: set[tuple[str, int]] = set()
_last_scan_finish: float = 0.0


def _do_scan():
    """执行扫描，变化时通过 WebSocket 推送."""
    global scan_result, _PREV_SNAPSHOT
    try:
        ports, total_raw, skip_proc = scan_http_ports()
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        current_keys = {(p["ip"], p["port"]) for p in ports}

        new_keys = current_keys - _PREV_SNAPSHOT
        gone_keys = _PREV_SNAPSHOT - current_keys

        with _lock:
            scan_result = {
                "ports": ports,
                "total_raw": total_raw,
                "skip_proc": skip_proc,
                "time": now,
            }

        # 记录扫描完成时间
        global _last_scan_finish
        _last_scan_finish = time.time()

        # 计算下次扫描剩余秒数
        with _lock:
            iv = config["interval"]
        next_in = max(0, int((_last_scan_finish + iv) - time.time()))

        # 异步推送变化
        if new_keys or gone_keys:
            changes = []
            for ip, port in sorted(new_keys):
                p = next(x for x in ports if x["ip"] == ip and x["port"] == port)
                changes.append({"type": "added", "pid": p["pid"], "port": port, "ip": ip, "http_ver": p["http_ver"], "cmdline": p["cmdline"]})
            for ip, port in sorted(gone_keys):
                changes.append({"type": "removed", "port": port, "ip": ip})

            _schedule_broadcast({
                "type": "changes",
                "changes": changes,
                "scan": scan_result,
                "next_in": next_in,
            })
        else:
            _schedule_broadcast({
                "type": "scan",
                "scan": scan_result,
                "next_in": next_in,
            })

        _PREV_SNAPSHOT = current_keys

    except Exception as e:
        with _lock:
            scan_result = {
                "ports": scan_result.get("ports", []),
                "total_raw": scan_result.get("total_raw", 0),
                "skip_proc": scan_result.get("skip_proc", 0),
                "time": f"扫描失败: {e}",
            }


def _schedule_broadcast(data: dict):
    """从后台线程安全地调度 WebSocket 广播到主事件循环."""
    global _main_loop
    loop = _main_loop
    if loop is not None and loop.is_running():
        asyncio.run_coroutine_threadsafe(ws_manager.broadcast(data), loop)


def _bg_scanner():
    while True:
        _do_scan()
        with _lock:
            interval = config["interval"]
        time.sleep(interval)


# ── 启动后台扫描线程（daemon=True，随进程退出自动结束）──
bg_thread = threading.Thread(target=_bg_scanner, daemon=True)
bg_thread.start()


# ═══════════════════════════════════════════════════════════
#  WebSocket 端点
# ═══════════════════════════════════════════════════════════

@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws_manager.connect(ws)
    try:
        # 如果未产生过有效扫描结果，同步触发一次
        with _lock:
            stale = not scan_result.get("time")
        if stale:
            _do_scan()

        # 连接后立即推送一次当前结果
        with _lock:
            current = dict(scan_result)
            iv = config["interval"]
        ni = max(0, int(iv - (time.time() - _last_scan_finish)))
        await ws.send_text(json.dumps({"type": "scan", "scan": current, "next_in": ni}, ensure_ascii=False))

        # 保持连接，等待客户端断开
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        ws_manager.disconnect(ws)


# ═══════════════════════════════════════════════════════════
#  REST API
# ═══════════════════════════════════════════════════════════

@app.get("/api/scan")
def api_scan():
    with _lock:
        return scan_result


@app.get("/api/config")
def api_get_config():
    with _lock:
        return config


@app.post("/api/config")
def api_set_config(interval: int):
    if interval < 5:
        return JSONResponse({"error": "最小间隔 5 秒"}, status_code=400)
    if interval > 3600:
        return JSONResponse({"error": "最大间隔 3600 秒"}, status_code=400)
    with _lock:
        config["interval"] = interval
    return {"interval": interval, "ok": True}


@app.get("/api/nics")
def api_nics():
    return {"nics": _get_nic_list()}


@app.get("/api/host-ip")
def api_host_ip():
    return {"ip": _get_first_nic_ip()}


# ═══════════════════════════════════════════════════════════
#  页面
# ═══════════════════════════════════════════════════════════

@app.get("/")
def index(request: Request):
    return jinja.TemplateResponse(
        request,
        "index.html",
        {
            "host_ip": _get_first_nic_ip(),
            "nics": _get_nic_list(),
        },
    )


def main():
    port = int(os.environ.get("PORT", 80))
    print(f"启动 Web 服务: http://0.0.0.0:{port}")
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")


if __name__ == "__main__":
    main()
