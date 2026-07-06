# HTTP Port Monitor

扫描本机所有 TCP 监听端口，自动检测 HTTP/HTTPS 服务，通过 Web 界面实时展示。

## 功能

- 扫描所有非 127.0.0.1 的 TCP 监听端口，检测 HTTP/HTTPS
- 自动过滤 docker-proxy、containerd 等系统进程
- 自动过滤虚拟网卡（br-*, he*, docker*）绑定的端口
- Web 界面（端口 80），表格展示 PID、端口、协议、命令行
- 端口链接可直接点击打开
- WebSocket 实时推送扫描结果，无浏览器轮询
- 网页上显示配置的刷新间隔倒计时
- 检测端口新增/关闭变化，页面右下角提示
- 刷新间隔可通过页面配置（5–3600 秒）

## 依赖

- Python 3.10+
- FastAPI + uvicorn
- psutil
- Jinja2

## 安装

```bash
pip install -r requirements.txt
```

## 运行

默认端口 80，需要 root 权限：

```bash
sudo python3 web_monitor.py
```

自定义端口：

```bash
sudo PORT=8080 python3 web_monitor.py
```

打开浏览器访问 `http://<本机IP>:80`。

## 仅 CLI 扫描（无 Web 界面）

```bash
sudo python3 list_http_ports.py --once
```

持续轮询模式（默认 60 秒）：

```bash
sudo python3 list_http_ports.py
```

自定义间隔：

```bash
sudo python3 list_http_ports.py 30
```

## 文件结构

```
├── web_monitor.py       # FastAPI Web 服务 + WebSocket 推送
├── list_http_ports.py   # 端口扫描引擎（可独立使用）
├── templates/
│   └── index.html       # Web 界面模板
├── requirements.txt     # Python 依赖
└── README.md            # 本文件
```

## API

| 路径 | 方法 | 说明 |
|---|---|---|
| `/` | GET | Web 页面 |
| `/ws` | WebSocket | 实时扫描结果推送 |
| `/api/scan` | GET | 当前扫描结果 JSON |
| `/api/config` | GET | 当前配置 |
| `/api/config?interval=N` | POST | 更新刷新间隔 |
| `/api/nics` | GET | 本机网卡列表 |
| `/api/host-ip` | GET | 本机第一张非虚拟网卡 IP |
