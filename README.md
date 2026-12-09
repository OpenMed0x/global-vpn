# global-vpn

一个用 Python 实现的轻量加密隧道：客户端在本机提供 SOCKS5 代理，流量经 ChaCha20-Poly1305 加密后发往服务端，由服务端从其所在网络出口访问目标。

> 当前版本（0.1.0）是**应用层 SOCKS5 隧道**，不是内核 TUN 三层 VPN。它不修改系统路由表，适合学习、远程代理和受控环境使用。

## 特性

- 客户端 + 服务端一体，纯 Python 3.11+，仅依赖 `cryptography`
- 预共享密钥认证，所有隧道流量均加密并带完整性校验
- 每个 SOCKS5 连接使用独立加密隧道，天然隔离
- 支持 SOCKS5 CONNECT：IPv4、IPv6、域名
- `asyncio` 并发，无线程

## 目录结构

```
global_vpn/
├── common/          # 配置、加密、消息协议、SOCKS5 编解码
├── client.py        # 本地 SOCKS5 监听 + 隧道客户端
├── server.py        # 隧道服务端 + 出口连接管理
└── __main__.py      # CLI 入口
examples/            # 服务端/客户端配置样例
tests/               # 协议与端到端测试
```

## 快速开始

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 1) 修改 examples/server.json 和 examples/client.json 中的 password（两端必须一致）
# 2) 在服务器上启动服务端
python -m global_vpn server -c examples/server.json

# 3) 在本机启动客户端
python -m global_vpn client -c examples/client.json

# 4) 通过本地 SOCKS5 代理访问
curl --socks5 127.0.0.1:1080 https://example.com
```

## 配置说明

服务端 `examples/server.json`：

| 字段 | 说明 | 默认值 |
| --- | --- | --- |
| `listen_host` | 监听地址 | `0.0.0.0` |
| `listen_port` | 监听端口 | `8888` |
| `password` | 预共享密钥，两端必须一致 | - |

客户端 `examples/client.json`：

| 字段 | 说明 | 默认值 |
| --- | --- | --- |
| `server_host` | 服务端地址 | `127.0.0.1` |
| `server_port` | 服务端端口 | `8888` |
| `password` | 预共享密钥 | - |
| `socks_host` | 本地 SOCKS5 监听地址 | `127.0.0.1` |
| `socks_port` | 本地 SOCKS5 监听端口 | `1080` |

## 协议

TCP 传输，每条消息格式：

```
[4 字节长度][12 字节随机 nonce][ChaCha20-Poly1305 密文 + 16 字节 tag]
```

解密后的明文：

```
[1 字节类型][4 字节 payload 长度][payload]
```

消息类型：`AUTH(1)`、`CONNECT(2)`、`DATA(3)`、`CLOSE(4)`、`PING(5)`、`PONG(6)`。
建立隧道后第一条消息必须是 `AUTH`；密钥错误会导致解密失败，连接被关闭。

## 测试

```bash
pytest -q
```

## 安全与限制

- 使用**预共享密钥**，不提供前向保密（PFS）；密钥泄露意味着历史流量可被解密。生产环境建议改用 Noise/IKEv2 之类带密钥交换的协议。
- 没有重放保护与外部审计，请勿直接在公网暴露给不可信用户。
- 仅实现 SOCKS5 CONNECT，不支持 UDP ASSOCIATE，也不支持 TUN/全局流量接管。
- 每条 SOCKS 连接会新建一条 TCP 隧道，频繁短连接场景开销偏大；后续可加入连接复用。

## 路线图

- [ ] UDP 支持（SOCKS5 UDP ASSOCIATE）
- [ ] 隧道复用与多路流
- [ ] 基于 Noise 的密钥交换与前向保密
- [ ] Linux TUN 后端与路由管理
- [ ] 连接限速、访问控制与流量统计
