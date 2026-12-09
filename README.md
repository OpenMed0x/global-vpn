# global-vpn

一个完整的 VPN 方案仓库，包含两部分：

1. **`wg_manager/`（推荐，生产可用）** — 基于 **WireGuard** 的网络管理平台：密钥管理、Peer 生命周期、配置生成、状态监控和 Web 管理界面。适用于远程办公、多分支组网、企业跨境专线等合法场景。
2. **`global_vpn/`（实验性质）** — Python 实现的 SOCKS5 加密隧道 MVP，用于学习协议原理；不适合作为长期生产方案。

> **选型说明**：WireGuard 协议基于 `Noise_IKpsk2` 构建，原生前向保密；UDP 传输、内核级 TUN、成熟跨平台客户端，性能与稳定性远超用户态自研方案。因此长期稳定、隐私保护级别的场景一律采用 WireGuard。

---

## 方案一：WireGuard 管理平台（推荐）

### 特性

- 基于 Curve25519 的密钥对生成与轮换，自动生成 PresharedKey（抗量子加固）
- Peer 全生命周期：创建 / 禁用 / 启用 / 密钥轮换 / 删除
- 虚拟 IP 自动分配（从服务端网段取下一个空闲地址）
- 一键生成 wg-quick 兼容的服务端 `wg0.conf` 与每个客户端的 `.conf`
- 支持站点到站点：可为 Peer 配置身后网段（`AllowedIPs`），实现多分支互通
- `wg show` 状态解析：握手时间、上下行流量（只读，无需 root）
- **流量限速与配额**：按 Peer 设置上下行限速（生成 Linux `tc` 规则）与流量配额，后台定时采样累计，超限自动禁用
- **批量导入 / 导出**：CSV 或 JSON 批量创建 Peer（带预览校验），一键打包导出全部配置（ZIP）
- **OIDC / SSO 接入**：标准授权码 + PKCE 流程，JWKS 验签，邮箱/域名白名单，兼容企业 IdP（Keycloak、Okta、Azure AD 等）
- **移动端二维码**：一键生成 WireGuard 官方 App 可扫描的二维码（SVG / PNG），手机扫码即可导入配置
- **流量趋势图表**：按 1h / 6h / 24h / 全部查看每个 Peer 的上下行流量曲线（纯 SVG 绘制，无外部依赖）
- **独立部署包**：提供 `pip` wheel（含 `wg-manager` 命令）与 Docker / Compose 一键部署
- **用户订阅与支付**：年付订阅（¥200 / $29 可配置）、客户档案、按订阅限制 Peer 额度与到期自动停用；双通道收款——Stripe（美元）、支付宝 + 微信支付（人民币），另带 Mock 沙箱全流程可跑
- **到期邮件提醒**：按到期前 7 / 3 / 1 天自动发提醒邮件（可配置），SMTP 或日志后端，去重发送
- **管理员免费使用**：客户可标记为管理员，无需订阅即可创建无限 Peer、不受到期停用影响
- **日系清新 Web UI**：柔和粉蓝配色、圆角卡片、留白排版与微动效，功能入口完整保留
- REST API + Web 管理界面 + 审计日志
- SQLite 持久化，单文件部署

### 目录结构

```
wg_manager/
├── keys.py         # Curve25519 密钥生成/校验
├── config.py       # 配置渲染、IP 分配、tc 限速规则
├── store.py        # SQLite 持久化（settings / peers / traffic_samples / audit）
├── wireguard.py    # wg show dump 状态解析
├── auth.py         # OIDC 授权码+PKCE、JWKS 验签、签名会话
├── qr.py           # 移动端配置二维码（segno，SVG/PNG）
├── billing.py      # 订阅套餐与定价（¥200 / $29，按分存储）
├── payments.py     # 支付网关：Stripe / 支付宝 / 微信支付 / Mock + 签名验签
├── mailer.py       # 到期邮件提醒（SMTP / 日志后端、模板、去重）
├── app.py          # FastAPI REST API
├── __main__.py     # CLI 启动入口（wg-manager）
└── web/            # 管理界面（HTML/CSS/JS）
```

项目根目录还提供了独立部署所需的打包文件：

```
pyproject.toml       # pip 打包（wg-manager 命令 + web 资源）
Dockerfile           # 容器镜像（非 root、带健康检查）
docker-compose.yml   # 一键启动 + 数据卷
.dockerignore
```

### 安装与启动

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 建议设置管理令牌，避免管理接口裸奔
export WG_ADMIN_TOKEN='一个长随机字符串'
export WG_MANAGER_DB="$HOME/.wg_manager/manager.db"

# 启动管理界面（默认只监听本机 9000 端口）
python -m wg_manager --host 127.0.0.1 --port 9000
```

浏览器打开 `http://127.0.0.1:9000`，输入令牌即可管理。若需从其他机器访问管理界面，请把 `--host` 设为内网地址，并务必配置令牌 + 反向代理 HTTPS。

#### 接入企业 SSO（可选）

以 Keycloak / Okta / Azure AD 等支持 OIDC 的 IdP 为例，在 IdP 中注册一个 confidential client，回调地址填 `https://你的域名/auth/callback`，然后设置环境变量：

```bash
export WG_OIDC_ISSUER='https://idp.example.com/realms/corp'   # issuer URL
export WG_OIDC_CLIENT_ID='wg-manager'
export WG_OIDC_CLIENT_SECRET='客户端密钥'
export WG_OIDC_REDIRECT_URI='https://vpn.example.com/auth/callback'
export WG_SESSION_SECRET='另一个长随机字符串'               # 会话签名密钥
export WG_OIDC_ALLOWED_DOMAINS='example.com, corp.io'         # 允许登录的邮箱域（可选）
# 或精确白名单：export WG_OIDC_ALLOWED_EMAILS='alice@example.com,bob@example.com'
```

设置 `WG_OIDC_ISSUER` 等四项后即启用 SSO。UI 顶部会显示「SSO 已启用」，未登录用户可通过 `/auth/login` 跳转 IdP 登录。未配置白名单时任何通过 IdP 认证的身份都可访问；建议至少配置域名白名单。静态令牌（`WG_ADMIN_TOKEN`）与 SSO 可以并存，二者任一通过即可。

### 典型部署流程（远程办公 / 多分支）

**1. 服务端（有公网 IP 的 Linux 主机）**

```bash
# 安装 WireGuard
sudo apt install wireguard        # Debian/Ubuntu
# 或 sudo yum install wireguard-tools

# 开启内核转发
sudo sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward=1' | sudo tee -a /etc/sysctl.conf

# 在管理界面设置 public_host 为 公网IP:端口（如 1.2.3.4:51820）
# 按需填写 PostUp/PostDown 做 NAT（示例，网卡名按实际修改）：
#   PostUp   = iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
#   PostDown = iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE
```

**2. 生成配置**

在 Web 界面填写服务端设置 → 添加 Peer → 点击「配置」下载客户端 `.conf`；点击「下载 wg0.conf」得到服务端配置。

**3. 应用服务端配置**

```bash
sudo cp wg0.conf /etc/wireguard/wg0.conf
sudo chmod 600 /etc/wireguard/wg0.conf
sudo wg-quick up wg0
sudo systemctl enable wg-quick@wg0   # 开机自启
```

**4. 客户端**

把下载的 `.conf` 导入各平台 WireGuard 客户端（Windows/macOS/iOS/Android 官方客户端均支持），启用即可。

**5. 多分支互通**

为每个分支网关创建 Peer，在「额外网段」填写其后方网段（如分支 A：`192.168.10.0/24`）。服务端 `AllowedIPs` 会自动包含该网段，分支间即可通过中心网关互通。各分支网关同样需要开启 `ip_forward` 并配置相应 NAT/路由。

### 流量限速与配额

在添加/编辑 Peer 时可设置下行/上行限速（Mbit/s）和流量配额（GB）：

- 限速通过 Linux `tc` 实现：下行用 ingress police，上行用 HTB，按 Peer 隧道 IP 匹配，不影响其他流量。在 Web 界面「查看限速规则」获取片段，将其加入服务端设置的 PostUp/PostDown（或直接写入 `/etc/wireguard/wg0.conf`）
- 配额通过后台每 60 秒采样 `wg show` 计数器累计（可通过 `WG_QUOTA_POLL_SECONDS` 调整）。首次采样作为基线不计入；超过配额的 Peer 会被自动禁用并记录审计日志，可在界面手动「重置用量」后重新启用
- 每个 Peer 的「流量图」按钮可打开趋势图表，查看每个采样间隔内的增量流量

### 移动端二维码

在 Peer 列表点击「二维码」，弹窗显示二维码图片，用 **WireGuard 官方 App**（iOS / Android）扫描即可一键导入该客户端配置，无需手动传文件：

- 二维码内容与下载的 `.conf` 完全一致（WireGuard App 原生支持扫描此格式）
- 可下载 **PNG** 图片（便于打印/分享），也可「复制配置文本」手动粘贴
- 「导出全部配置 (ZIP)」中也包含 `qrcodes/` 目录，每位 Peer 各一张 SVG

### 流量趋势图表

点击 Peer 的「流量图」打开趋势面板，以纯 SVG 绘制上下行流量曲线（蓝=下行、绿=上行），支持切换 **1 小时 / 6 小时 / 24 小时 / 全部** 时间范围，顶部汇总区间内下行、上行总量与采样点数。数据来自配额采样的同一批记录，无需额外组件；采样前图表会提示暂无数据。

### 批量导入与导出

- **导入**：Web 界面粘贴 CSV（表头 `name,allowed_ips,notes,rx_limit_mbps,tx_limit_mbps,quota_gb`）或 JSON 数组，先「预览」校验再「确认导入」。重复名称、非法数字会被标记并跳过
- **导出**：「导出全部配置 (ZIP)」打包服务端 `wg0.conf`、限速脚本和全部客户端配置，便于批量分发或备份

### REST API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | 健康检查（无需令牌） |
| GET/PUT | `/api/settings` | 读取/更新服务端设置 |
| POST | `/api/settings/regenerate-key` | 重新生成服务端密钥 |
| GET/POST | `/api/peers` | 列出/创建 Peer |
| GET/PUT/DELETE | `/api/peers/{id}` | 详情/更新/删除 |
| POST | `/api/peers/{id}/rotate` | 轮换 Peer 密钥 |
| POST | `/api/peers/{id}/reset-usage` | 重置配额用量 |
| GET | `/api/peers/{id}/usage` | 流量采样历史 |
| GET | `/api/peers/{id}/usage/chart?range=1h` | 图表数据（1h/6h/24h/all） |
| GET | `/api/peers/{id}/config` | 下载客户端配置 |
| GET | `/api/peers/{id}/qrcode?format=svg\|png&download=1` | 配置二维码（SVG/PNG，可下载） |
| GET | `/api/peers/{id}/qrdata` | 二维码 data URI + 配置文本（供 Web 弹窗） |
| POST | `/api/peers/import` | 批量导入（JSON，`dry_run` 预览） |
| POST | `/api/peers/import-csv` | 批量导入（CSV 文本） |
| GET | `/api/peers/export` | 导出全部配置为 ZIP |
| GET | `/api/server/config` | 下载服务端 wg0.conf |
| GET | `/api/server/traffic-rules` | 获取限速规则片段 |
| GET | `/api/audit` | 审计日志 |
| GET | `/api/auth/config` | 认证方式信息（`oidc_enabled` / `token_auth`） |
| GET | `/api/me` | 当前登录身份 |
| GET | `/auth/login` · `/auth/callback` · `/auth/logout` | OIDC 登录流程 |

除 `/api/health` 外，接口要求静态令牌 `Authorization: Bearer <token>` 或有效的 SSO 会话（二者任一）。未配置任何认证时接口开放（仅限本地开发）。

### 独立部署

管理平台可脱离源码目录，作为独立 Python 包或容器部署。

**方式 A：pip 安装（推荐裸机 / VPS）**

```bash
# 从源码构建安装（wheel 已内置 web 资源与 wg-manager 命令）
pip install .

# 之后在任意目录运行
export WG_ADMIN_TOKEN='长随机字符串'
export WG_MANAGER_DB="$HOME/.wg_manager/manager.db"
wg-manager --host 0.0.0.0 --port 9000
# 也可用环境变量： WG_BIND_HOST=0.0.0.0 WG_BIND_PORT=9000 wg-manager
```

也可上传到私有 PyPI 后 `pip install global-vpn-wg-manager`。

**方式 B：Docker / Compose**

```bash
# 设置令牌后一键启动（数据在 wg-data 卷中持久化）
export WG_ADMIN_TOKEN='长随机字符串'
docker compose up -d --build

# 健康检查
curl http://127.0.0.1:9000/api/health
```

镜像以非 root 用户运行，默认监听 `0.0.0.0:9000`，数据库落在 `/data`。SSO、配额轮询等均可通过 `docker-compose.yml` 中的环境变量配置。生产环境请置于 HTTPS 反向代理之后。

> 注意：管理平台负责生成配置与管理 Peer；实际 WireGuard 接口（`wg0`）运行在有公网 IP 的 Linux 主机上。容器仅承载管理界面与 API，需能访问同机/目标机的 `wg show`（或将状态采集交给对应主机）。

### 用户订阅与支付

面向"按客户收费、客户各自持有 Peer"的场景：管理员建立客户档案，客户通过订阅获得 Peer 额度；每份订阅默认有效期 365 天、最多 10 个 Peer（均可配置）。

**套餐**：年付 ¥200.00（人民币）或等价 $29.00（美元）。可通过环境变量覆盖价格、天数与额度：

```bash
export WG_PLAN_CNY_YEAR_MINOR=20000   # 单位：分（20000 分 = ¥200）
export WG_PLAN_USD_YEAR_MINOR=2900    # 单位：美分（2900 = $29）
export WG_PLAN_DAYS=365
export WG_PLAN_PEER_LIMIT=10
```

**工作方式**：给 Peer 指定「所属客户」后，创建该 Peer 会校验客户是否有未过期的有效订阅，并受额度上限约束；未关联客户的 Peer 不受影响。订阅到期后后台定时任务会自动将其名下 Peer 停用。也可由管理员「手动开通」（如线下收款后补录）。

**支付渠道**（在管理界面「订阅与账单」里选择）：

| 渠道 | 币种 | 启用所需环境变量 |
| --- | --- | --- |
| Mock（沙箱） | CNY | 无需配置，始终可用；点「确认支付（模拟）」即完成 |
| Stripe | USD | `WG_STRIPE_SECRET_KEY`、`WG_STRIPE_WEBHOOK_SECRET`、`WG_STRIPE_SUCCESS_URL`、`WG_STRIPE_CANCEL_URL` |
| 支付宝 | CNY | `WG_ALIPAY_APP_ID`、`WG_ALIPAY_PRIVATE_KEY`、`WG_ALIPAY_PUBLIC_KEY`、`WG_ALIPAY_NOTIFY_URL`、`WG_ALIPAY_RETURN_URL`（可选） |
| 微信支付 | CNY | `WG_WECHAT_MCH_ID`、`WG_WECHAT_APP_ID`、`WG_WECHAT_SERIAL_NO`、`WG_WECHAT_PRIVATE_KEY`、`WG_WECHAT_API_V3_KEY`、`WG_WECHAT_PLATFORM_PUBLIC_KEY`、`WG_WECHAT_NOTIFY_URL` |

真实渠道的密钥均为标准格式：

- **Stripe**：secret key 以 `sk_` 开头；webhook 指向 `https://你的域名/api/billing/webhook/stripe`，事件选 `checkout.session.completed`
- **支付宝**：私钥/公钥为 PKCS#8 / PEM 文本（可把换行写成 `\n`）；沙箱网关设 `WG_ALIPAY_GATEWAY=https://openapi-sandbox.dl.alipaydev.com/gateway.do`；异步通知 URL 设为 `/api/billing/webhook/alipay`
- **微信支付 v3**：商户 API 私钥为 PEM，`WG_WECHAT_API_V3_KEY` 为 32 位 APIv3 密钥，平台公钥用于回调验签；通知 URL 设为 `/api/billing/webhook/wechat`

支付成功后，webhook（或沙箱确认）会以订单号幂等地激活对应客户的订阅，重复回调不会重复开通。所有回调均做签名验签，验签失败返回 400。

> 未配置任何真实渠道时，界面仅显示 Mock 沙箱，便于完整演示"建客户 → 下单 → 支付 → 开通 → 分配 Peer → 统计收入"全流程。真实收款请自行申请对应商户账号并填入上述密钥。

相关 API：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/billing/plan` · `/api/billing/providers` | 套餐与可用支付渠道 |
| GET/POST | `/api/customers` | 客户列表 / 创建 |
| GET/PUT/DELETE | `/api/customers/{id}` | 客户详情 / 更新 / 删除 |
| GET | `/api/subscriptions` | 订阅记录 |
| POST | `/api/subscriptions/grant?customer_id=..&days=..` | 手动开通/续期 |
| POST | `/api/subscriptions/{id}/cancel` | 取消订阅 |
| POST | `/api/billing/checkout` | 创建支付（`customer_id` + `provider`） |
| GET | `/api/billing/payments` · `/api/billing/revenue` | 支付记录 / 收入统计 |
| POST | `/api/billing/webhook/{provider}` | 支付回调（验签后激活订阅） |

### 到期邮件提醒

订阅会在到期前 **7 / 3 / 1 天**自动向客户邮箱发送提醒（后台定时扫描，每个节点每个订阅只发一次，审计可查）。默认使用日志后端——未配置 SMTP 时邮件内容写入服务端日志与审计，方便本地验证；配置 SMTP 后即真实投递。

```bash
export WG_EXPIRY_REMIND_DAYS="7,3,1"      # 提醒节点，逗号分隔，0-365
export WG_SMTP_HOST=smtp.example.com
export WG_SMTP_PORT=587                   # 465 时同时设 WG_SMTP_SSL=1
export WG_SMTP_USER=account@example.com
export WG_SMTP_PASSWORD=your-password
export WG_SMTP_FROM=noreply@example.com
export WG_SMTP_TLS=1                      # STARTTLS，默认开启
```

管理界面「订阅与账单 → 到期邮件提醒」可查看后端状态、提醒节点、发送记录，并可「立即扫描」或「发送测试邮件」。相关 API：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/billing/reminder-config` | 后端类型、发件人、提醒节点 |
| GET | `/api/billing/reminders` | 提醒发送记录 |
| POST | `/api/billing/reminders/scan` | 手动触发一次扫描（幂等） |
| POST | `/api/billing/reminders/test?email=..` | 发送测试邮件 |

### 管理员免费使用

在客户列表勾选「管理员」或点击「设为管理员」即可将该客户标记为管理员（也可创建客户时勾选）。管理员：
- 无需订阅即可创建 Peer，且不受每个订阅的 Peer 额度上限限制
- 订阅到期时其名下 Peer 不会被自动停用，也不会收到续费提醒
- 客户列表以「管理员 · 免费」徽章标注，可随时取消

相关 API：`POST /api/customers/{id}/admin?is_admin=true|false`；`is_admin` 字段也支持在客户创建/更新时直接设置。

### 安全建议

- 管理界面只监听内网，公网访问必须走 HTTPS 反向代理 + 令牌
- PresharedKey 默认开启，与 WireGuard 的 Noise 密钥交换叠加，提供额外的量子安全边际
- 密钥轮换后务必重新下载并分发客户端配置
- MITM / 密钥泄露等威胁模型下，WireGuard 已提供前向保密；仍需保护服务端私钥文件权限（600）

---

## 方案二：SOCKS5 加密隧道（实验性质）

> 仅用于学习协议原理，不适合长期生产使用。

Python + asyncio 实现：客户端本地 SOCKS5 代理 → ChaCha20-Poly1305 加密 TCP 隧道 → 服务端出口访问。

```bash
# 修改 examples/server.json 和 examples/client.json 中的 password（两端一致）
python -m global_vpn server -c examples/server.json
python -m global_vpn client -c examples/client.json
curl --socks5 127.0.0.1:1080 https://example.com
```

协议格式：外层 `[4字节长度][12字节nonce][密文+tag]`，明文 `[1字节类型][4字节长度][payload]`。
类型：`AUTH(1) CONNECT(2) DATA(3) CLOSE(4) PING(5) PONG(6)`。

限制：仅 SOCKS5 CONNECT、不支持 UDP / TUN / 全局流量、无前向保密、每条连接新建隧道。

## 测试

```bash
pytest -q                           # 全部测试（SOCKS5 + 管理平台，见 pyproject testpaths）
# 或显式指定：
pytest -q wg_manager/tests tests

# 构建独立部署包
pip install build
python -m build --wheel            # 产物在 dist/，内置 web 资源
```

## 合规说明

本项目是通用的网络加密与组网技术，仅可用于企业专线、远程办公、多分支组网、学习研究等合法场景。请遵守所在地区的法律法规，勿用于未授权访问。

## 路线图

- [x] WireGuard 密钥管理与配置生成
- [x] Web 管理界面与状态监控
- [x] Peer 流量限速与配额
- [x] 配置模板与批量导入/导出
- [x] OAuth/SSO 接入管理界面
- [x] 移动端配置二维码（SVG / PNG，官方 App 扫码导入）
- [x] Peer 流量趋势图表（1h/6h/24h/all）
- [x] 独立部署包（pip wheel + Docker/Compose）
- [x] 用户订阅与支付（年付 ¥200/$29、Stripe/支付宝/微信 + Mock 沙箱、额度与到期联动）
- [x] 到期邮件提醒（7/3/1 天、SMTP/日志后端、去重）与管理员免费使用
- [x] 日系清新风格 Web UI

## 上线前检查清单

功能开发已全部完成。代码之外的剩余工作——生产部署、真实支付/邮件/SSO 接入、运维备份与合规确认——已整理成可勾选清单，见 [`DEPLOYMENT_CHECKLIST.md`](DEPLOYMENT_CHECKLIST.md)。
