# 上线前检查清单

> 本清单记录**代码之外**的剩余工作。功能开发已完成并推送，剩下的都是部署、接入真实服务、运维与合规事项。
> 每完成一项请勾选 `[x]`，便于长期跟踪。

---

## 1. 生产部署

- [ ] 准备一台有公网 IP 的 Linux 服务器（Debian/Ubuntu 或 CentOS/RHEL 系）
- [ ] 安装 WireGuard 工具：`apt install wireguard` 或 `yum install wireguard-tools`
- [ ] 开放 UDP 端口（默认 `51820`，或按服务端 `public_host` 配置的端口）和防火墙规则
- [ ] 开启内核转发：`net.ipv4.ip_forward=1`，并按实际网卡配置 NAT/路由
- [ ] 部署管理平台（二选一）：
  - [ ] pip wheel：`pip install .` 后运行 `wg-manager --host 0.0.0.0 --port 9000`
  - [ ] Docker/Compose：`WG_ADMIN_TOKEN=... docker compose up -d --build`
- [ ] 设置 `WG_ADMIN_TOKEN`（长随机字符串）或完成 OIDC/SSO 配置；**不要留空暴露公网**
- [ ] 配置域名/DNS 指向服务器
- [ ] 配置 HTTPS 反向代理（Nginx/Caddy/Traefik 等），管理界面不要裸 HTTP 暴露
- [ ] 在管理界面填写服务端设置（`public_host`、`PostUp`/`PostDown` 等），下载 `wg0.conf`
- [ ] 将 `wg0.conf` 放到 `/etc/wireguard/wg0.conf`，权限 `600`，执行 `wg-quick up wg0`
- [ ] 设置开机自启：`systemctl enable wg-quick@wg0`
- [ ] 创建第一个 Peer，下载配置或扫码导入官方 WireGuard 客户端
- [ ] 验证客户端握手成功、能访问预期的内网/出口资源
- [ ] 验证健康检查：`curl https://你的域名/api/health`

## 2. 真实第三方服务配置

> 不配置也能用：支付有 Mock 沙箱，邮件默认写日志，SSO 可关闭并用静态令牌。下面是正式上线要补的。

### 支付渠道（按实际需要启用）

- [ ] **Stripe（美元）**：申请账号，设置 `WG_STRIPE_SECRET_KEY`、`WG_STRIPE_WEBHOOK_SECRET`、`WG_STRIPE_SUCCESS_URL`、`WG_STRIPE_CANCEL_URL`
- [ ] Stripe webhook 指向 `https://你的域名/api/billing/webhook/stripe`，事件选 `checkout.session.completed`
- [ ] **支付宝（人民币）**：设置 `WG_ALIPAY_APP_ID`、`WG_ALIPAY_PRIVATE_KEY`、`WG_ALIPAY_PUBLIC_KEY`、`WG_ALIPAY_NOTIFY_URL`、`WG_ALIPAY_RETURN_URL`（可选）
- [ ] 支付宝异步通知地址设为 `https://你的域名/api/billing/webhook/alipay`；沙箱用 `WG_ALIPAY_GATEWAY=https://openapi-sandbox.dl.alipaydev.com/gateway.do`
- [ ] **微信支付 v3（人民币）**：设置 `WG_WECHAT_MCH_ID`、`WG_WECHAT_APP_ID`、`WG_WECHAT_SERIAL_NO`、`WG_WECHAT_PRIVATE_KEY`、`WG_WECHAT_API_V3_KEY`、`WG_WECHAT_PLATFORM_PUBLIC_KEY`、`WG_WECHAT_NOTIFY_URL`
- [ ] 微信通知地址设为 `https://你的域名/api/billing/webhook/wechat`
- [ ] 在 Mock 或真实渠道完成一次「建客户 → 下单 → 支付 → 开通订阅 → 分配 Peer」端到端验证

### 邮件提醒

- [ ] 准备 SMTP 账号与发件人，设置 `WG_SMTP_HOST`、`WG_SMTP_PORT`、`WG_SMTP_USER`、`WG_SMTP_PASSWORD`、`WG_SMTP_FROM`
- [ ] 465 端口设 `WG_SMTP_SSL=1`，587 保持 `WG_SMTP_TLS=1`
- [ ] 按需调整提醒节点 `WG_EXPIRY_REMIND_DAYS`（默认 `7,3,1`）
- [ ] 在「订阅与账单 → 到期邮件提醒」发送测试邮件，确认真实投递成功

### 企业 SSO（可选，但企业场景推荐）

- [ ] 在 Keycloak/Okta/Azure AD 等 IdP 注册 confidential client，回调地址填 `https://你的域名/auth/callback`
- [ ] 设置 `WG_OIDC_ISSUER`、`WG_OIDC_CLIENT_ID`、`WG_OIDC_CLIENT_SECRET`、`WG_OIDC_REDIRECT_URI`、`WG_SESSION_SECRET`
- [ ] 配置邮箱域名白名单 `WG_OIDC_ALLOWED_DOMAINS` 或精确白名单 `WG_OIDC_ALLOWED_EMAILS`
- [ ] 用真实企业账号登录一次，确认 `/api/me` 身份正确

## 3. 运维、备份与日常运营

- [ ] 建立 SQLite 数据库定期备份（默认 `$HOME/.wg_manager/manager.db`，Docker 在 `wg-data` 卷）
- [ ] 备份 WireGuard 私钥、`/etc/wireguard/wg0.conf`、管理平台环境变量/密钥文件
- [ ] 备份文件存放在与服务器隔离的位置，并定期做一次恢复演练
- [ ] 配置监控：管理界面可达性、`/api/health`、WireGuard 握手状态、磁盘空间、HTTPS 证书有效期
- [ ] 建立系统/依赖安全更新节奏，更新后回归验证客户端连接与支付回调
- [ ] 按业务需要创建客户、标记管理员、开通订阅、分配 Peer、分发配置/二维码
- [ ] 按需设置 Peer 限速与配额，并确认 `tc` 限速规则已加入服务端配置
- [ ] 定期检查审计日志、支付记录、提醒发送记录

## 4. 合规确认与安全收尾

- [ ] 由法务/合规确认远程办公、多分支组网、企业跨境专线在所在地区的使用边界与审批要求
- [ ] 如涉及跨境专线或数据出境，确认运营商资质、备案/许可、日志留存要求
- [ ] **轮换此前在对话中明文出现过的 GitHub token**，并启用最小权限与过期时间
- [ ] 所有密钥/令牌（管理员令牌、支付密钥、SMTP 密码、OIDC secret、API v3 key）只放环境变量或密钥管理服务，**绝不提交仓库**
- [ ] 服务端私钥文件权限保持 `600`，管理界面公网访问必须 HTTPS + 令牌/SSO
- [ ] 密钥轮换或 Peer 重新生成后，及时重新下载并分发客户端配置

---

## 完成判定

当上面四类全部勾选、且端到端验证通过时，这个项目就从「开发完成」进入「生产可用」状态。

相关文档：`README.md`（功能说明与配置参考）。
