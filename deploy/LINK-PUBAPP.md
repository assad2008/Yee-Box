# YeeBox Go 服务端部署（Debian 12 + link.pubapp.dev 泛域名 + Nginx）

本文面向 **Debian GNU/Linux 12 (bookworm)**，默认部署 **托管策略 + SQLite + Web 管理控制台 + 域名模式**。设备接入、规则发布和公网访问统一使用 `link.pubapp.dev`：每条规则由设备自行配置内网目标与子域名前缀，Go 通过 Nginx 泛域名入口和 443 端口处理 HTTP/HTTPS/TCP 业务，无需为每条规则登记入口、分配端口或修改 Nginx/防火墙。

| 入口 / 组件 | 地址 | 说明 |
|---|---|---|
| **Web 管理控制台** | `https://link.pubapp.dev/boss` | Nginx 443 反向代理到 Go 管理端 `https://127.0.0.1:9443`；用户名 + 密码登录 |
| 设备接入（YB/1，TLS） | `link.pubapp.dev:7443` | Go 接入监听直接对外提供，不经 Nginx |
| 域名业务入口 | `https://<前缀>.link.pubapp.dev` | Nginx 443 终止公网 TLS 后转到 Go 业务监听 `http://127.0.0.1:9080`，按 Host 查规则；HTTP/HTTPS 直接浏览，TCP（如 SSH）用配套连接工具转接 |
| Nginx 上游（管理） | `https://127.0.0.1:9443` | Go 管理端仅监听回环 |
| Nginx 上游（业务） | `http://127.0.0.1:9080` | Go 业务入口仅监听回环，不从公网放行 |
| SSH | `22/tcp` | 服务器运维 |

关键约定：

- **管理入口固定为 `https://link.pubapp.dev/boss`**；**业务入口固定为 `https://<子域名>.link.pubapp.dev`（443）**。
- Cloudflare DNS 中在 `pubapp.dev` 区域为 `link` 与 `*.link` 分别添加指向服务器公网 IPv4 的 **A 记录，必须设为 DNS only（灰云，关闭代理）**（分别覆盖 `link.pubapp.dev` 与 `*.link.pubapp.dev`；由于已有显式的 `link` 记录，根级 `*` 无法继续覆盖其下的 `<前缀>.link.pubapp.dev`）。7443 与业务入口由服务器直接提供；Cloudflare HTTP 代理不支持 `7443`。
- 接入证书 `/etc/yeebox/{fullchain,privkey}.pem` 的 SAN 必须同时包含 `link.pubapp.dev` 与 `*.link.pubapp.dev`，用于 Go 7443 设备接入以及 Nginx 管理站点和泛域名业务站点。管理端上游证书 `/etc/yeebox/admin/{fullchain,privkey}.pem`（证书名 `link-boss`）保持独立，仅用于 Nginx → `127.0.0.1:9443`。
- 域名模式设备不限制访客来源 CIDR；**任何知道地址的人都能尝试连接已启用的服务**。设备令牌只给 ESP32 使用；启用规则前请确认内网目标服务自身有登录和权限控制，不能把子域名当作密码。
- 设备、规则、域名归属和最近上报时间存储在 `/var/lib/yeebox/data/yeebox.db`。

> 约定：`<SERVER_IP>` 为服务器公网 IPv4，`<CLOUDFLARE_API_TOKEN>` 为 Cloudflare API Token，`<ADMIN_IP>` 为可选的管理端来源限制。请替换为实际值。

---

## 1. 准备

1. 一台带公网 IPv4 的 Debian 12 服务器，具备 root / sudo 权限；已安装并运行 **Nginx**；云安全组允许 SSH。
2. 确认服务器 CPU 架构并选择对应安装包：`x86_64` → `linux-amd64`，`aarch64` → `linux-arm64`。
3. 在 Cloudflare 创建 API Token（供 Certbot DNS-01 签发证书）：
   - **My Profile → API Tokens → Create Token**，使用 **Edit zone DNS** 模板或权限 `Zone → DNS → Edit` 与 `Zone → Zone → Read`；
   - Zone Resources 选择 **Include → Specific zone → `pubapp.dev`**；
   - Token 只显示一次，请妥善保存。
4. 安装包包含：`yeebox-server`、`yeebox.service`、`config.example.json`（托管主机模板）、`admin-config.example.json`、`nginx-link.pubapp.dev.conf`、`scripts/yeebox-cert-deploy.sh`、`DEPLOY.md` 等。

---

## 2. 配置 Cloudflare DNS

在 Cloudflare 域 `pubapp.dev` → **DNS → Records** 添加两条记录：

| Type | Name | 实际覆盖 | Content | Proxy status | TTL |
|---|---|---|---|---|---|
| `A` | `link` | `link.pubapp.dev` | `<SERVER_IP>` | **DNS only（灰云）** | Auto |
| `A` | `*.link` | `*.link.pubapp.dev` | `<SERVER_IP>` | **DNS only（灰云）** | Auto |

- 两条都必须是 DNS only；若已有冲突记录请删除。因为已经存在显式 `link` 记录，必须使用 `*.link` 而不是根级 `*`，否则 `<前缀>.link.pubapp.dev` 无法解析。
- Nginx 通配符证书覆盖单层标签 `*.link.pubapp.dev`；Nginx 可能匹配多级名称，Go 会对完整域名精确查表并拒绝多级子域、错误后缀和未知域名。

验证解析：

```bash
getent ahosts link.pubapp.dev | head -1
getent ahosts test.link.pubapp.dev | head -1
# 均应输出 <SERVER_IP>
```

需要放行的入站端口（云安全组 / 主机防火墙）：

| 端口 | 用途 | 来源建议 |
|---|---|---|
| `22/tcp` | SSH | 仅运维来源 |
| `80/tcp` | Nginx HTTP → HTTPS 跳转（可选） | 任意或不需要 |
| `443/tcp` | Nginx：`/boss` 管理控制台 + 所有 `*.link.pubapp.dev` 业务 | 管理入口建议限制管理员来源；业务对需要的访问者开放 |
| `7443/tcp` | Go 设备接入（YB/1） | 设备所在网络出口 |

**不再需要为每条映射规则开放任何公网业务端口。** `9443` 与 `9080` 仅监听 `127.0.0.1`，禁止放行，并在 `reservedPorts` 中保留。

---

## 3. 上传安装包并在服务器安装基础文件

```bash
scp yeebox-server-<版本>-linux-amd64.tar.gz root@<SERVER_IP>:/tmp/
```

登录服务器：

```bash
cd /tmp
tar -xzf yeebox-server-<版本>-linux-amd64.tar.gz
cd yeebox-server-<版本>-linux-amd64

sudo apt-get update
sudo apt-get install -y certbot python3-certbot-dns-cloudflare ca-certificates openssl nginx

sudo groupadd --system yeebox 2>/dev/null || true
sudo useradd --system --gid yeebox --no-create-home --shell /usr/sbin/nologin yeebox 2>/dev/null || true

sudo install -d -o root -g yeebox -m 0750 /etc/yeebox
sudo install -d -o root -g yeebox -m 0750 /etc/yeebox/admin
sudo install -d -o yeebox -g yeebox -m 0700 /var/lib/yeebox

sudo install -o root -g root -m 0755 yeebox-server /usr/local/bin/yeebox-server
sudo install -o root -g root -m 0755 scripts/yeebox-cert-deploy.sh /usr/local/sbin/yeebox-cert-deploy

/usr/local/bin/yeebox-server version
```

---

## 4. 签发证书（Cloudflare DNS-01）

创建 Cloudflare 凭据文件（`0600`，仅 root 可读）：

```bash
sudo install -d -m 0700 /etc/letsencrypt/cloudflare
sudo install -m 0600 /dev/null /etc/letsencrypt/cloudflare/pubapp.dev.ini
sudoedit /etc/letsencrypt/cloudflare/pubapp.dev.ini
```

内容只有一行：

```ini
dns_cloudflare_api_token = <CLOUDFLARE_API_TOKEN>
```

### 4.1 公网入口证书（Certbot 证书名 `link.pubapp.dev`）

**同时申请根域名和泛域名 SAN**：

```bash
sudo certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /etc/letsencrypt/cloudflare/pubapp.dev.ini \
  --dns-cloudflare-propagation-seconds 30 \
  --cert-name link.pubapp.dev \
  -d link.pubapp.dev -d '*.link.pubapp.dev' \
  --deploy-hook /usr/local/sbin/yeebox-cert-deploy
```

Hook 会把证书复制到 `/etc/yeebox/fullchain.pem`、`/etc/yeebox/privkey.pem`，并热重载 `yeebox` 与 `nginx`。

### 4.2 管理端上游证书（Certbot 证书名 `link-boss`）

仅用于 Nginx → `https://127.0.0.1:9443` 的回环 HTTPS，SAN 仍只包含 `link.pubapp.dev`：

```bash
sudo certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /etc/letsencrypt/cloudflare/pubapp.dev.ini \
  --dns-cloudflare-propagation-seconds 30 \
  --cert-name link-boss \
  -d link.pubapp.dev \
  --deploy-hook /usr/local/sbin/yeebox-cert-deploy
```

验证 SAN 与自动续期：

```bash
sudo openssl x509 -in /etc/yeebox/fullchain.pem -noout -issuer -dates -ext subjectAltName
# 应看到 DNS:link.pubapp.dev, DNS:*.link.pubapp.dev
sudo openssl x509 -in /etc/yeebox/admin/fullchain.pem -noout -issuer -dates -ext subjectAltName
sudo systemctl enable --now certbot.timer
sudo certbot renew --dry-run
```

Hook 依据 `RENEWED_DOMAINS` 校验：`link.pubapp.dev` 证书必须同时包含 `*.link.pubapp.dev`；`link-boss` 保持独立。

---

## 5. 安装配置、初始化 SQLite 与首个管理员

```bash
sudo install -o root -g yeebox -m 0640 config.example.json /etc/yeebox/config.json
sudo install -o root -g yeebox -m 0640 admin-config.example.json /etc/yeebox/admin.json
```

托管主机配置关键项：

- `listen`: `0.0.0.0:7443`
- `publicBind`: `0.0.0.0`
- `businessListen`: `127.0.0.1:9080`（Go 域名业务监听，仅回环）
- `reservedPorts`: `[22, 80, 443, 7443, 9080, 9443]`
- `policyFile`: `/var/lib/yeebox/data/yeebox.db`
- 可选 `upstreamCaFile`: 私有 CA 证书文件路径；用于 HTTPS 回源校验节点信任的私有 CA

管理端配置关键项：

- `listen`: `127.0.0.1:9443`
- `origin`: `https://link.pubapp.dev`
- `certFile` / `keyFile`: `/etc/yeebox/admin/fullchain.pem`、`/etc/yeebox/admin/privkey.pem`
- `stateDir`: `/var/lib/yeebox`，`mode`: `manage`

初始化与校验：

```bash
sudo -u yeebox /usr/local/bin/yeebox-server db-init \
  -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
sudo -u yeebox /usr/local/bin/yeebox-server check \
  -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
```

预期 `check` 输出包含 `publicBind=0.0.0.0 devices=0`、`policyVersion=1` 与 `admin=127.0.0.1:9443`。`db-init` 只执行一次，重复执行会报 `SQLite policy already exists`。

创建首个系统管理员：

```bash
sudo -u yeebox /usr/local/bin/yeebox-server admin init \
  -admin-config /etc/yeebox/admin.json \
  -username root -display-name "管理员"
```

---

## 6. 配置 Nginx 请求分发

安装包自带 `nginx-link.pubapp.dev.conf`：

- `map $http_upgrade $yb_connection` 放在 http 上下文（`sites-enabled` 文件即在 http 上下文内包含）；
- `https://link.pubapp.dev/boss` → 302 `/boss/`，`location ^~ /boss/` → `https://127.0.0.1:9443`；
- `server_name *.link.pubapp.dev` 在 443 终止公网 TLS，校验 `$ssl_server_name = $host`（不一致返回 421），并反向代理到 `http://127.0.0.1:9080`，保留 Host、X-Real-IP、X-Real-Port、Upgrade/Connection 与长超时；
- 管理站点同样校验 SNI 与 Host 一致；
- 业务子域的 `/boss/` 只会转发给对应业务规则，不会进入管理端。

安装并检查：

```bash
sudo install -o root -g root -m 0644 nginx-link.pubapp.dev.conf /etc/nginx/sites-available/yeebox-link
sudo ln -sfn /etc/nginx/sites-available/yeebox-link /etc/nginx/sites-enabled/yeebox-link
sudo nginx -t
sudo systemctl reload nginx
```

若已有 `link.pubapp.dev` 的 server 块，请合并 `/boss` 配置并新增通配符 server，避免 `duplicate server name`。

---

## 7. 启动 systemd 服务

```bash
sudo install -o root -g root -m 0644 yeebox.service /etc/systemd/system/yeebox.service
sudo systemctl daemon-reload
sudo systemctl enable --now yeebox
sudo systemctl status yeebox --no-pager
```

确认监听：

```bash
sudo ss -lntp | grep -E ':(443|7443|9080|9443)\b'
```

应看到 `443`（Nginx）、`7443`（yeebox-server）、`127.0.0.1:9080`（yeebox-server 业务入口）、`127.0.0.1:9443`（yeebox-server 管理端）。

---

## 8. 登录 Web 管理控制台

浏览器打开 `https://link.pubapp.dev/boss`，使用 `admin init` 设置的管理员账户密码登录。安全说明：

- 密码使用 PBKDF2-HMAC-SHA256 加盐存储并有登录限流/锁定；
- 控制台 Cookie 为 `__Host-yeebox_admin`（Secure/HttpOnly/SameSite=Strict）；
- 写操作校验 Origin 与 CSRF；敏感变更需要重新验证密码与确认，可开启双人审批；
- 管理入口可通过 Nginx `allow <ADMIN_IP>; deny all;` 或安全组进一步限制来源。

---

## 9. 设备接入、规则发布与访问验证

### 9.1 Go 管理端添加设备

登录控制台进入「设备列表 → 添加设备」：

1. 填写方便辨认的名称（可留空自动生成），选择所属组后提交；**不需要负责人、来源 CIDR、端口段或手填设备 ID**。
2. 新设备默认使用域名模式并启用。提交成功后，页面一次性显示 43 字符设备令牌，请立即点击复制。
3. 令牌明文只出现在本次成功响应中；列表、详情、变更历史、审计、日志、导出和幂等重放都不会返回明文。若响应丢失或令牌遗失，可在设备详情点击「重新签发令牌」撤销旧令牌并获取新令牌；更换 ESP32 硬件时使用「更换硬件」，显式解除旧设备 ID 绑定并重新签发。
4. 尚未绑定前设备列表显示「待绑定」，最近上报为空。启用双人审批时，令牌在批准落地时签发。

### 9.2 ESP32 设备端

在已联网 ESP32 的「内网穿透 → 设备接入」：

1. 粘贴设备令牌，点击「保存并连接」。固件接入地址固定为 `link.pubapp.dev:7443`，TLS 证书校验名与 SNI 固定为 `link.pubapp.dev`；无需也不能修改 host/port/设备 ID。
2. 设备首次接入前自动生成 16 位设备 ID（`^[a-z2-7]{16}$`）并写入出厂命名空间，重启、OTA、换令牌和普通恢复出厂都会保留该 ID；首次认证时 Go 将其与设备记录绑定，即使没有规则管理端也能看到在线。
3. 在「映射规则」添加规则：选择服务类型（HTTP/HTTPS/TCP）、填写内网主机与端口，可选填「子域名前缀」（例如 `nas` → `https://nas.link.pubapp.dev`，留空由 Go 自动分配 12 位前缀）。HTTP/HTTPS 默认目标端口分别为 80/443；内网服务支持明文 HTTP 时优先选「HTTP 回源」避免二次 TLS；暴露本机管理后台可点「填入本机管理后台（HTTP 8080）」（`127.0.0.1:8080`）。仅内网服务只提供 HTTPS 时选「HTTPS 回源」，由 Go 通过隧道校验内网证书链与名称（默认校验目标主机名，可在高级选项指定证书名）。
4. 规则保存后先显示「待同步」；收到 Go 的有效 `RULE_RESULT` 后显示「已发布」并可复制 HTTPS 地址。源限制已取消，启用前请确认内网服务自身鉴权。

### 9.3 三类服务访问方式

| 规则 | 访问方式 |
|---|---|
| HTTP 内网服务（如 `192.168.1.20:8080`） | 浏览器打开分配的 `https://<前缀>.link.pubapp.dev`；Go 按规则代次复用隧道与上游 keep-alive 连接 |
| HTTPS 内网服务（如 `nas.home.example:443`） | 浏览器打开 `https://<前缀>.link.pubapp.dev`，Go 在隧道内与内网目标建立 TLS 并校验证书；仅内网仅提供 HTTPS 时使用 |
| 通用 TCP（如 SSH `192.168.1.30:22`） | 打开该 HTTPS 地址可见连接说明页；使用配套连接工具 `yeebox-connect <https://地址> 127.0.0.1:2222`，再连接本机 `127.0.0.1:2222`。工具通过 `https://<域名>/_yb/tcp` 的加密 WebSocket 传输，服务器不增加公网业务端口 |

错误响应：未知/已撤销地址返回 404；设备离线、心跳暂停、维护或暂停规则返回 503；内网目标连接或证书失败返回 502；配对超时返回 504。响应只包含简短原因，不披露内网地址或凭据。

### 9.4 在线状态

设备认证成功后每 30 秒发送一次 PING，Go 按当前控制连接更新最近上报时间并批量落库（30 秒一次，断开时补写）。管理端显示：

- 已添加未绑定：待绑定；
- 距最近认证/心跳不足 60 秒：在线；
- 静默 60～90 秒：心跳暂停（暂停新会话，收到有效心跳恢复）；
- 静默达到 90 秒或明确断开：离线（撤下活动路由并清理会话，保留最近上报时间）；
- 管理员停用或授权过期：已停用/已过期并撤销连接。

---

## 10. 日常运维

```bash
sudo journalctl -u yeebox -f
sudo systemctl status yeebox --no-pager
sudo systemctl status nginx --no-pager
sudo ss -lntp | grep -E ':(443|7443|9080|9443)\b'
sudo -u yeebox /usr/local/bin/yeebox-server check \
  -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
```

- 修改主机配置或续期公网证书后执行 `check` 并 `systemctl reload yeebox`；修改 Nginx 后 `nginx -t && systemctl reload nginx`；修改 `listen` 或管理端配置需重启。
- 数据库备份使用 `db-backup`（目标为新文件）：
  ```bash
  sudo install -d -o yeebox -g yeebox -m 0700 /var/backups/yeebox
  sudo -u yeebox /usr/local/bin/yeebox-server db-backup \
    -state-dir /var/lib/yeebox -out "/var/backups/yeebox/yeebox-$(date -u +%Y%m%dT%H%M%SZ).db"
  ```
  升级前请先备份；另备份 `/etc/yeebox/`、Nginx 配置与 Cloudflare 凭据。
- 回退旧二进制需配合恢复升级前的数据库、配置和兼容固件，并核对吊销记录，避免恢复失效凭据或重新开放旧端口。
- 旧版通过登记入口与端口段发布 TCP 业务的方式在迁移期仅保留只读兼容；域名模式设备不会出现在旧端口池/来源策略/准入模拟页面中。

---

## 11. 常见问题

| 现象 | 排查 / 处理 |
|---|---|
| `/boss` 返回 502 | 确认 `yeebox` 运行且监听 `127.0.0.1:9443`；查看 `journalctl -u yeebox` 与 Nginx 错误日志 |
| 业务子域返回 404 | 子域未发布、已停用、改名后旧地址或拼写/多级域名错误；确认 Host 为单层 `<前缀>.link.pubapp.dev` |
| 业务子域返回 503 | 设备离线/心跳暂停/维护/管理员暂停规则或配额不足；查看管理端设备与规则状态 |
| 业务子域返回 502 | 设备已在线但内网目标拒绝连接、DNS 失败或 HTTPS 回源证书校验失败；检查 ESP32 目标与证书/`upstreamCaFile` |
| 业务子域返回 421 | 访问时 SNI 与 Host 不一致，或客户端不支持通配符证书；确认使用 `https://<前缀>.link.pubapp.dev` |
| 业务子域返回 504 | 设备配对超时或排队超时；检查设备网络与并发/队列限制 |
| `nginx -t` 报 `duplicate server name` | 合并现有站点的 `/boss` 配置并添加通配符 server |
| 证书 SAN 缺少 `*.link.pubapp.dev` | 用 `-d link.pubapp.dev -d '*.link.pubapp.dev'` 重新签发（DNS-01） |
| 设备连不上 7443 / TLS 失败 | 确认 `link.pubapp.dev` DNS only A 记录、443/7443 放行、证书 SAN 与 `listen 0.0.0.0:7443` |
| 认证失败 `AUTH_FAILED` | 设备令牌错误/已撤销，或设备当前上报的 16 位 ID 与另一条绑定冲突；必要时「更换硬件」解除旧绑定并重签 |
| 子域名提示被占用 `DOMAIN_IN_USE` | 前缀已被其他规则占用；换一个前缀或改回原前缀，Go 不会随机替换 |
| 写控制台返回 `AUDIT_DEGRADED` | 检查磁盘空间与 `/var/lib/yeebox/history/audit/` 权限 |
| 临时需要不启用控制台 | 参见仓库 `deploy/INSTALL.md` 与 `server/DEPLOY.md` 的内联模式；仅兼容旧版端口模式 |
