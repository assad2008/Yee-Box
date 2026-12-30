# YeeBox Go 服务端部署（Debian 12 + link.pubapp.dev + Nginx，默认启用 Web 管理控制台）

本文面向 **Debian GNU/Linux 12 (bookworm)**，默认部署 **托管策略 + SQLite + Web 管理控制台**。服务器已有 **Nginx**，由 Nginx 在 443 端口统一接收 HTTPS 请求并分发到 Go 管理端；所有入口只使用 `link.pubapp.dev`，不新增任何子域名。**管理端仅使用用户名 + 密码登录，无需客户端证书绑定。**

| 入口 / 组件 | 地址 | 说明 |
|---|---|---|
| **Web 管理控制台** | `https://link.pubapp.dev/boss` | 由 **Nginx 443** 提供 HTTPS 并反向代理到 Go 管理端 `127.0.0.1:9443`；用户名 + 密码登录 |
| 设备接入（YB/1，TLS） | `link.pubapp.dev:7443` | Go 接入监听直接对外提供，不经 Nginx |
| 业务端口 | 如 `link.pubapp.dev:18080` | 由控制台入口策略按需绑定，仅对授权来源开放，不经 Nginx |
| Nginx 上游 | `https://127.0.0.1:9443` | Go 管理端仅监听回环地址，不直接暴露公网 |
| SSH | `22/tcp` | 服务器运维 |

关键约定：

- **管理入口固定为 `https://link.pubapp.dev/boss`**（访问 `/boss` 会跳转到 `/boss/`；旧路径 `/admin/` 保留兼容）。
- Cloudflare DNS 中 `link.pubapp.dev` 是指向服务器公网 IPv4 的 **A 记录，必须设为 DNS only（灰云，关闭代理）**。Nginx 443、设备接入 7443 和动态 TCP 业务端口都由服务器直接提供；Cloudflare 橙云代理不支持 `7443` 和动态 TCP 端口。
- **Nginx 负责 443 端口分发**：`/boss` 及其下所有路径（页面、静态资源、`/boss/api/v1/...` 接口）反向代理到 Go 管理端 `https://127.0.0.1:9443`。
- **管理端登录只需要账户和密码**（密码 12–128 字符，PBKDF2-HMAC-SHA256 加盐存储），没有默认密码，不要求也不校验客户端证书。
- 接入证书（`/etc/yeebox/{fullchain,privkey}.pem`）同时用于 Go 7443 接入和 Nginx 443 公网入口；管理端上游证书（`/etc/yeebox/admin/{fullchain,privkey}.pem`）仅用于 Nginx → Go 回环 HTTPS。两张证书都由 Let's Encrypt 通过 Cloudflare DNS-01 签发，SAN 都是 `link.pubapp.dev`，在 Certbot 中使用不同的证书名（`link.pubapp.dev` 与 `link-boss`）分别续期。
- 设备、入口、ACL、封禁、配额等全部在 Web 控制台管理，状态存储在 `/var/lib/yeebox/data/yeebox.db`。

> 约定：`<SERVER_IP>` 为服务器公网 IPv4，`<CLOUDFLARE_API_TOKEN>` 为 Cloudflare API Token，`<AUTHORIZED_IP>` 为获准访问业务端口的客户端公网 IP，`<ADMIN_IP>` 为管理员访问控制台的来源公网 IP（可选限制）。请替换为实际值。

---

## 1. 准备

1. 一台带公网 IPv4 的 Debian 12 服务器，具备 root / sudo 权限；已安装并运行 **Nginx**（`systemctl status nginx`）；云安全组允许 SSH。
2. 确认服务器 CPU 架构，选择对应安装包：

   ```bash
   uname -m
   ```

   - `x86_64` → 使用 `linux-amd64` 包；
   - `aarch64` → 使用 `linux-arm64` 包。
3. 在 Cloudflare 创建 API Token（供 Certbot DNS-01 签发证书）：
   - 登录 Cloudflare → **My Profile → API Tokens → Create Token**；
   - 使用 **Edit zone DNS** 模板，或自定义权限：`Zone → DNS → Edit` 与 `Zone → Zone → Read`；
   - Zone Resources 选择 **Include → Specific zone → `pubapp.dev`**；
   - Token 只显示一次，请妥善保存。
4. 安装包内容（示例为 amd64 包）：

   ```text
   yeebox-server-1.0.0-linux-amd64/
   ├── yeebox-server                      # Linux 静态二进制（CGO_ENABLED=0）
   ├── yeebox.service                     # systemd 单元（托管模式 + Web 管理端，默认）
   ├── config.example.json                # 托管主机配置模板（7443 + SQLite）
   ├── admin-config.example.json          # Go 管理端配置模板（127.0.0.1:9443，origin=https://link.pubapp.dev）
   ├── nginx-link.pubapp.dev.conf         # Nginx 站点模板（443 → /boss → 127.0.0.1:9443）
   ├── config.inline.example.json         # 可选的旧版内联模式模板（默认不使用）
   ├── yeebox-inline.service              # 可选的无管理端单元（默认不使用）
   ├── scripts/yeebox-cert-deploy.sh      # Certbot 证书部署/续期 Hook（两张证书 + reload nginx）
   └── DEPLOY.md                          # 本文
   ```

---

## 2. 配置 Cloudflare DNS

在 Cloudflare 控制台进入域 `pubapp.dev` → **DNS → Records → Add record**：

| 字段 | 值 |
|---|---|
| Type | `A` |
| Name | `link` |
| IPv4 address | `<SERVER_IP>` |
| Proxy status | **DNS only（灰云，必须关闭代理）** |
| TTL | Auto |

说明：

- **不要开启橙色云朵（Proxied）**：`link.pubapp.dev` 同时承载 7443 原始 TCP/TLS、动态业务 TCP 端口和 443 Nginx 管理入口；Cloudflare HTTP(S) 代理不支持 `7443` 及动态 TCP 端口，开启后设备会连不上或 TLS 失败。
- 若已有同名 CNAME/AAAA 记录，请删除或改为上述 A 记录。不需要添加任何其他子域名。

验证解析：

```bash
getent ahosts link.pubapp.dev | head -1
# 应输出 <SERVER_IP>
```

需要放行的入站端口（云安全组 / 主机防火墙）：

| 端口 | 用途 | 来源建议 |
|---|---|---|
| `22/tcp` | SSH | 仅运维来源 |
| `80/tcp` | Nginx HTTP → HTTPS 跳转（可选） | 任意或不需要 |
| `443/tcp` | Nginx → `/boss` Web 管理控制台 | 管理员来源 IP（固定时建议限制）；控制台使用强密码策略与登录限流/锁定 |
| `7443/tcp` | Go 设备接入（YB/1） | 设备所在网络出口；如出口固定可限制来源 |
| 实际业务端口，如 `18080/tcp` | 穿透业务（Go 动态监听） | 仅授权客户端来源 `<AUTHORIZED_IP>` |

`9443` 仅监听 `127.0.0.1`，**不要放行**。`443` 被 Nginx 管理入口占用，已在 `reservedPorts` 中保留，不能再作为穿透业务端口。

---

## 3. 上传安装包并在服务器安装基础文件

在运维机上传安装包（以 amd64 为例）：

```bash
scp yeebox-server-1.0.0-linux-amd64.tar.gz root@<SERVER_IP>:/tmp/
```

登录服务器执行：

```bash
cd /tmp
tar -xzf yeebox-server-1.0.0-linux-amd64.tar.gz
cd yeebox-server-1.0.0-linux-amd64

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

> 服务器已有 Nginx 时，`apt-get install nginx` 不会覆盖现有站点配置；若提示配置文件差异请先确认再继续。

预期输出类似：

```text
yeebox-server 1.0.0 (protocol YB/1, go1.27.5 linux/amd64)
```

---

## 4. 签发证书（Cloudflare DNS-01）

创建 Cloudflare 凭据文件（`0600`，仅 root 可读）：

```bash
sudo install -d -m 0700 /etc/letsencrypt/cloudflare
sudo install -m 0600 /dev/null /etc/letsencrypt/cloudflare/pubapp.dev.ini
sudoedit /etc/letsencrypt/cloudflare/pubapp.dev.ini
```

文件内容只有一行：

```ini
dns_cloudflare_api_token = <CLOUDFLARE_API_TOKEN>
```

### 4.1 公网入口证书（Certbot 证书名 `link.pubapp.dev`）

供 Go 设备接入（7443）和 Nginx（443，`https://link.pubapp.dev/boss`）使用；Hook 会把证书复制到 `/etc/yeebox/fullchain.pem`、`/etc/yeebox/privkey.pem`，并热重载 `yeebox` 与 `nginx`：

```bash
sudo certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /etc/letsencrypt/cloudflare/pubapp.dev.ini \
  --dns-cloudflare-propagation-seconds 30 \
  --cert-name link.pubapp.dev \
  -d link.pubapp.dev \
  --deploy-hook /usr/local/sbin/yeebox-cert-deploy
```

### 4.2 管理端上游证书（Certbot 证书名 `link-boss`）

同一域名 `link.pubapp.dev` 的独立证书，仅用于 Nginx → `https://127.0.0.1:9443` 的 Go 管理端上游；Hook 会复制到 `/etc/yeebox/admin/fullchain.pem`、`/etc/yeebox/admin/privkey.pem`：

```bash
sudo certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /etc/letsencrypt/cloudflare/pubapp.dev.ini \
  --dns-cloudflare-propagation-seconds 30 \
  --cert-name link-boss \
  -d link.pubapp.dev \
  --deploy-hook /usr/local/sbin/yeebox-cert-deploy
```

首次运行按提示输入邮箱并同意服务条款（第二个证书会复用已有账户）。验证文件与证书 SAN：

```bash
sudo ls -l /etc/yeebox/fullchain.pem /etc/yeebox/privkey.pem \
  /etc/yeebox/admin/fullchain.pem /etc/yeebox/admin/privkey.pem
sudo openssl x509 -in /etc/yeebox/fullchain.pem -noout -issuer -dates -ext subjectAltName
sudo openssl x509 -in /etc/yeebox/admin/fullchain.pem -noout -issuer -dates -ext subjectAltName
sudo certbot certificates
```

两张证书都应为 Let's Encrypt 签发、当前有效，SAN 包含 `DNS:link.pubapp.dev`；`certbot certificates` 中应能看到 `link.pubapp.dev` 与 `link-boss` 两个证书名。

开启自动续期并演练：

```bash
sudo systemctl enable --now certbot.timer
systemctl status certbot.timer --no-pager
sudo certbot renew --dry-run
```

续期 Hook 行为：

- `link.pubapp.dev` 续期：复制新证书后执行 `systemctl reload yeebox`（SIGHUP 热重载接入证书）并执行 `systemctl reload nginx`（Nginx 使用 `/etc/yeebox/fullchain.pem`），不中断既有转发；
- `link-boss` 续期：复制新证书后执行 `systemctl restart yeebox`（Go 管理端 TLS 证书只在进程启动时加载；会有短暂的优雅排空/重启，设备会自动重连）。

> Hook 依据 Certbot 证书名（`/etc/letsencrypt/live/<证书名>`）区分两张证书，请保持 `--cert-name link.pubapp.dev` 与 `--cert-name link-boss` 不变。

---

## 5. 安装配置、初始化 SQLite 与首个管理员

安装托管主机配置和 Go 管理端配置（默认值已适配 Nginx + `/boss`，无需修改；`config.example.json` 的 `reservedPorts` 包含 443 与 9443）：

```bash
sudo install -o root -g yeebox -m 0640 config.example.json /etc/yeebox/config.json
sudo install -o root -g yeebox -m 0640 admin-config.example.json /etc/yeebox/admin.json
```

默认 Go 管理端配置为：

- `listen`: `127.0.0.1:9443`（仅回环，由 Nginx 反代）
- `origin`: `https://link.pubapp.dev`
- `certFile` / `keyFile`: `/etc/yeebox/admin/fullchain.pem`、`/etc/yeebox/admin/privkey.pem`
- `stateDir`: `/var/lib/yeebox`
- `mode`: `manage`

初始化 SQLite 策略库、校验配置：

```bash
sudo -u yeebox /usr/local/bin/yeebox-server db-init \
  -config /etc/yeebox/config.json \
  -admin-config /etc/yeebox/admin.json

sudo -u yeebox /usr/local/bin/yeebox-server check \
  -config /etc/yeebox/config.json \
  -admin-config /etc/yeebox/admin.json
```

预期输出：

```text
SQLite initialized: /var/lib/yeebox/data/yeebox.db (version 1, 0 devices)
config OK: listen=0.0.0.0:7443 publicBind=0.0.0.0 devices=0 reservedPorts=5 descriptorBudget=241 policyVersion=1 admin=127.0.0.1:9443 mode=manage origin=https://link.pubapp.dev
```

`db-init` 只执行一次；重复执行会报 `SQLite policy already exists`，不要覆盖。

创建首个系统管理员 `root`（只需用户名和密码，无需任何证书）：

```bash
sudo -u yeebox /usr/local/bin/yeebox-server admin init \
  -admin-config /etc/yeebox/admin.json \
  -username root \
  -display-name "管理员"
```

按提示输入并重复个人密码（12–128 字符，无默认密码）。成功输出：

```text
admin created: username=root role=system_admin (no default password)
```

其他管理员后续在控制台“账户权限”中创建（生成 15 分钟单次激活码；新管理员在 `/boss` 页面点击“使用激活码激活账户”，输入用户名、激活码并设置个人密码后即可用用户名 + 密码登录）。

---

## 6. 配置 Nginx 请求分发

安装包自带 `nginx-link.pubapp.dev.conf`，核心转发逻辑：

- `https://link.pubapp.dev/boss` → 302 到 `/boss/`；
- `https://link.pubapp.dev/boss/`（页面、静态资源）与 `/boss/api/v1/...`（接口）→ `https://127.0.0.1:9443`（保留 `/boss` 前缀，Go 端自动剥离 `/boss` 处理 API）；
- 管理登录使用**用户名 + 密码**，不要求客户端证书；`/boss` 只通过 HTTPS 提供；
- Nginx 透传原始 `Host`（`link.pubapp.dev`）与 `Origin`，Go 端继续执行严格的 Host/Origin 校验。

检查服务器上是否已有 `link.pubapp.dev` 的 Nginx 配置（避免 `server_name` 冲突）：

```bash
sudo grep -R "link.pubapp.dev" /etc/nginx/ || true
```

- 如果**没有**现有站点使用 `link.pubapp.dev`：直接安装模板：

  ```bash
  sudo install -o root -g root -m 0644 nginx-link.pubapp.dev.conf /etc/nginx/sites-available/yeebox-link
  sudo ln -sfn /etc/nginx/sites-available/yeebox-link /etc/nginx/sites-enabled/yeebox-link
  ```

- 如果**已有** `link.pubapp.dev` 的 server 块：不要新建重复的 `server_name`，把模板中的 `location = /boss` 与 `location ^~ /boss/` 合并到现有 `server` 块中；如原来的 `/` 有其他用途，不要覆盖它。模板中的 `ssl_certificate` / `ssl_certificate_key` 可改为该站点已有证书，续期 Hook 仍会 reload Nginx。

检查并加载 Nginx：

```bash
sudo nginx -t
sudo systemctl reload nginx
sudo systemctl status nginx --no-pager
```

说明：

- 模板包含 80 端口 `link.pubapp.dev` → HTTPS 跳转，以及把 `/` 跳转到 `/boss/` 的可选 `location = /`；若 `link.pubapp.dev/` 还有别的站点用途，删除根路径跳转即可；
- Nginx 使用 `ssl_certificate /etc/yeebox/fullchain.pem` 与 `ssl_certificate_key /etc/yeebox/privkey.pem`（由第 4.1 步签发并自动续期）；
- 模板中 `proxy_ssl_verify off` 是因为上游是回环地址上的 Go 管理端；Nginx 到上游仍走 HTTPS。

---

## 7. 启动 systemd 服务

```bash
sudo install -o root -g root -m 0644 yeebox.service /etc/systemd/system/yeebox.service
sudo systemctl daemon-reload
sudo systemctl enable --now yeebox
sudo systemctl status yeebox --no-pager
sudo journalctl -u yeebox -n 80 --no-pager
```

预期日志包含：

- `event=started`：`listen=0.0.0.0:7443`、`protocol=YB/1`；
- `event=admin_started`：`listen=127.0.0.1:9443`、`mode=manage`、`origin=https://link.pubapp.dev`。

确认监听：

```bash
sudo ss -lntp | grep -E ':(443|7443|9443)\b'
```

应看到：

- `443`：Nginx（公网入口）；
- `7443`：`yeebox-server`（设备接入，公开监听）；
- `127.0.0.1:9443`：`yeebox-server`（Go 管理端，仅回环）。

---

## 8. 登录 Web 管理控制台（`https://link.pubapp.dev/boss`）

确保云安全组 / 主机防火墙允许你的管理员来源访问 `443/tcp`（Nginx）。

浏览器直接打开：

```text
https://link.pubapp.dev/boss
```

（会自动跳转到 `https://link.pubapp.dev/boss/`；无需安装客户端证书、无需修改 hosts、无需 SSH 隧道。）

输入用户名 `root` 和 `admin init` 时设置的密码即可登录。

安全说明：

- 管理员账户密码使用 PBKDF2-HMAC-SHA256（600000 次迭代、随机盐）存储；连续失败会临时锁定账户并触发全局限流；
- 控制台 Cookie 为 `__Host-yeebox_admin`（Secure/HttpOnly/SameSite=Strict，Path=/），空闲 30 分钟 / 绝对 12 小时过期；
- 写操作校验 `Origin` 与 `X-CSRF-Token`；敏感变更需要在 5 分钟内重新输入密码，并填写原因/确认项；可在策略中开启双人审批；
- 如需进一步缩小暴露面，可在云安全组和/或 Nginx 模板的 `allow <ADMIN_IP>; deny all;` 中限制 `443` 的管理员来源 IP；
- 不要将 `9443` 暴露到公网；Go 管理端仅绑定 `127.0.0.1`。

---

## 9. 登记设备、创建入口并验证业务

### 9.1 生成设备 Token

在服务器执行：

```bash
/usr/local/bin/yeebox-server token new
```

输出包含：

- `YeeBox device token ...` 下方的 43 字符原值：**只填到设备端 Web 管理页**，不要写入配置或日志；
- `tokenHash ...` 下方的 64 位小写十六进制摘要：**粘贴到 Web 控制台登记设备凭据**。

### 9.2 在 Web 控制台登记设备与入口

登录 `https://link.pubapp.dev/boss/` 后，按页面引导完成：

1. **设备**：新建设备（例如 ID `box-01`、启用状态），填写上一步的 `tokenHash`、授权端口范围（例如 `[18080, 18089]`）、授权访问来源 CIDR（例如 `<AUTHORIZED_IP>/32`，单 IP 写 `/32`，最多 8 条，不能填 `0.0.0.0/0`）以及 `maxRules` / 会话 / 排队 / 带宽等配额；
2. **入口 / 映射规则**：为设备创建入口（例如公网端口 `18080`，协议/标签按需选择）并关联设备规则；业务 HTTPS 由设备侧内网目标服务终止，节点只透传 TCP；
3. **统一变更流程**：每次写入先预览差异与影响，填写原因并确认（敏感变更需重新输入密码，若启用双人审批还需另一名管理员批准），然后应用。

控制台保存后策略即时生效；可先只配置一台设备和一个入口（如 `18080`）做验证。

### 9.3 配置设备端

在设备 Web 管理页的「内网穿透」配置中填写：

- 服务器地址 / 域名：`link.pubapp.dev`
- 接入端口：`7443`
- TLS 校验名（如单独填写）：`link.pubapp.dev`
- 设备 ID：与控制台登记一致，例如 `box-01`
- 设备 Token：`token new` 输出的 43 字符**原值**
- 添加规则：例如公网端口 `18080` → 内网目标 `192.168.x.x:8080`（以实际内网服务为准）

保存并重连后，在服务器查看日志与监听：

```bash
sudo journalctl -u yeebox -n 100 --no-pager | grep -E 'control_auth_ok|rule_sync|rule_bind|rule_down|auth_failed|rule_acl_deny'
sudo ss -lntp | grep -E ':(443|7443|18080)\b'
```

预期日志依次出现 `control_auth_ok`、`rule_sync`、`rule_bind`，且 `18080` 开始监听。

### 9.4 防火墙与安全组

云安全组和主机防火墙仅放行：

- `443/tcp`：Nginx Web 管理控制台（建议仅管理员来源 IP `<ADMIN_IP>`）；
- `7443/tcp`：Go 设备接入（如设备出口 IP 固定可进一步限制来源）；
- 实际使用的业务端口（如 `18080/tcp`）：仅对授权来源 IP 开放；
- SSH：仅运维来源。

若服务器启用了 `ufw`，示例（**不要遗漏 SSH 放行**；Nginx 如已放行 443 可跳过）：

```bash
sudo ufw status
sudo ufw allow 443/tcp
# 更严格（推荐）：只允许管理员来源访问管理控制台
# sudo ufw allow from <ADMIN_IP> to any port 443 proto tcp
sudo ufw allow 7443/tcp
sudo ufw allow from <AUTHORIZED_IP> to any port 18080 proto tcp
```

不需要为 DNS-01 签发证书开放 80/443 给证书验证路径；443 仅用于 Nginx。`9443` 不要放行。

### 9.5 验收业务

从 `sourceCidrs` 允许的客户端机器访问：

```bash
curl -v --connect-timeout 5 http://link.pubapp.dev:18080/
```

- 授权来源应能正常访问；
- 未授权来源应被拒绝，服务器日志记录 `event=rule_acl_deny`；
- 如业务为 TLS/HTTPS，访问地址使用 `https://link.pubapp.dev:<业务端口>/`，由内网目标服务终止 TLS；节点只转发 TCP，不持有业务网站证书。若业务使用 Cloudflare 上的其他自定义域名且走非标 TCP 端口，该域名同样必须设为 DNS only。

---

## 10. 日常运维

```bash
# 实时日志 / 最近日志
sudo journalctl -u yeebox -f
sudo journalctl -u yeebox -n 120 --no-pager

# 服务状态与端口
sudo systemctl status yeebox --no-pager
sudo systemctl status nginx --no-pager
sudo ss -lntp | grep -E ':(443|7443|9443)\b'

# 校验配置（不启动）
sudo -u yeebox /usr/local/bin/yeebox-server check \
  -config /etc/yeebox/config.json \
  -admin-config /etc/yeebox/admin.json
```

### 10.1 配置变更与重载

- 修改主机配置 `/etc/yeebox/config.json` 或续期公网证书后：

  ```bash
  sudo -u yeebox /usr/local/bin/yeebox-server check -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
  sudo systemctl reload yeebox
  sudo journalctl -u yeebox -n 30 --no-pager | grep -E 'reload_ok|reload_failed'
  ```

- 修改 Go 管理端配置 `/etc/yeebox/admin.json`（如 `origin`、`mode`、监听端口）后需要重启：

  ```bash
  sudo -u yeebox /usr/local/bin/yeebox-server check -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
  sudo systemctl restart yeebox
  ```

- 修改 Nginx 配置后：`sudo nginx -t && sudo systemctl reload nginx`。
- 修改 `listen`（接入监听地址）也必须重启生效。
- 设备、入口、ACL、封禁、配额等业务策略在控制台应用后立即生效，无需重启。

### 10.2 Token 轮换

1. `/usr/local/bin/yeebox-server token new` 生成新 Token；
2. 在控制台设备凭据中新增新 `tokenHash`（保留旧摘要），提交变更并应用；
3. 设备端改填新原值并重连，确认 `control_auth_ok`；
4. 在控制台删除旧 `tokenHash` 并应用（使用旧凭据的控制连接会被撤销）。

### 10.3 证书续期

`certbot.timer` 会自动运行；续期成功后 Hook 自动更新对应证书并热重载/重启：

```bash
sudo certbot certificates
sudo certbot renew --dry-run
```

> 提醒：`link.pubapp.dev` 续期会依次重载 `yeebox` 与 `nginx`；`link-boss` 续期会重启 `yeebox`（Go 管理端 TLS 证书只在启动时加载）。`--dry-run` 默认不执行 deploy hook。

如证书已手动更新但服务未加载，可 `sudo systemctl reload yeebox`（接入证书）、`sudo systemctl reload nginx`（Nginx 证书）或 `sudo systemctl restart yeebox`（管理端上游证书）；也可登录控制台后在“证书”页执行证书重载动作。

### 10.4 备份

完整 SQLite 快照使用 `db-backup`（目标必须是尚不存在的新文件；网页内的策略备份不包含账户、审计、历史、流量与告警数据）：

```bash
sudo install -d -o yeebox -g yeebox -m 0700 /var/backups/yeebox
sudo -u yeebox /usr/local/bin/yeebox-server db-backup \
  -state-dir /var/lib/yeebox \
  -out "/var/backups/yeebox/yeebox-$(date -u +%Y%m%dT%H%M%SZ).db"
```

同时备份并加密保管：`/etc/yeebox/`（配置、证书）、`/etc/nginx/sites-available/yeebox-link`（或你的 Nginx 配置）、`/etc/letsencrypt/cloudflare/pubapp.dev.ini`、`/var/lib/yeebox/history/audit/`。

### 10.5 升级二进制

```bash
# 在服务器上传并解压新版本安装包后，进入新版本解压目录
sudo cp -a /usr/local/bin/yeebox-server /usr/local/bin/yeebox-server.bak
sudo -u yeebox /tmp/yeebox-server-<新版本>-linux-amd64/yeebox-server check \
  -config /etc/yeebox/config.json -admin-config /etc/yeebox/admin.json
sudo install -o root -g root -m 0755 /tmp/yeebox-server-<新版本>-linux-amd64/yeebox-server /usr/local/bin/yeebox-server
sudo systemctl restart yeebox
sudo systemctl status yeebox --no-pager
```

回滚时把 `yeebox-server.bak` 换回并重启；数据库回滚请使用升级前的 `db-backup` 快照（详见仓库 `server/DEPLOY.md` 第 13 节）。

---

## 11. 常见问题

| 现象 | 排查 / 处理 |
|---|---|
| `https://link.pubapp.dev/boss` 返回 502 Bad Gateway | Nginx 到 Go 上游不通：确认 `systemctl status yeebox`、`ss -lntp` 有 `127.0.0.1:9443`；查看 `journalctl -u yeebox` 与 Nginx 错误日志 `/var/log/nginx/error.log` |
| `https://link.pubapp.dev/boss` 打不开 / 连接超时 | 检查 Cloudflare A 记录是否为灰云且指向 `<SERVER_IP>`；云安全组/主机防火墙是否放行 `443/tcp`；`nginx -t` 与 `systemctl status nginx` 是否正常 |
| `nginx -t` 报 `duplicate server name "link.pubapp.dev"` 或证书文件不可读 | 已有同域名 server 块，按第 6 节合并配置而不是新建重复站点；确认 `/etc/yeebox/fullchain.pem` 与 `privkey.pem` 已由第 4.1 步生成（root 可读） |
| 访问 `/boss` 返回 404 或仍是旧界面 | 确认二进制为包含 `/boss` 路由的本版本；Nginx 必须把 `/boss/...` **原样**转发给 9443（不要 rewrite 掉 `/boss`）；清理浏览器缓存重试 |
| 访问 `/boss` 返回 302 但浏览器进入 `/boss/` 后空白/资源 404 | 确认 Nginx `location ^~ /boss/` 使用 `proxy_pass https://127.0.0.1:9443;`（末尾没有多余路径）；页面静态资源位于 `/boss/app.js`、`/boss/app.css` |
| 登录返回 401 `INVALID_CREDENTIALS` | 用户名或密码错误；连续失败会临时锁定账户（5 分钟），等待后重试或由其他管理员解锁；确认 `admin init` 设置的密码 |
| 账户登录提示待激活 | 新账户需先在 `/boss` 页面使用激活码激活并设置密码 |
| 管理端 403 `ORIGIN_FORBIDDEN` / `BAD_HOST` | 浏览器地址必须为 `https://link.pubapp.dev` 下的 `/boss/`（Origin 必须精确为 `https://link.pubapp.dev`）；Nginx 必须转发 `Host $host` 且不要改写 `Origin`；`admin.json` 的 `origin` 必须是 `https://link.pubapp.dev`（不带路径/端口） |
| 登录后很快退出 | 会话空闲 30 分钟 / 绝对 12 小时过期；账户被禁用、密码被重置或角色/组范围变化会立即废止旧会话 |
| `admin listen port 9443 must be listed in host reservedPorts` | `config.json` 的 `reservedPorts` 缺少 `9443`；使用 `config.example.json` 模板 |
| `admin manage mode requires a managed policyFile` | 主机配置用了内联 `devices` 而不是 `policyFile`；使用 `config.example.json` 托管模板 |
| `managed SQLite policy does not exist; run db-init first` | 尚未执行 `db-init`，或 `policyFile` 与 `stateDir` 不一致；确认使用本文模板后执行第 5 步 |
| `SQLite policy already exists` | 已经初始化过，不要重复 `db-init`；直接 `check` 或从备份恢复 |
| `admin init failed: management accounts are already initialised` | 已创建过管理员；直接登录控制台，或从备份恢复后处理 |
| Certbot 报 Cloudflare 验证失败 | Token 是否包含 `Zone:DNS:Edit` 与 `Zone:Zone:Read`、范围是否包含 `pubapp.dev`；`pubapp.dev.ini` 权限是否 `0600`；查看 `/var/log/letsencrypt/letsencrypt.log` |
| Certbot Hook 报 `unsupported certificate lineage` | 证书名被改动；保持 `--cert-name link.pubapp.dev`（接入/Nginx）与 `--cert-name link-boss`（管理端上游） |
| 设备连不上 7443 / TLS 握手失败 | DNS 是否为灰云 A 记录指向 `<SERVER_IP>`；安全组/防火墙是否放行 `7443/tcp`；`/etc/yeebox/fullchain.pem` SAN 是否为 `link.pubapp.dev`；`listen` 是否为 `0.0.0.0:7443` |
| 日志 `auth_failed` / `DEVICE_BUSY` | Token 原值与控制台登记的 `tokenHash` 不匹配或已撤销；`DEVICE_BUSY` 表示同设备 ID 已有在线控制连接 |
| 控制台显示入口已生效但端口未监听 | 查看 `journalctl` 中 `rule_sync` 结果：`PORT_DENIED`（端口未授权/命中保留端口 80/443/9443 等/与其他入口冲突）、`ACL_DENIED`、`QUOTA_EXCEEDED`、`PORT_IN_USE`、`LISTENER_FAILED` |
| 端口已监听但外部访问失败 | 依次检查云安全组/防火墙 → 访问来源是否在入口 ACL/设备授权 CIDR（日志 `rule_acl_deny`）→ 设备端内网目标服务是否可达；若刚改过策略，确认变更已应用 |
| 写入控制台返回 503 `AUDIT_DEGRADED` | 检查 `df -h` 与 `/var/lib/yeebox/history/audit/` 权限；审计恢复可写后会自动解除 |
| 敏感变更被拒绝 | 需在 5 分钟内重新输入密码（重新认证），填写原因/确认项；若启用双人审批，需另一名管理员批准 |

---

## 12. 可选：不启用 Web 管理控制台（仅作降级/兼容）

默认部署不需要本节。仅在明确不需要控制台时，才使用安装包中的 `config.inline.example.json` 和 `yeebox-inline.service`：没有 `admin.json`、没有 9443 上游和 SQLite 初始化步骤，设备与 Token 摘要直接维护在 `config.json`，执行 `check` 后启动。该方法及完整回退/排空步骤见仓库内 `deploy/INSTALL.md`、`server/DEPLOY.md`。
