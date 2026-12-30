# YeeBox 内网穿透配置简化与泛域名接入调整方案

本文是待实施方案。沿用现有 Go 单节点、SQLite、ESP32 Web 管理端和 YB/1 隧道。调整设备登记、规则发布和公网接入方式，保留控制连接、数据转发、会话配对、限流和审计。

## 1. 调整后的使用流程

1. 在 [Go 管理端](https://link.pubapp.dev/boss)点击「添加设备」，可填写方便辨认的名称。提交后复制一次性显示的设备令牌。列表先显示「待绑定」。
2. 在已联网的 ESP32 上打开「内网穿透 → 设备接入」，粘贴令牌，点击「保存并连接」。设备自动生成并上报 16 位设备 ID，Go 完成绑定。即使还没有规则，管理端也能看到设备在线。
3. 在 ESP32 的「映射规则」里选择服务类型、填写内网主机和端口，按需填写「子域名前缀」。例如输入 `nas`，保存并启用后即可使用 `https://nas.link.pubapp.dev`。新建规则时留空则由 Go 自动分配。两端都能复制生效后的 HTTPS 地址。无需在 Go 端再登记入口、分配端口或修改 Nginx。

以下地址仅为示例。每条规则独占一个子域名，路径和查询参数留给业务使用。

| ESP32 上的规则 | 子域名前缀 | 复制给访问者的地址 | 访问方式 |
|---|---|---|---|
| HTTP，`192.168.1.20:8080` | `office-web` | `https://office-web.link.pubapp.dev` | 浏览器直接打开网页 |
| HTTPS，`nas.home.example:443` | `nas` | `https://nas.link.pubapp.dev` | 浏览器打开网页，Go 通过隧道校验内网服务证书 |
| TCP，`192.168.1.30:22` | 留空，自动分配 | `https://p6kf2s4nq7tb.link.pubapp.dev` | 浏览器打开连接说明，访问端连接工具使用同一地址转接 SSH |

**三类服务都使用 HTTPS 地址和 443 端口。** HTTP 和 HTTPS 可直接在浏览器使用。SSH 等原生 TCP 协议需要访问端工具做协议转换，详见第 5 节。

**取消来源 CIDR 后，任何知道地址的人都能尝试连接已启用的服务。** 设备令牌只给 ESP32 使用。启用规则时明确提示检查目标服务自己的登录和权限，不能将子域名当作密码。

## 2. 设备登记和首次绑定

### 2.1 Go 管理端生成令牌

目前 [设备登记页](../server/internal/admin/www/app.js)要求手填设备 ID、端口段和来源。要启用认证，还需在命令行生成令牌并将摘要填回页面。建议保留现有 `device.create` 变更流程，调整表单和提交逻辑。

- 新设备默认使用域名模式，签发成功即允许接入，首次绑定前没有可访问的业务。名称可自动生成，分组沿用管理员权限范围，配额取现有默认值并与板端能力协商。前端自动带入常规登记原因。创建、编辑、详情、列表、搜索和导出移除设备负责人 `owner`。旧数据只做兼容读取，其他模块的负责人不受影响。
- 沿用 `/boss/api/v1/changes/preview` 和 `apply` 的权限、版本、幂等及审计检查。预览只表示会签发令牌。实际提交时调用 [auth.GenerateToken()](../server/internal/auth/token.go)，生成现有格式的 43 字符 Base64URL 令牌，将 SHA-256 摘要写入设备的 `tokenSlots`，随策略一并提交。启用双人审批时在批准落地时签发。
- 先保存脱敏的幂等结果，再仅向本次成功提交的授权响应附加明文。页面提供复制按钮并禁止缓存。预览、审批记录、审计、日志、导出、幂等重放和后续查询均不含明文。同一请求重试不得重复创建设备或再次签发令牌。响应丢失或令牌遗失时可重新签发并撤销旧令牌，沿用现有吊销及断开机制。

### 2.2 ESP32 只填写令牌

| 项目 | 调整方式 |
|---|---|
| 接入地址 | 固件统一使用 `link.pubapp.dev:7443`，TLS 证书校验名和 SNI 固定为 `link.pubapp.dev`。连接、探测、重连和数据连接共用同一配置来源 |
| 接入页面 | 唯一需要填写的接入参数为令牌。保留停用、清除、重连和状态显示。设备 ID 只读。并发、跨网段目标授权等沿用默认值或收进高级选项 |
| 本地接口 | 沿用 `PUT /api/v1/tunnel/server`，首次「保存并连接」只需提交 `deviceToken`，自动启用并绑定当前网络。后续省略令牌沿用已保存值。拒绝通过接口覆盖 `host`、`port`、`tlsServerName`、`deviceId`。读取只返回 `tokenSet` 等状态和只读信息 |
| 本地保存 | 复用独立凭据存储。当前 [tunnel_server_put](../main/web_server.c) 先提交快照再写令牌，需避免中途失败后用旧令牌启动。建议先暂存新凭据，再以快照版本切换有效凭据，失败保持原有效配置。页面区分「已保存」「已连接」和「认证失败」 |
| 首次身份 | 复用 [device_identity.c](../main/device_identity.c) 的 `nvs/yb_factory`，新增独立键 `tunnel_id`。首次接入前在 Wi-Fi 启动后用 `esp_fill_random()` 取 10 字节，编码为无填充小写 Base32，严格匹配 `^[a-z2-7]{16}$`。写入并读回成功后才上报。[ESP-IDF 随机数说明](https://docs.espressif.com/projects/esp-idf/en/v5.5.4/esp32/api-reference/system/random.html) |
| 身份生命周期 | 重启、OTA、换令牌和普通恢复出厂保留该 ID。恢复出厂清除令牌并关闭穿透。备份不导出身份和令牌，导入不覆盖本机身份。NVS 读取异常时报告错误，避免每次启动都生成新 ID |

### 2.3 先添加设备，后获知设备 ID

保留 [policy.Device](../server/internal/policy/model.go) 的 `InternalID` 和 `ID` 作为服务端内部关联键及既有管理接口索引，创建时自动分配。管理页面的「设备 ID」只展示 ESP32 实际上报的 `deviceId`，未绑定时留空。这样分组、统计、审计和权限记录无需在首次连接时改主键。

1. Go 编译策略时为有效令牌摘要建立索引。[handleAuth](../server/internal/device/manager.go) 在域名模式下按摘要定位设备，再用现有 `VerifyToken` 验证，核对启用状态、有效期和吊销记录。16 位 ID 标识上报设备，令牌证明其有权接入。
2. 首次有效 `AUTH` 在 SQLite 事务中检查并绑定 `InternalID ↔ deviceId`，两列分别唯一。与停用、换令牌和退役操作串行复核，提交成功后才建立控制连接并返回 `AUTH_OK`。同一对身份重试幂等，两台设备同时使用同一令牌时只能有一台绑定成功。
3. 再次接入必须同时匹配令牌所属记录与绑定 ID。令牌轮换保留绑定和域名。ID 冲突或令牌被另一设备使用时拒绝覆盖并记录原因。更换硬件由有权限的管理员显式解除旧绑定、撤销旧令牌并重新签发，旧会话随即失效。
4. `PROBE` 只校验待绑定资格或已有绑定，不占用绑定、不挤掉在线设备、不刷新在线时间。当前控制连接按原管理键索引，数据连接继续使用 `controlId`、`sessionId` 和一次性配对票据。

## 3. 规则只在 ESP32 配置

[映射规则页](../main/www/views.js)保留服务类型、内网主机、内网端口、启停和可选名称。名称留空时自动生成。HTTP、HTTPS 默认端口分别为 80、443。规则 ID 自动生成并在本机持久化，编辑名称或目标时保持不变，删除后新建使用新 ID。保留原有测试、重试、删除、限速、超时和并发设置，后面三项收进高级选项。

**每条规则都能自定义 `xxx.link.pubapp.dev` 中的 `xxx`。** 在「子域名前缀」输入框两侧固定显示 `https://` 和 `.link.pubapp.dev`，实时预览完整地址。输入框只编辑前缀，规则显示名称、内网主机、设备接入域名和证书校验名互不联动。HTTP、HTTPS、TCP 均适用。

本地规则接口和快照新增可选字段 `subdomain`。移除 `remotePort`、`publicHost`、`publicPort`、`allowedSources` 的输入和必填校验。规则保存后先显示「待同步」，以本次有效 `RULE_RESULT` 返回的域名显示「已发布」和复制按钮。Go 管理端展示设备、规则 ID、类型、HTTPS 地址及生效状态，保留暂停能力，不要求管理员分配端口池、预约入口或再填一遍内网目标。

### 3.1 来源限制要在两端同时移除

| 位置 | 域名模式的调整 |
|---|---|
| ESP32 配置和连接 | [config_validate.c](../components/config_store/config_validate.c) 去掉公网端口范围、重复端口及来源必填检查。[tunnel_client.c](../components/tunnel_client/tunnel_client.c) 处理 `OPEN` 时不再调用 `ip_in_any_source` 判定来源 |
| Go 配置与策略 | [policy/model.go](../server/internal/policy/model.go) 和 [config/config.go](../server/internal/config/config.go) 同步取消设备 `portRanges`、`sourceCidrs` 的必填约束。组、模板、入口及历史来源策略不再为新规则注入 CIDR 限制。旧版端口池、来源策略和准入模拟页面不再显示域名设备 |
| Go 规则与会话 | [app/rules.go](../server/internal/app/rules.go) 跳过端口预约、重复端口和来源包含关系校验。[session/session.go](../server/internal/session/session.go) 和 [policy/engine.go](../server/internal/policy/engine.go) 在接入、出队和配对复查时均按域名规则授权，不再按访客 IP 或 CIDR 筛选。保留设备禁用、过期、维护、规则暂停和配额检查 |

**规则数量与公网端口解耦。** 现有 Go 配置校验将 `maxRules` 上限压到授权端口数。域名模式没有端口段，沿用该计算会使上限变为零。调整为按节点上限、设备配额和板端启用能力取最小值。ESP32 在 `AUTH` 和 `PROBE` 中用 `YB_BOARD_MAX_ENABLED_RULES` 上报可同时启用的规则数，保留本地总规则数上限。

保留 ESP32 对**内网目标**的限制和换网复核。`extraTargetCidrs` 只用于额外授权跨网段的内网目标，同网段不需要填写。现有 `target_ip_allowed()` 把直连私网判断写成只接受 `/8`、`/12`、`/16`，会误拒常见的 `192.168.1.0/24`。改用 `config_ipv4_private(ip)` 判断目标是否为私网，再按实际 STA 掩码检查同网段。保留对设备自身、中转节点、网络地址、广播、环回和配网 AP 的排除，域名解析后也做相同检查。

### 3.2 自定义子域名与自动分配

- **自定义前缀**时，ESP32 去掉首尾空白并统一转为小写。例如输入 `Office-Web`，保存为 `office-web`。允许 1～63 个英文字母、数字或连字符，首尾必须是字母或数字。拒绝完整域名、点号、通配符、协议、端口及路径。ESP32 和 Go 使用相同校验规则。
- **新建时留空**，Go 首次启用时分配 12 位小写 Base32 前缀，遇到冲突自动重试。已有规则留空时沿用已分配地址。用户可以随时在 ESP32 上改填新的前缀。
- **前缀重复时**，Go 返回「该子域名已被占用，请换一个」，不覆盖原有规则，也不擅自换成随机地址。ESP32 可先检查本机重名，跨设备以 Go 提交结果为准。离线保存仅显示「待同步」，预览地址不代表已占用。

### 3.3 域名归属和改名

在现有 [SQLite 初始化与迁移](../server/internal/storage/sqlite.go) 中增加两个小表，存储持久归属。在线状态和实时路由继续由 Go 在内存维护。

| 建议表名 | 关键字段和约束 |
|---|---|
| `device_bindings` | `internal_id` 主键，`device_id` 唯一，另存绑定时间、最近上报时间 |
| `rule_domains` | 规范化后的 `label` 为主键，保存 `internal_id`、`rule_id`、`is_current`、创建时间和管理端暂停标记。对 `is_current=1` 的 `(internal_id, rule_id)` 建唯一索引，确保每条规则只有一个当前域名 |

- 自定义与自动分配共用同一张表。Go 在事务中确认前缀归属，同时申请同一前缀时只有一条规则成功。同一规则重复申请自己的当前前缀直接返回原地址。修改显示名称或目标、重连、重发快照、服务重启和令牌轮换均不改地址。
- 改名时先确认新前缀可用，再在同一事务中切换当前记录，保留原暂停状态。成功后撤下旧路由，旧地址返回 404，不跳转。历史前缀仅允许原规则改回，防止旧链接指向其他服务。若新前缀冲突，原域名归属不变，界面提示改回原前缀或另选名称重试。其他规则不受影响。
- 在内存中将完整域名映射到当前 `controlId + ruleId + gen` 对应的会话规则。仅在授权通过、域名归属提交成功且结果帧已入队后开放访问，保证设备先收到结果再收到 `OPEN`。旧连接的延迟关闭只能移除自己这一代的路由。
- 现有快照只包含启用的规则。规则从快照消失时立即下线路由并清理会话，保留域名归属，避免将停用误判为删除。重新启用原规则恢复原地址。删除后重新创建的规则分配新地址，旧地址不转给其他设备。设备退役后作废旧映射并保留标签占用记录。
- 新增的两张表只在绑定、分配、变更和记录最近上报时间时写入。路由查询及数据转发不查库。启动时恢复域名归属，待新控制连接认证和同步成功后再发布。

## 4. 在 YB/1 上增量调整消息

保留 12 字节帧头、消息类型、严格 JSON、请求 ID、快照重传和 `rev/gen` 规则。新设备在 `AUTH` 和 `PROBE` 中携带 `mode: "domain"`，服务端仅对登记为该模式的设备确认并回显。旧固件没有该字段，升级过渡期按旧协议处理。模式由服务端授权并在控制连接内固定，拒绝混用两种字段，禁止通过降级绕过授权。

| 消息 | 域名模式下的变化 |
|---|---|
| `AUTH` / `PROBE` | 复用 `deviceId`、`deviceToken`、固件和容量字段。上报 ID 必须符合 16 位格式 |
| `AUTH_OK` / `PROBE_OK` | 保留容量限制，省去 `limits.portRanges` 和 `limits.sourceCidrs`。`AUTH_OK` 另下发 `heartbeatSec=30`、`deadSec=90` |
| `RULE_SYNC` | 增加 `serviceType` 和可选的 `subdomain`。只发送规范化后的前缀，留空时省略该字段，不发送完整域名、公网端口及来源。仅 HTTPS 增加用于证书验证的 `tlsName`，默认取目标主机名或 IP。实际目标解析和拨号仍在 ESP32 完成 |
| `RULE_RESULT` | 成功项用 `publicHost` 返回完整域名，失败项返回 `publicHost: null` 和错误码。移除该模式的 `boundPort`。新增 `DOMAIN_INVALID`、`DOMAIN_IN_USE`、`DOMAIN_ALLOC_FAILED`，分别表示格式错误、前缀被占用和分配失败。设备校验固定后缀、单层标签和指定的前缀，统一拼接 `https://` |
| `PING/PONG`、`OPEN/BIND/READY`、`DATA/FIN/RST` | 保留现有消息体和配对流程。心跳沿用已认证控制连接，不重复上传令牌 |

以第一条 HTTP 规则为例，下面分别是建议的同步及应答正文。

```json
{
  "rev": 7,
  "rules": [
    { "id": "r7k2pm", "gen": 7, "serviceType": "http", "subdomain": "office-web", "maxSessions": 2, "idleTimeoutSec": 60, "bandwidthKbps": 0 }
  ]
}
```

```json
{
  "rev": 7,
  "results": [
    { "id": "r7k2pm", "gen": 7, "code": "OK", "publicHost": "office-web.link.pubapp.dev" }
  ]
}
```

两端同步修改 [C 消息编解码](../components/yb_protocol/yb_messages.c)、[Go 消息校验](../server/internal/protocol/messages.go) 和[共享测试向量](../tests/protocol/vectors.json)。`rule_fingerprint` 与 `NormalizeRuleForCompare` 纳入规范化后的 `subdomain`、服务类型和证书名，修改前缀或更换目标均更新 `gen`。两端同步更新错误码白名单。[rule_ack.h](../components/tunnel_client/rule_ack.h) 的重复应答和 `RULE_DOWN` 判断改为识别域名结果，禁止旧应答恢复已撤销路由。用两种板型的启用上限验证快照不超过 8192 字节。

## 5. Nginx 泛域名与 Go 业务入口

### 5.1 入口划分

| 外部入口 | 服务端处理 |
|---|---|
| `https://link.pubapp.dev/boss/` | 沿用现有 Nginx 精确域名站点，转到管理端 `https://127.0.0.1:9443` |
| `link.pubapp.dev:7443` | 沿用 Go 的 YB/1 TLS 设备接入，供 ESP32 控制连接和数据连接使用 |
| `https://*.link.pubapp.dev` | Nginx 在 443 终止公网 TLS，转到同一 Go 进程新增的业务监听 `http://127.0.0.1:9080`。按 Host 查找规则 |

保留现有 `link` 的 DNS only A 记录，再添加 `*.link` 的 DNS only A 记录指向同一公网 IPv4。沿用现有 Cloudflare DNS-01，给证书名 `link.pubapp.dev` 同时申请 `-d link.pubapp.dev -d '*.link.pubapp.dev'`，复用[证书部署脚本](../deploy/yeebox-cert-deploy.sh)。管理回环证书 `link-boss` 保持独立。[Let's Encrypt 的 DNS-01 说明](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge)

在 [Nginx 站点模板](../deploy/nginx-link.pubapp.dev.conf) 保留原管理站点，增加以下配置。将 9080 加入 Go 保留端口，禁止从公网直连 9080、9443。外部业务只开放 443，不为各规则放行端口。

```nginx
# map 放在 http 上下文，和 server 同级
map $http_upgrade $yb_connection {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name *.link.pubapp.dev;
    ssl_certificate     /etc/yeebox/fullchain.pem;
    ssl_certificate_key /etc/yeebox/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    if ($ssl_server_name != $host) { return 421; }

    location / {
        proxy_pass http://127.0.0.1:9080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Real-Port $remote_port;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $yb_connection;
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

管理站点也校验 SNI 与 Host 一致。Go 仅接受来自本机代理的访客信息，重新构造转发头，拒绝多级子域、错误后缀及未知域名。业务子域的 `/boss/` 也只到对应业务，永不路由到管理端。Nginx 的通配符可能匹配多级名称，因此 Go 需对完整域名精确查表。[Nginx 域名匹配规则](https://nginx.org/en/docs/http/server_names.html)和[反向代理请求头说明](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header)

### 5.2 复用已有隧道建立连接

```text
访问者 → Nginx 443 → Go 业务入口 → 按 Host 查当前规则
                                  ↓
                  现有会话准入、排队、OPEN、BIND、READY
                                  ↓
                   YB/1 数据 TLS → ESP32 → 内网目标
```

在 Go 新增业务处理器和一个按规则打开隧道流的适配函数。域名规则复用 `RegisterRule`，用内存路由替代 `listeners.Bind`，不在 `0.0.0.0` 创建逐规则监听。当前 [session](../server/internal/session/session.go) 和 [relay](../server/internal/relay/relay.go) 在访问端直接使用 `*net.TCPConn`，建议只将这一侧的参数改为支持 `CloseWrite` 的 `net.Conn` 接口，原有 TCP 连接可继续使用。

业务处理器和会话模块通过一对有背压、支持截止时间和半关闭的进程内连接交接。沿用原准入和配对逻辑，增加就绪或失败通知，`READY` 成功后才把流交给上层。请求取消、排队超时、规则撤销或配对失败时释放两端和配额。保留现有数据帧、双向转发、计量和半关闭处理，ESP32 继续只向本地配置的目标拨号。

### 5.3 三种内网服务的处理方式

#### HTTP 回源

Go 使用 [httputil.ReverseProxy](https://pkg.go.dev/net/http/httputil#ReverseProxy)，通过自定义 [Transport.DialContext](https://pkg.go.dev/net/http#Transport) 获取指定规则的隧道流，不按请求中的地址直接拨号。保留请求方法、路径、查询、正文和业务 WebSocket 升级，向后端传递公网 Host 和原始 HTTPS 协议。HTTP/HTTPS 回源按 `controlId + ruleId + gen + instance` 独立维护 keep-alive 连接池，池大小遵循规则并发上限，空闲时间略短于规则空闲超时；路由替换、撤销或关闭时立即关闭空闲连接，避免跨设备、跨代次串用连接。处理指向当前后端的跳转和 Cookie 域，将业务 Cookie 限定在当前主机。Nginx 到 Go 业务入口也使用 HTTP/1.1 keepalive；固件启用 TLS session ticket 以缩短新建数据连接的握手。

#### HTTPS 回源

公网 TLS 在 Nginx 结束，Go 在隧道流上与内网目标再建一层 TLS。按规则的 `tlsName` 校验证书链和名称，DNS 名同时用于 SNI。使用 IP 时证书应覆盖该 IP，或在规则高级选项指定证书对应名称。私有 CA 在节点配置信任，校验失败返回 502，禁止静默跳过校验或降级为明文。界面将「HTTPS 透传」改为「HTTPS 回源」。公网入口可以读取 HTTP 内容，内网证书名也会传给节点。仅内网服务只提供 HTTPS 时选择该模式；内网服务支持明文 HTTP 时优先选择「HTTP 回源」避免二次 TLS，暴露本机管理后台时直接填 `127.0.0.1:8080`（HTTP）使用设备本地管理入口。[Go TLS 服务端名称校验说明](https://pkg.go.dev/crypto/tls#Config)

#### 通用 TCP 转接

建议配套提供一个轻量访问端连接工具，输入同一个 `https://xxx.link.pubapp.dev`，只在访问者本机监听回环端口。每个本地连接向该域名的 `/_yb/tcp` 发起 HTTPS 升级，使用加密 WebSocket 传输二进制数据。约定数据、单向结束和复位消息，支持半关闭、背压和断线清理。该路径仅在 TCP 类型域名生效，不占用网页规则的路径。普通 GET 返回连接说明，不建立内网会话。工具不接收设备令牌，目标由规则唯一指定，不接受客户端传入任意目的地址。[Nginx WebSocket 代理说明](https://nginx.org/en/docs/http/websocket.html)与 [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html)

例如，访问者把第三条规则的 HTTPS 地址粘贴到连接工具，选择本机端口 `127.0.0.1:2222`，再用 SSH 连接该本机端口。这条规则只使用服务器的 443 端口，22 是内网目标端口，2222 仅在访问者本机可用。

#### 错误处理

在发送响应或确认协议升级前，路由不存在或已撤销时返回 404，已分配但设备离线、心跳暂停或维护时返回 503，目标连接或证书失败返回 502，配对超时返回 504。已升级的连接通过关闭帧或复位消息结束。响应只提供简短原因，不披露内网地址或凭据。

## 6. 每 30 秒上报在线状态

复用 `PING/PONG`，不新增 HTTP 上报接口或第二条定时任务。认证通过时立即记录一次在线，之后 ESP32 每 30 秒发送一次 `PING`，Go 按当前控制连接关联设备并以接收时间更新 `lastHeartbeat`，随即回复 `PONG`。没有启用规则时照常上报。以单调时钟计算超时，界面展示服务端时间。

| 判定条件 | 管理端显示 | 行为 |
|---|---|---|
| 已添加，尚未成功绑定 | 待绑定 | 最近上报为空，不触发离线告警 |
| 控制连接有效，距最近认证或心跳不足 60 秒 | 在线 | 允许已发布规则接入 |
| 静默达到 60 秒且不足 90 秒 | 心跳超时 | 暂停新会话，收到有效心跳后恢复 |
| 静默达到 90 秒，或已明确断开 | 离线 | 撤下活动路由，清理会话，保留最近上报时间。明确断开立即生效 |
| 管理员停用或授权过期 | 已停用或已过期 | 撤销连接，拒绝重新认证 |

30 秒为固定上报周期，60 秒暂停和 90 秒离线为建议容错值。ESP32 对匹配的 `PONG` 采用同样阈值，超时后复用已有重连退避。手工探测和旧控制连接的迟到事件不改变当前在线状态。

- 当前 C 和 Go 消息解析都固定校验 `15/45`。同步更新域名模式的编解码、固件定时及日志、[Go 鉴权响应](../server/internal/device/manager.go)和[控制连接看门狗](../server/internal/device/control.go)。兼容期按控制连接区分新旧阈值，防止 30 秒时误暂停。
- 扩展 [deviceView](../server/internal/admin/handlers_resources.go) 和 [controlStateOf](../server/internal/admin/views.go)。列表与详情显示名称、实际设备 ID、在线状态、最近上报时间和规则数。沿用后台轮询刷新，建议间隔 10 秒。设备在线与规则可用分别显示，域名发布成功不再依赖 `boundPort` 或监听器状态。
- 内存实时更新最近上报时间，按 30 秒批量落库，断开时补写。离线时读取最后一次有效上报，避免回退到旧的登录时间。Go 重启后已绑定设备先显示离线，重新认证后恢复在线。

## 7. 实施顺序与回退

1. **先升级 Go。** 使用现有 `db-backup` 备份数据库，另存部署配置。为 SQLite 增加从 `user_version=1` 到 2 的事务迁移，新库直接创建完整结构。先支持新旧两种消息，再启用域名设备登记和业务监听。旧设备只在迁移期保留原端口及限制。新设备只能使用域名模式。
2. **再部署公网入口。** 配置 DNS、证书和 Nginx，执行 `nginx -t`，验证管理登录、设备接入及未知子域拒绝行为。更新 [部署说明](../deploy/LINK-PUBAPP.md)、[主机模板](../deploy/config.link.pubapp.dev.example.json)及发布包，移除逐规则开放防火墙端口的步骤。
3. **升级固件并逐台切换。** 在 [config_store.c](../components/config_store/config_store.c) 读取旧快照时，先识别旧版本再转换校验，避免旧字段触发整机配置恢复。保留 Wi-Fi、规则 ID、名称、内网目标及限额。旧规则的 `subdomain` 默认为空，不从原 `publicHost` 自动提取前缀。忽略旧服务器配置和手填 ID，不将其他节点的旧令牌发往固定域名。旧规则默认停用，明确提示「原来源限制将取消」后由管理员逐条启用。同步更新[备份恢复](../components/system_manager/system_manager.c)及页面提示。
4. **收尾和回退。** 原设备登记可转换为域名模式，沿用内部记录，撤销旧令牌并签发新令牌。切换时撤销旧入口，验收通过后关闭旧公网业务端口并停用旧模式。异常时先下线业务路由，保留管理入口。回退旧二进制需配套恢复升级前的数据库、配置和兼容固件，核对迁移后新增的吊销记录，避免恢复失效凭据或开放旧端口。

## 8. 验收清单

| 场景 | 通过条件 |
|---|---|
| 全新接入 | Go 添加设备即可复制令牌，无需负责人、来源、端口段或手填 ID。ESP32 只填令牌后，无规则也能显示在线。授权端口数为零时仍能启用多条规则 |
| 身份与令牌 | ID 为 16 位随机字符，重启和 OTA 后不变。错误令牌、冒用同一令牌、并发抢绑、旧令牌重用均不会覆盖已绑定身份。测试连接不消耗绑定 |
| 自定义前缀 | 三种服务均能指定前缀。`NAS` 归一化为 `nas`，两台设备并发申请只有一方成功。验证 1 位、63 位可用，64 位、首尾连字符、多级域名和完整 URL 被拒绝 |
| 改名与冲突 | 改名成功后仅新地址可访问，旧地址返回 404。重名提示明确，不随机替换，不丢失原归属，不影响其他规则 |
| 自动分配与路由 | 新建时留空可分配不同地址。停启、重连、Go 重启后地址稳定。旧快照和旧连接不能覆盖新路由 |
| HTTP 与 HTTPS | 两类目标都能通过 443 访问，验证路径、表单、跳转、Cookie 和 WebSocket。内网证书错误时明确失败，无明文回退 |
| 通用 TCP | 用示例 SSH 目标验证实际登录、双向传输、半关闭、断线释放和并发限制。只看到说明页不算通过。服务器不增加公网业务端口 |
| 来源与目标 | 两个不同公网网络均可连接同一规则。常见私网 `/24` 目标可用，环回、自身和未授权跨网段目标被拒绝，换网仍要求复核 |
| 在线状态 | 验证 0、30、60、90 秒时序，覆盖漏报恢复、静默超时、明确断开、重连及服务重启。规则失败不误报设备离线 |
| 隔离与升级 | 未知域名、多级子域、伪造转发头均不能访问管理端或其他规则。旧规则不会自动公开，恢复备份不克隆 ID 或带回令牌 |

实施时在 `server/` 运行 `go test ./...` 和 `go vet ./...`，同步执行 [C 协议向量测试](../tests/protocol/test_vectors_c.c) 与[隧道测试](../tests/tunnel/test_tunnel_p0.c)。分别构建 `s3-n16r8` 和 `esp32-4m`，验证 16 条和 4 条启用规则的资源边界，再用真实 Nginx 和两类板卡完成上表联调。
