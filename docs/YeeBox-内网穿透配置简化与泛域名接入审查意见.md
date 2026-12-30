# YeeBox 内网穿透配置简化与泛域名接入审查意见

**暂不建议上线。** Go 端已具备设备登记、令牌签发、域名分配、业务转发和心跳判定等能力。从新设备接入到首次公网访问，还需解决下表中的 3 项阻断问题。另有 5 项高优先级问题和 2 项展示与测试问题。

| 优先级 | 用户操作 | 当前问题 | 通过标准 |
|---|---|---|---|
| P0-01 | 在 ESP32 粘贴令牌并保存 | 接口可能返回成功，但有效令牌没有改变 | 只填令牌即可上线，重启后自动重连 |
| P0-02 | 在 ESP32 新建规则，填写自定义前缀或留空 | 后端生成的规则 ID 未写入请求对象，保存被拒绝 | 无需填写 ID，创建成功并能发布规则 |
| P0-03 | 按部署说明配置 DNS，访问业务地址 | 泛域名记录写在错误的层级 | 自定义和自动分配的地址都能解析到 Nginx |

审查依据为[原调整方案](./YeeBox-内网穿透配置简化与泛域名接入调整方案.md)及自定义子域名前缀要求。审查范围包括基于 `a6f4141` 的本地工作区改动和新增未跟踪文件。下文行号对应审查时的文件。本文仅记录意见，未修改实现、测试或部署配置。

## 1. 需求完成情况

| 需求 | 当前实现与缺口 | 判断 |
|---|---|---|
| ESP32 固定接入地址 | [固件常量](../components/config_store/include/config_store.h#L21)与[运行时加载](../components/tunnel_client/tunnel_client.c#L793)统一使用 `link.pubapp.dev:7443`，TLS 校验名固定 | 代码已覆盖 |
| Go 添加设备并签发令牌，ESP32 只填令牌 | [管理端测试](../server/internal/admin/domain_device_test.go#L13)覆盖签发和审批。ESP32 保存链路存在 P0-01 | 接入受阻 |
| 规则只在 ESP32 配置，每条规则对应一个可自定义的地址 | [规则表单](../main/www/views.js#L633)支持手填前缀和留空分配，[Go 测试](../server/internal/policy/domains_test.go#L42)覆盖归属与冲突。P0-02、P1-01 影响实际创建 | 创建受阻 |
| Nginx 泛域名统一接入 HTTPS 443 | 已区分管理入口、业务入口和设备连接。HTTP、HTTPS 由 Go 代理，通用 TCP 由[访问端工具](../tools/yeebox-connect.py)通过 WebSocket 转接。P0-03 影响公网解析 | 部署受阻，需实测三类服务 |
| 取消访客来源 CIDR，移除设备负责人 | 新域名设备登记流程无需填写这两项。旧模式兼容字段、节点负责人和内网目标网段授权分别保留 | 主流程已覆盖，需跨网络验收 |
| ESP32 自动生成 16 位设备 ID | [身份存储](../components/config_store/config_store.c#L841)生成并读回 16 位小写 Base32 ID。Go 以令牌鉴权，按 ID 绑定。P1-03 涉及并发变更 | 需验证首次生成和绑定生命周期 |
| 每 30 秒上报，管理端展示在线状态 | [固件](../components/tunnel_client/tunnel_client.c#L39)将上报周期设为 30 秒。[Go 测试](../server/internal/device/heartbeat_test.go#L9)覆盖静默 60 秒暂停、90 秒离线。P2-01 涉及界面状态 | 判定已有测试，展示待统一 |

## 2. P0 阻断问题

### P0-01　令牌首次保存、替换和清除可能静默失败

[默认凭据](../components/config_store/config_store.c#L645)只有 `wifi` 和 `tunnelToken`。[令牌暂存](../components/config_store/config_store.c#L900)直接对三个尚不存在的字段 `tunnelTokenPending`、`tunnelTokenPendingClear`、`tunnelTokenPendingActive` 调用 `cJSON_ReplaceItemInObjectCaseSensitive`，未检查返回值。已核对本地 ESP-IDF v5.5.4 的 `components/json/cJSON/cJSON.c` 第 2355、2432 行，目标键不存在时替换返回失败，不会插入新键。

[激活逻辑](../components/config_store/config_store.c#L926)在缺少生效标记时跳过更新，仍可能返回成功。[保存接口](../main/web_server.c#L1629)因而可以返回 HTTP 200，而[连接任务](../components/tunnel_client/tunnel_client.c#L776)读到的仍是空值或旧令牌。另有一个失败窗口，[配置提交](../components/config_store/config_store.c#L635)先发变更事件，随后才激活凭据。激活失败时已提交的快照没有同步回退。

**建议修改**

- 为缺失键执行新增，为已有键执行替换。检查创建和写入结果，失败时释放未被接管的对象。明确要求激活的请求若缺失暂存标记或内容，应返回错误。
- 将暂存凭据与快照版本关联，确保连接任务只能读到同一版本的配置和令牌。切换成功再通知重连，失败或掉电后可恢复一套完整配置。

**回归验收**　从默认凭据开始，只提交 `deviceToken`，确认 `tokenSet=true`、无规则也能上线、重启后仍可认证。依次验证换令牌和清除。模拟写入失败及提交后掉电，确认不会返回虚假成功或用错误版本的令牌重连。日志和查询响应不得包含明文令牌。

### P0-02　新建规则时自动生成的 ID 未写入

[新建表单](../main/www/views.js#L701)只在编辑时提交 `id`。[后端准备规则](../main/web_server.c#L1852)生成了 ID，却用替换操作写入不存在的键。[规则归一化](../components/config_store/config_validate.c#L706)会补名称和默认端口，未补 ID。[提交校验](../components/config_store/config_validate.c#L764)最终返回 `VALIDATION_FAILED`，提示“规则 ID 格式无效”。此问题发生在请求发往 Go 之前，修改前缀无法解决。

**建议修改**　复用 P0-01 的新增或替换逻辑，先写入并确认 ID，再生成默认名称、归一化和校验。编辑时以路径 ID 为准，正文省略 ID 时补齐，传入不同 ID 时拒绝。同步核对 `tlsName` 等可选字段的缺省写入。

**回归验收**　直接使用页面生成的请求体，不手工补 ID。在并发设为 1 的情况下，分别创建前缀为 `NAS` 和留空的两条规则。两次 POST 都应返回 201，两个 ID 非空且不同。启用后第一条发布为 `https://nas.link.pubapp.dev`，第二条使用自动分配地址。编辑名称或目标及重启后 ID 保持稳定。

### P0-03　部署说明中的泛域名 DNS 记录层级错误

[部署约定](../deploy/LINK-PUBAPP.md#L17)、[DNS 记录表](../deploy/LINK-PUBAPP.md#L40)和 [Nginx 模板注释](../deploy/nginx-link.pubapp.dev.conf#L9)要求在 `pubapp.dev` 区域添加 `link` 与 `*`。该区域已经有显式的 `link` 记录，根级通配符不能继续覆盖其下的 `nas.link.pubapp.dev`。因此管理端可能正常，业务域名却无法解析。参见 [Cloudflare 的通配符优先级及下级域名配置说明](https://developers.cloudflare.com/dns/manage-dns-records/reference/wildcard-dns-records/)。

**建议修改**　统一修正两处部署文件。按当前文档指定的 `pubapp.dev` 区域填写以下记录，保留 Nginx 的泛域名站点和现有证书名称要求。

| 类型 | 名称 | 实际覆盖 | 目标 |
|---|---|---|---|
| A | `link` | `link.pubapp.dev` | 服务器公网 IPv4，DNS only |
| A | `*.link` | `*.link.pubapp.dev` | 同上 |

**回归验收**　从公网分别查询主域名、已发布前缀和一个全新随机前缀。三者都应解析到预期地址。再通过真实 DNS 访问 443，验证证书、管理登录和业务转发。随机未注册前缀应由业务入口返回 404，不能进入管理端。此项审查针对部署说明，未检查生产 DNS 现状。

## 3. P1 高优先级问题

### P1-01　ESP32 4 MB 版使用默认表单仍无法保存规则

[新建表单](../main/www/views.js#L628)将单规则并发默认值设为 2，输入框上限为 4。[提交代码](../main/www/views.js#L696)即使用户未展开高级选项，也会发送该值。[ESP32 4 MB 板卡](../boards/esp32-4m/board_config.h#L24)最多支持 1 个会话，[后端校验](../components/config_store/config_validate.c#L820)会返回 `QUOTA_EXCEEDED`。修复 P0-02 后这个问题仍会出现。

**建议与验收**　用户未修改并发时，省略该字段，复用[固件已有的默认值计算](../components/config_store/config_validate.c#L734)。手动设置时按板卡与当前设备配置的较小值限制输入。分别在 ESP32 4 MB、S3 和手动调低设备上限的环境创建规则，不展开高级选项即可保存，手动超限时提示实际允许值。

### P1-02　管理端的“展示域名”会改变实际业务后缀

[节点设置](../server/internal/admin/www/app.js#L2920)标注该字段只影响展示。[策略存储](../server/internal/policy/domains.go#L441)却直接将 `Node.Domain` 作为业务后缀，[规则发布](../server/internal/app/rules.go#L390)和 [Host 匹配](../server/internal/app/business.go#L174)都依赖它。[ESP32 解析器](../components/yb_protocol/yb_messages.c#L413)仅接受 `.link.pubapp.dev`。管理员改动展示域名后，已有地址可能无法匹配，新发布的地址也可能被固件拒绝。

**建议与验收**　业务后缀统一使用固定常量，保留节点展示字段的原有含义。用户仅在 ESP32 编辑每条规则的单层前缀。修改展示域名后，验证已发布的 `nas.link.pubapp.dev` 仍可访问，新建、改名、重连和 Go 重启均保持同一后缀。

### P1-03　首次绑定与停用、重新签发或退役存在竞态

[认证入口](../server/internal/device/manager.go#L779)先取得配置并初验，随后[写入绑定](../server/internal/device/manager.go#L792)，最后才[加锁复核实时配置](../server/internal/device/manager.go#L815)。[绑定事务](../server/internal/policy/domains.go#L70)校验身份唯一性，未同步复核当前授权。[管理变更](../server/internal/admin/handlers_changes.go#L785)提交策略后另行清理绑定，部分失败仅产生警告或被忽略。

一种可能的顺序是旧令牌通过初验，管理员随后解除绑定并换发令牌，旧请求恢复执行并写入旧 ID。即使后续复核拒绝了连接，这条绑定仍可能占用记录，导致新硬件无法绑定。此处风险是持久状态错误，未发现旧请求必然能成功建立会话。

**建议与验收**　让首次绑定和管理变更共用串行化机制，在持久化前复核当前策略版本、令牌、设备启用状态和身份。策略变更与必要的绑定清理应一并成功，清理失败应明确反馈。测试中在旧请求初验后暂停，分别执行停用、换发并解绑、退役，再恢复请求。检查认证结果和 `device_bindings` 表，确保旧身份不会被写回，新授权设备可以正常接入。

### P1-04　TCP 半关闭后可能丢失响应尾部

存在两个独立的截断风险。

- **Go 中转**　[中转逻辑](../server/internal/relay/relay.go#L397)在双向 FIN 后收到 EOF，正常收尾也会[关闭公网连接](../server/internal/relay/relay.go#L216)。[内存管道的 Close](../server/internal/stream/pipe.go#L184)会清空两侧未读缓冲。如果访问端先停止发送，内网服务随后返回数据并立即结束，WebSocket 发送任务可能还未读完最后一段数据。
- **访问端工具**　[连接工具](../tools/yeebox-connect.py#L269)在本机发送方向结束后最多再等待 30 秒，随后强制断开。即便响应仍在持续传输，也可能被截断。

**建议与验收**　正常结束时保留已写入的数据，读取完成后再返回 EOF。异常复位才丢弃未读数据。工具按对端结束、实际空闲或明确取消来关闭。扩展[已有半关闭测试](../server/internal/app/domain_test.go#L384)，补充客户端先发 FIN、慢速读取、大响应和持续回传超过 30 秒的情况。将规则空闲超时设为足够长，逐字节比对结果，并检查会话最终释放。

### P1-05　HTTP 外站跳转可能被改回当前穿透地址

[响应重写](../server/internal/app/business.go#L348)仅凭协议为 `http` 就决定改写主机。例如当前站点为 `nas.link.pubapp.dev`，内网应用返回 `Location: http://partner.example/login`，结果会被改成 `https://nas.link.pubapp.dev/login`。跳转目标改变，可能导致登录失败或循环跳转。

**建议与验收**　只对能确认属于当前服务的地址执行公网映射，保留无关外站跳转。覆盖相对路径、本服务绝对地址、外部 HTTP 与 HTTPS 地址，核对主机、路径、查询参数和片段。

## 4. P2 展示与测试问题

### P2-01　同一设备在列表、仪表盘和详情页的状态可能不一致

[设备列表](../server/internal/admin/handlers_resources.go#L59)区分“待绑定”。[仪表盘](../server/internal/admin/handlers_system.go#L73)直接使用[通用状态函数](../server/internal/admin/views.go#L133)，会把尚未绑定的启用设备计入离线列表。[详情页轮询](../server/internal/admin/www/app.js#L1816)只重绘操作区和标签页，页头状态徽标仍可能停留在首次加载时的状态。

**建议与验收**　统一使用包含绑定信息的状态判定，轮询时同步更新页头。新增设备后应显示待绑定，不计入离线告警。保持详情页打开，检查首次上线、静默 60 秒、恢复心跳、静默 90 秒和明确断开。等待一次轮询后，列表、仪表盘和详情页应一致，无需手动刷新。

### P2-02　部分 C 协议反例直接按用例名称判为通过

[反例测试](../tests/protocol/test_vectors_c.c#L142)对 `domain_*`、`legacy_rule_with_service_type`、`rule_result_mixed_fields` 等名称直接设置 `rejected = true`。即使实际解析器放过了错误报文，这些断言也可能通过。

**建议与验收**　按消息类型调用实际解析或校验函数，断言返回结果。仅 Go 接收的消息应由 Go 测试验证，C 端明确标注不适用。对同一字段分别提供合法与非法样本，验证两种结果能被测试区分，并确保修改用例名称不会改变结论。

## 5. 已执行检查与复审安排

以下记录来自本轮审查，编写本文时复核了相关源码位置。功能问题主要依据代码路径判定，并发时序和传输截断属于需要构造条件验证的风险。

| 已执行检查 | 结果与边界 |
|---|---|
| 在 `server` 执行 `go test -mod=readonly -count=1 ./...` 和 `go vet -mod=readonly ./...` | 均通过。部分业务测试使用模拟设备，未启用可选浏览器测试 |
| 对 ESP32 和 Go 管理端的两个前端脚本执行 `node --check`，对 Python 连接工具执行语法解析 | 通过，仅确认语法 |
| 使用现有 `build-esp32-4m` 和 `build-s3-n16r8` 编译参数，对 8 个变更的 C 源文件执行 `-fsyntax-only` | 无语法错误。仍有丢弃 `const` 限定及未使用变量警告。未完整链接、烧录或运行 C 协议测试 |

### 建议复审顺序

1. **先验证最短使用流程**　修复三项 P0 和 P1-01 后，用两种板卡从空配置开始，在 Go 创建设备，ESP32 仅输入令牌。确认无规则时已在线，再仅填写目标和自定义前缀，通过公网 HTTPS 访问成功。保存请求和响应时遮盖令牌。
2. **验证身份与域名归属**　[启动顺序](../main/main.c#L456)中穿透任务先于 Wi-Fi 初始化，[配置加载](../components/tunnel_client/tunnel_client.c#L799)会请求设备 ID。实机记录首次生成时机，按方案确认在 Wi-Fi 启动后生成。验证重启、OTA、令牌轮换和普通恢复出厂后 ID 不变。两台设备同时申请同一前缀只能有一方成功。验证 1、63、64 位边界、改名冲突及自动分配地址的稳定性。
3. **验证真实公网转发**　检查 Nginx 配置、证书和实际 DNS。分别接入 HTTP、HTTPS、SSH，校验跳转、Cookie、WebSocket、错误证书拒绝、双向传输和半关闭。使用两个不同来源网络访问同一规则，确认访客来源不受 CIDR 限制，未授权跨网段内网目标仍被阻止。
4. **验证升级与恢复**　确认旧规则迁移后默认停用，管理员明确启用后才对外开放。验证备份导入不会克隆身份或令牌，Go 重启后不会提前发布离线设备的路由。按[原方案验收清单](./YeeBox-内网穿透配置简化与泛域名接入调整方案.md#L236)逐项记录结果。

**交付提醒**　审查时 `server/internal/app/business.go`、`server/internal/app/domains.go`、`server/internal/policy/domains.go`、`server/internal/stream/pipe.go`、`tools/yeebox-connect.py` 及多份新增测试仍未被 Git 跟踪。发布前应核对提交清单，从干净检出重新构建并运行测试，避免本地通过而交付缺文件。
