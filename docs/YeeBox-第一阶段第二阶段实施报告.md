# YeeBox 第一阶段与第二阶段实施记录

- 日期：2026-12-29
- 源码基线：`5fa0823f18a366e8db045169a1959ba73d502f5c`（本次修改位于未提交工作区；发布包 `manifest.json` 已记录 `sourceDirty: true`）
- 构建环境：ESP-IDF v5.5.4，`s3-n16r8` 与 `esp32-4m` 独立 SDKCONFIG/build 目录
- 主机测试：Go 工具链 + `zig cc` 编译运行 C 协议向量测试

> 本记录只覆盖本机可完成的代码、构建、静态检查和自动化测试。真机/双板/独立 Go 节点上的 T01～T28 与现场恢复流程仍需按计划第三、四阶段执行，不能以本记录替代。

## 1. 第一阶段

### 1.1 穿透任务栈不足

已调整 `components/tunnel_client/tunnel_client.c` 与 `components/yb_protocol/yb_messages.c`：

- 规则同步临时数组改为按板型容量 `YB_DEVICE_RULES_MAX`（S3 32、经典 ESP32 8）分配，并在所有成功/失败出口释放。
- `RULE_SYNC` 构造与 `RULE_RESULT` 解析/匹配结果改为堆上临时对象；解析器直接写入调用方提供的 `yb_rule_result_t`，不再在解析函数栈上复制整份结果。
- 控制连接的期望 `(id, gen)` 集合改为连接级堆对象，连接结束和 `fail` 路径统一释放。
- 自动绑定、配置快照、pending frame 等分配失败路径均显式清理；任务/队列初始化失败可回滚。

按 ELF 目标文件反汇编逐帧核对调用链 `tunnel_task → run_connection → yb_parse_rule_result`：

| 板型 | tunnel_task | run_connection | yb_parse_rule_result | 合计（修复后） | 修复前 | 任务栈 |
|---|---:|---:|---:|---:|---:|---:|
| s3-n16r8 | 304 B | 3760 B | 96 B | 4160 B | 13760 B | 12288 B |
| esp32-4m | 304 B | 3744 B | 96 B | 4144 B | 13744 B | 12288 B |

静态栈帧合计分别减少 9600 B / 9600 B，任务栈静态余量约 8 KiB。真机最小剩余栈、内部堆/最大连续块需在 T05、T27 实测时记录（待执行）。

### 1.2 会话创建和回收竞争

已调整会话与转发任务所有权：

- `tcp_relay_start()` 创建的转发任务先等待任务通知；`tunnel_client` 在会话表登记 `relay`、`phase=2` 并检查取消后调用 `tcp_relay_activate()` 才放行，避免目标立即 FIN/RST 的回调早于登记。
- 会话增加单调 `instance` 代号；握手快照、`session_fail()`、`relay_closed_cb()` 同时校验 `session_id` 与 `instance`，迟到回调不会影响复用后的新会话。
- `session_fail()` 与 `relay_closed_cb()` 先在 `s_lock` 内从会话表摘除对象，再发送控制事件/关闭资源；取消、规则停用和断开路径统一持有同一锁后再调用 `tcp_relay_cancel()`。
- 启动失败、目标立即关闭、取消、规则同步变化与旧连接回调均走单一清理路径；`tcp_relay_start()` 失败仍由握手任务关闭 socket/TLS 一次。

真机并发回归 T13、T24、T28 待执行。

### 1.3 出厂烧录包

重写 `tools/release.py`：

- 按打包后的实际文件名生成 `flasher_args.json`、`flash_args`、`flash_project_args`，不再复制构建目录里带 `bootloader/`、`partition_table/`、工程名文件名的旧参数。
- 按板型从构建参数生成 `README.txt`（烧录参数、镜像文件名、逐个偏移、ESP-IDF 命令与身份烧录提示）。
- 打包自检 `verify_package()` 核对：全部引用文件存在、`flasher_args.json`/`flash_args`/`flash_project_args` 偏移与文件名一致、板型分区 CSV 与 `partition-table.bin` 布局一致（含经典 ESP32 `0x1000` bootloader 与 S3 `0x0`）、`ota_data_initial.bin` 为 `0x2000`、应用不超过槽容量、OTA/工厂文件 SHA-256 与 manifest 一致、README 摘要一致。
- 每个发布包写入 `manifest.json`（板型、目标、项目名、布局、槽容量、烧录/分区偏移、经典 ESP32 Rev3+ 约束、源码提交与 dirty 标记、构建时间、OTA SHA-256），并汇总生成 `dist/version-manifest.json`。
- 支持 `--verify-only` 对已有发布包复核。

两个板型的 2.0.0/2.0.1/2.0.2 六个包均通过 `--verify-only`，并已复制到空临时目录核对无构建目录引用、引用文件齐全（硬件实机烧录待执行）。

### 1.4 换网和绑定复核

- 配置快照增加 `bindReviewRequired` 字段（默认 false；旧配置缺省按 false 兼容；备份不导出该字段）。
- 恢复备份生成的 `tunnel` 配置固定写入 `bindReviewRequired: true`，重新启用时也不会绕过复核。
- `tunnel_client` 区分首次启用（运行期 `disabled → enabled` 且未绑定）与既有配置缺失绑定/恢复配置：首次启用才允许一次自动绑定；启动时已有启用配置缺绑定、恢复配置、换网/网段变化、忘记网络、Wi-Fi 档案缺失均进入 `wait_review`，返回 `NETWORK_REVIEW_REQUIRED` 并暂停规则。
- 自动绑定保存失败会清除自动绑定意图、标记绑定失败并保持 `wait_review`；后续不会重试自动绑定，直到管理员调用 `POST /tunnel/confirm-network`（需登录、If-Match、二次确认）写入当前网络绑定并清除复核标记。
- Wi-Fi 管理在初始化时同步加载已保存网络档案/前缀，避免启动竞态误判；免登录配网不触碰隧道的管理员复核；手动重连在 `wait_review` 下被拒绝且保留暂停原因；备份恢复后保持违规暂停。
- Web 复核接口保存失败直接返回错误，配置不乐观更新，客户端继续暂停。

真机换网/相同私网 IP 验收（T01、T17、T26）待执行。

### 1.5 半关闭和超时

`components/tcp_relay/tcp_relay.c`：

- 区分业务空闲计时与等待写入计时；两个方向使用独立的“待写开始时间”，只有实际写出进展（正数短写）才刷新等待写入计时。
- 新产生的 FIN 在进入待写状态时单独起算 15 秒写超时，不再沿用上一次数据发送/读取时间。
- 目标读取循环去掉短读提前退出，允许同一轮连续读取最后一段数据并检测 EOF；FIN 排空后正常 `shutdown(SHUT_WR)`，反向数据继续传输。
- 保留写缓冲、偏移与长度，处理 WANT_READ/WANT_WRITE、短写和真正写超时；清理时先快照计数再回调摘表、销毁 TLS/socket。
- 真机 T07、T28 慢读/延迟响应/写超时验收待执行。

### 1.6 校时过期处理

`run_connection()` 在线循环不再因 `system_time_is_fresh()` 失败而断线：

- 保持控制 TLS、心跳、规则同步和已有转发会话；
- 新 `OPEN` 在 `handle_open_frame()` 中返回 `TIME_UNSYNCED`；
- 状态 `lastCode` 同步显示 `TIME_UNSYNCED`，校时恢复后清除该原因并重新允许新 OPEN；
- 离线状态仍按原逻辑进入 `wait_time`。

真机持续传输期间模拟校时过期/恢复（T04、T22）待执行。

## 2. 第二阶段

### 2.1 实时流量与计数

- `tcp_relay` 增加 `tcp_relay_snapshot()`，在临界区内原子读取活跃会话上下行业务载荷字节；转发计数更新与读取使用同一 mux。
- `tunnel_client_sessions_json()` 返回实时 `bytesUp/bytesDown`；规则统计与总量统计把已完成会话累计值与活跃转发快照相加，同一 `s_lock` 下会话关闭时“最终字节入规则 + 清会话”一次完成，不重复、不遗漏。
- 速率采样改为逐规则计算增量并求和，删除规则/复用规则槽时不会出现无符号下溢导致的异常峰值；规则字节口径与总量一致。
- 页面“会话与流量”增加上下行字节列，轮询间隔 1 秒；页面隐藏时由现有轮询框架暂停。
- 真机持续传输页面刷新、关闭不重复累计、删除规则速率回归待执行。

### 2.2 手动重连

- 新增 `tunnel_client_manual_reconnect_ex()` 状态化接口与 `tunnel_client_manual_reconnect()` 兼容包装：
  - 在线：合并为一次重连标记，在线循环尽快断开当前控制连接并丢弃会话，随后立即拨号一次；
  - 退避：立即清零退避/重试时间，唤醒一次；
  - 认证失败停止自动重试：手动重连恢复 `auto_retry` 并拨号一次；
  - 待复核：返回 `WAIT_REVIEW`，不设标记、不清理 `NETWORK_REVIEW_REQUIRED`；
  - 正在拨号/认证：返回 `ALREADY_IN_PROGRESS`，重复点击不会并发拨号；控制拨号始终只由单一隧道任务执行。
- `POST /tunnel/reconnect` 返回 `triggered`、`sessionsAffected`、`message`；待复核/停用返回 409；未初始化时尝试重新初始化并返回 503/202 安全错误。
- 前端在线重连前提示当前活动/待配对会话将被中断；重复点击提示连接进行中。
- 真机四状态回归待执行。

### 2.3 低资源保护

- `jobs_init`、`scheduler_init`、`net_tools_init`、`auth_init`、`system_manager_init`、`system_time_init_internal`、`ota_manager_init`、`wifi_mgr_init`、`tunnel_client_init`、`web_server_start`（路由注册失败）均检查锁/信号量/队列/任务创建结果，并在失败时释放已分配对象、返回错误或安全记录日志。
- `tunnel_client`、`jobs`、`scheduler`、`net_tools`、`auth`、`wifi_mgr`、`system_manager` 增加就绪查询；关键初始化失败时 `status` 类接口有安全降级返回，不空指针加锁。
- `main.c` 记录初始化失败，`system_manager` 保护任务每秒触发带 5 秒冷却的重试回调：在资源恢复后重试系统/认证/作业/工具/调度/隧道初始化，隧道初始化成功后重新加载配置并由 Wi-Fi provider 同步网络状态；HTTPS 管理服务继续运行。
- OTA 启动自检在 `ota_selfcheck_cb()` 中核对 system/jobs/auth/scheduler/net_tools/tunnel/wifi/web 全部关键服务就绪；OTA 初始化失败时状态/升级/中止接口有安全降级。
- `web_server_start()` 路由注册失败时停止已启动的 HTTPS 服务并清空句柄。
- 真机模拟分配失败与恢复重建回归待执行。

### 2.4 OTA 版本与板型

- 修复 `tools/build.ps1` 与根 `CMakeLists.txt`：新增 `YB_VERSION` cache 项，改变版本会强制触发 CMake 重新配置并更新应用描述符版本（原实现重复构建时版本会停留在缓存值）。
- 为两种板型准备版本递增的 A/B/C 三份签名镜像及对应出厂包/OTA 包（A=2.0.0、B=2.0.1、C=2.0.2）：

| 板型 | 版本 | 应用字节 | SHA-256 |
|---|---|---:|---|
| s3-n16r8 | 2.0.0 / 2.0.1 / 2.0.2 | 1380352 | 见 `dist/version-manifest.json` |
| esp32-4m | 2.0.0 / 2.0.1 / 2.0.2 | 1314816 | 见 `dist/version-manifest.json` |

- `dist/version-manifest.json` 记录每份包的版本、板型、目标芯片、工程名、布局、槽容量、bootloader 偏移、源码提交/dirty、构建时间、OTA 文件、字节数和 SHA-256。
- 经典 ESP32 档案维持 `CONFIG_ESP32_REV_MIN_3=y`（Rev3/3.0+），系统硬件自检对 `ci.revision < 300` 报 `CHIP_REV_UNSUPPORTED`，发布清单记录 `minChipRevision: "3.0"`。
- 六个包的清单与签名已由 `release.py` 校验；真机 A→B→C 与错板/旧版/超槽/错误签名/断电回滚（T14/T15）待执行。

### 2.5 C 与 Go 协议一致性

- `python tests/protocol/generate_c_header.py` 重新生成 `tests/protocol/vectors_c.h`，生成前后 SHA-256 一致，确认头文件与 `tests/protocol/vectors.json` 同步。
- 主机 C 测试（`zig cc` 编译 `tests/protocol/test_vectors_c.c` + `yb_protocol` + IDF cJSON）修复了 `yb_parse_auth_ok()` 未把已解析的 `heartbeatSec/deadSec` 写回输出结构的问题后：默认协议容量与 `esp32-4m` 板型容量均 `ALL PASS`。
- `server/` 下 `go test -count=1 ./...` 全部通过；`go vet ./...` 通过；`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build` 交叉编译成功。
- 前端脚本通过 Node 语法解析检查。

## 3. 待真机/交付阶段事项

以下项目依赖实物板、独立 Go 节点和受控测试网络，本次无法在本机完成，保持未验证状态：

- 第一阶段真机验收：1.1 最小剩余栈/堆记录；1.2 交错并发回归；1.3 两板实机烧录启动核对；1.4 双网络相同私网 IP 复核；1.5 半关闭/写超时；1.6 在线校时过期恢复。
- 第二阶段真机/故障注入回归：2.1 流量页面与删除规则速率；2.2 手动重连状态；2.3 分配失败注入与恢复；2.4 A→B→C 升级及异常包/断电/回滚；2.5 已通过本机测试。
- 第三阶段 T01～T28、长连接 2 小时、16 MiB 传输、1000 次会话、弱网 150ms/1% 丢包等专项验收。
- 第四阶段发布归档、签名私钥隔离、Go 二进制/systemd 部署复核和正式版本标记。
