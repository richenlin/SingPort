# 开发验收记录 · 2026-11-10

本轮基于已有桌面客户端继续开发。以下按实际验证范围记录，不把浏览器预览、代理适配器测试或应用构建当成三平台发布验收。

## 上轮基线：连接链路与 macOS 应用

| 能力 | 实现与证据 | 当时未验证或未交付 |
| --- | --- | --- |
| 连接与内核 | 真实 sing-box 1.14.0 和 Xray 26.3.27 客户端分别经本地 VLESS 服务请求 HTTP 测试目标；连接先经实际 HTTP 监听验证，再尝试系统接管。Xray HTTP/PAC 和 SOCKS 分别使用正确端口。 | 正式分发中每个平台的固定内核资产、完整协议矩阵、真实第三方订阅和公网目标。 |
| 设置与切换 | 同一实例内串行处理会话操作；固定端口冲突报错、自动端口有界选择；坏节点及设置应用失败后尝试重建旧会话。正式界面保留场景相关偏好，收起自定义 DNS，不暴露内核调优或未支持的 TUN/LAN 开关。 | 切换失败时旧会话可能短暂中断；尚无热切换和性能数据。单条订阅覆盖、DNS 双路编辑及认证 LAN 尚未交付。 |
| 接管与恢复 | macOS 系统代理/PAC 在写入前落恢复记录，读回接管结果；按槽位恢复仍由客户端持有的值，保留外部改动。恢复失败可重试，记录保留到成功；桌面退出先断开。 | 系统代理写入、权限拒绝与恢复用脚本接口模拟，未修改本机真实系统代理做验收。Windows/Linux 原生接管、自启及 TUN 仍需实现和实机验证。 |
| 运行与发布 | Rust 回归与 Clippy、前端类型检查和构建、macOS 本地调试应用包。 | 没有三平台签名、公证和安装升级验收。备份/WebDAV、应用自动更新未完成；M4/M5 不能标记通过。 |

本机代理链路测试不依赖外网，也不写系统代理。用已安装的内核运行：

```sh
V2RAYR_TEST_XRAY=/path/to/xray \
V2RAYR_TEST_SING_BOX=/path/to/sing-box \
cargo test -p v2rayr-app --test real_connection --locked -- --ignored
```

探测验证的是当前分流配置下该请求能否经过本地入口完成，不代表所有网站可访问。手动模式只显示「仅本地可用」。登录启动、硬杀恢复和系统接管仍应在独立测试机器或专用账户按方案 §15 复验。


## 本轮补齐：平台接管与打包

| 平台 | 实现 | 验证范围 |
| --- | --- | --- |
| macOS | 沿用已有网络服务适配器；通用 PAC 不在代理失败时静默直连 | 工作区回归与桌面构建；未写入本机真实系统代理 |
| GNOME Linux | GSettings/dconf：手动 HTTP、HTTPS、SOCKS 与 PAC；按字段组记录并恢复；XDG 登录项 | Ubuntu 容器的真实 dconf 写入、读回和恢复，覆盖已有代理与外部改动；没有 GNOME 桌面和浏览器实测。KDE 和未知桌面仍使用本地端口 |
| Windows | WinINet 默认 LAN 的手动代理与 PAC；当前用户 Run 登录项；OS 文件锁；识别和安装 `.exe` 内核 | 本机验证了地址编码、资产映射和 Rust 类型；Windows 原生构建和 WinINet 写入尚未执行。不覆盖拨号/VPN 的专用代理和 WinHTTP |

默认内核资产按 OS/架构匹配，并使用上游发布的 SHA-256：macOS 和 Linux 的 x64/arm64，以及 Windows x64。自定义下载地址需显式提供摘要。CI 已增加三平台构建和 Linux 隔离 GSettings 测试；手动运行 CI 可生成并保存未签名安装包，不会发布到 Release。该远程工作流本轮未运行。

Linux 设置往返复现（使用**隔离配置目录**）：

```sh
export XDG_CONFIG_HOME="$(mktemp -d)"
export XDG_CURRENT_DESKTOP=GNOME GSETTINGS_BACKEND=dconf V2RAYR_TEST_GSETTINGS=1
dbus-run-session -- cargo test -p v2rayr-platform --locked real_gsettings_round_trip -- --ignored
```

Windows 原生往返用例已提供，需在隔离测试账户设置 `V2RAYR_TEST_WININET=1` 后执行 `cargo test -p v2rayr-platform --locked real_wininet_round_trip -- --ignored`。

TUN 特权助手、认证 LAN、备份/WebDAV、签名公证和应用自动更新仍是未交付项。


## 本轮补齐：TUN、认证 LAN、维护与更新

| 功能 | 已实现 | 已通过的验收与边界 |
| --- | --- | --- |
| Linux TUN | 管理员授权的窄接口、独立固定内核、管道租约、接口和路由清理检查；普通节点内核不提权 | Ubuntu ARM64 容器中真实 TUN 和内核转发；普通用户经 sudo 启动；正常断开、控制端 SIGKILL 均清理接口与路由。应用端实际连通探测、断开也通过。未测物理机、IPv6 数据和公网 DNS；macOS/Windows TUN 尚未实现 |
| 认证 LAN | 仅绑定用户指定的私有 IPv4；单独的 HTTP/SOCKS 端口和每会话凭据；默认关闭 | macOS 上真实 sing-box 1.14.4、Xray 26.3.27：HTTP 未认证和错误认证被拒绝，正确认证转发；SOCKS 拒绝免密并接受正确认证；断开后端口关闭，普通快照无密码。未测其他物理设备和平台 |
| 便携备份 / WebDAV | 桌面与 CLI 支持预览后恢复，合并规则并保留本地已有项；远程凭据只用于当次请求。默认只新建，CLI 可用强 ETag 替换 | 本地恢复、无凭据、去重与拒绝覆盖通过；隔离 Linux HTTPS 服务验证认证、上传、下载、替换和过期 ETag。仅备份白名单偏好与自定义规则，未实现含节点/订阅的完整 ZIP、密钥迁移或商用 WebDAV 服务验收 |
| 应用更新 / 签名打包 | Tauri 后台检查提示，用户确认安装，校验签名和绑定版本；网络恢复后才安装。签名候选包工作流和静态清单脚本 | 用临时密钥构建真实 macOS 更新归档，验证签名与版本并拒绝篡改；未进行正式证书签名、公证、Windows/Linux 包安装和完整在线升级。工作流不自动发布 |

WebDAV CLI 例：

```sh
v2rayr backup export preferences.json
v2rayr backup import preferences.json          # 预览
v2rayr backup import preferences.json --apply # 确认后恢复
v2rayr backup push preferences.json https://dav.example/backup.json --username alice
v2rayr backup pull https://dav.example/backup.json restored.json --username alice
```

CLI 从 `V2RAYR_WEBDAV_PASSWORD` 读取密码；GUI 仅在选择 WebDAV 时显示地址和当次凭据。部署与发行分别见 [Linux TUN](tun-linux.md)、[签名候选包](signed-release.md)。


## macOS / Windows TUN 接入

- **macOS 已实现**：固定管理员安装路径、受限 sudo 授权、自动分配 utun、IPv4/IPv6 路由读回和退出恢复检查。本机接管与流量结果见下方实机复验。
- **Windows 已实现**：固定管理员目录与 ACL 检查、只提升 helper 的 UAC、双向 PID 校验的本地命名管道、Wintun 会话和 Job Object。Windows x64 helper 已交叉编译和链接，应用与测试目标也通过 Windows x64 类型检查。尚未在 Windows 上运行 UAC、Wintun 或恢复用例。
- **Linux 回归通过**：隔离 Ubuntu ARM64 中，新版 helper 实际转发流量，并在正常断开和控制进程被强杀后移除接口及路由。

部署和原生测试入口见 [macOS / Windows TUN](tun-desktop.md)。签名候选工作流已为三个平台分别构建并签署 helper 归档；远程工作流未执行。

## macOS 实机复验（2026-11-10）

本机 ARM64 已安装修复后的 root 所有的 helper 和 sing-box 1.14.4，并验证普通账户只需使用固定的 `sudo -n … tun-stdio` 命令即可建立租约。

| 验收项 | 本机结果 |
| --- | --- |
| IPv6 转发 | 通过。curl 未配置显式代理，真实 utun 把 `2001:db8::20:80` 转给受控 SOCKS 服务，收到 HTTP 204。公网 IPv6 未验证；基线没有 IPv6 默认路由。 |
| IPv4 转发 | 通过。修复后，普通 curl 请求经真实 utun 转发到受控 SOCKS 服务并收到 HTTP 204；应用级 `native_tun` 用例通过。另通过受控 SOCKS 中继和本机现有代理出口完成公网 HTTPS 请求（curl 未使用显式代理）。 |
| DNS | macOS 默认系统解析已通过 DoH 复验；物理网卡对照、故障注入和恢复范围见下文。 |
| 正常退出与控制端强杀 | 通过。应用正常断开成功；对普通租约控制进程发送 SIGKILL 后，helper、专用内核、测试 utun 和路由均退出，默认路由及 DNS 恢复基线。未测试强杀 root helper。 |
| 网络切换 | 通过受控流量验证：保持同一 TUN 租约，将系统默认路由从以太网切到 Wi-Fi 再切回；切换前、切换后、切回后 IPv4 和 IPv6 请求均收到 HTTP 204。以太网和 Wi-Fi 电源已恢复初始状态。未验证公网代理节点的存量连接能否跨链路延续。 |
| Windows | 由用户在 Windows 自行测试；UAC、Wintun 流量接管和退出清理仍待实机结果。 |

macOS 桥接改用 gVisor 后通过 IPv4/IPv6 实测。清理读回有界等待，并识别 Darwin `route` 在无 IPv6 路由时即使退出码为 0 也会在 stderr 报告 `not in table` 的情况；未知错误仍按失败处理。此判定已有回归用例。

### macOS 默认 DNS 实机复验

- 根因：有 TUN 路由和 DNS 劫持规则并不等于 macOS 系统解析器会使用它。修复前，系统仍使用物理接口关联的 DNS；显式 UDP 查询可被劫持，但同一环境中的未缓存系统查询没有触发桥接 DoH。第一版补充解析器的通用排序字段被 configd 丢弃，改用 `SupplementalMatchOrders`。
- 修复：在专用内核就绪并读回 DNS 入口路由后，helper 发布只存于 Dynamic Store 会话中的默认补充解析器。该解析器指向 TUN 捕获的 `198.18.0.53:53`，由专用内核经 SOCKS 发往公网 DoH。关闭租约即撤销配置；不改写用户的持久 DNS，保留更具体的分流域。
- 实测：`dscacheutil` 查询带随机标签的公网域名，观察到 DoH TLS 往返，返回预期 A 记录。以太网 `en0` 的抓包捕获了 TUN 关闭时的明文正对照；正常 DoH、强杀前以及故意阻断 DoH 的测试查询均未出现在物理接口上。DoH 被阻断时，系统查询在 10 秒观察窗口内没有得到应答。正常断开和强杀普通控制进程后，`scutil --dns` 均逐字节恢复到测试前，临时记录和测试接口消失。
- 范围：验证的是系统默认公网查询在当前物理链路上的行为。没有覆盖应用自带解析器、显式绑定物理接口的查询、更具体的 VPN 分流域、其他物理网络或长时间故障。Windows 仍由用户验收。


## macOS 应用分流 TUN 规则分流实测（2026-11-10）

以下记录原在 `application-routing.md`，该文档已由 [接入与分流统一设计方案](access-and-routing-design.md) 取代，证据迁到这里保留。

2026-11-10，在 macOS ARM64 部署新版 helper，使用 sing-box 1.14.4。两个同名、内容相同但路径不同的测试程序、独立 Helper 和未选更新器访问可控 SOCKS 节点或外部直连目标。根据应用收到的响应和测试节点记录核对出口。TCP、连接型 UDP 和非连接型 UDP 的 12 项对照通过。单个 UDP 套接字发往两个目标的测试发现第二个目标错误沿用了首个目标的出口。修复版将 UDP 映射按目标地址和端口拆分，同一套接字的代理与直连出口复测通过。指定应用的 UDP 阻止规则也通过对照，合计 14 项。

正常关闭和强杀测试控制进程后，本轮 utun、临时 DNS 和探测目标路由均恢复。规则模式下观察到系统解析发起到 DoH 的 SOCKS 连接，但测试出口直连 DoH 上游超时，未验收解析成功或无泄漏。双栈直连、切换网络、桌面界面和 Windows 留待单独验证。

同日复验：经现有本机 SOCKS 节点接通真实 DoH 上游后，三个随机域名通过系统默认解析成功。受控 IPv6 TCP 和 UDP 均通过 TUN 到达 SOCKS 测试节点并收到回包。本机物理网卡无 IPv6 默认路由，IPv6 互联网直连待验收。物理网卡明文 DNS 抓包未获得授权，本轮没有无泄漏结论。

桌面使用隔离数据目录与内嵌前端，验证 TUN 默认全局、可切换规则、退出 TUN 后恢复非 TUN 策略。通过原生文件选择器保存独立 Helper 规则并验证表格中的应用值。首次从界面连接时，规则模式的外部 HTTP 探测失败导致回滚。现已将规则模式的启动判据改为节点探测成功和 TUN 路由读回成功，外部 HTTP 探测继续用于全局模式。修复后的桌面版已实际连接、解析和断开，路由恢复到物理网卡，临时 DNS 已清除。原生测试分别验证代理探测目标、规则阻止探测目标和全局模式。Wi-Fi 当时关闭，未进行网络切换。

规则模式网络切换复验：同一 TUN 租约保持运行，将系统默认网卡从 Ethernet（en0）切到 Wi-Fi（en1）再切回。三阶段分别用 TCP 和 UDP 对照验证应用代理与未命中直连，共 12 项通过，临时 DNS 配置在会话内持续存在。断开后清除 TUN 和临时 DNS，恢复原有网络服务顺序与 Wi-Fi 电源状态。此项覆盖切换后的新流量。

明文 DNS 复验：在 Ethernet（en0）限定 TCP/UDP 53 抓包。启用 TUN 前的校准查询可见。规则模式内三个随机域名均由系统默认解析得到预期响应，并观察到经 SOCKS 连接 DoH 上游。三个测试域名在物理网卡明文抓包中均无记录。结论限定于该接口、该窗口和这三个查询。抓包进程已退出，临时 DNS 和 TUN 均已清理。


## 统一规则引擎整改验证（2026-11-12）

以下记录原在 `rule-engine-review.md`，该文档已删除，证据迁到这里保留。当时针对未提交的工作区复核，相关行为现已包含在 `main`。

- 工作区测试 336 passed、0 failed、6 ignored，无编译告警（macOS）。
- 原生 `real_connection` 扩展测试通过：用真实 Xray / sing-box，开启旧 Geo / 广告 / 绕过设置，以旧 `pac` 模式建立规则会话，检查真实生成配置无隐藏路由、接管目标绕过为空且不含 PAC URL。该测试使用替身系统代理，不等于原生 OS 接管验收。
- 逗号 / 控制字符注入、畸形域名 / CIDR、Geo 简写资源声明、TUN 请求策略保留均有回归断言。
- PAC 精简只由决策模型穷举覆盖；跨类型混合决策及所有真实内核的域名边界没有因此自动获得验收。
- 未验收：跨内核嗅探元数据、DNS 查询路由、前导点归一语义、TUN 对嗅探的依赖、常见大型 PAC 超限。原文引用的 `reports/2026-11-12-rule-engine/verification.md` 未纳入版本库。


## Windows 本机验证（2026-12-28）

基线 `main@1ffb268`，Windows 11 x64，内核 sing-box 1.14.4 与 Xray 26.11.9（与代码固定版本一致）。普通用户账户，隔离数据目录，未写入真实系统代理：接管类用例使用只记录不落地的替身，WinINet 四个字段在验证前后逐字段一致。

| 项目 | 结果 |
| --- | --- |
| `cargo fmt`、`cargo clippy -D warnings`、`cargo test --workspace --locked` | PASS。324 passed、0 failed、8 ignored |
| 前端类型检查、生命周期回归、构建；桌面壳 `tauri build --no-bundle` | PASS |
| `windows_loopback_vless_flows_through_both_cores` | PASS。真实 sing-box 与 Xray，手动 + 全局，经代理的真实请求与流量累计 |
| `imported_profiles_pass_release_kernel_checks`、`installed_sing_box_accepts_the_generated_bridge_config` | PASS。各运行 1 个用例（后者须用 `--lib` 目标，`main.rs` 目标为 0 个用例） |
| `scripts/verify-routing-flow.py` | FAIL。两个内核的规则顺序正确；`localhost` 直连用例失败，sing-box 对 `localhost` 返回 NXDOMAIN，Xray 的直连解析依赖公网 DNS |
| 指定应用规则（`cursor.exe` → 代理）在 `pac`、系统代理、手动三种接入方式 + 规则策略 | 规则未下发，三种方式下来自该进程的请求均直连，仅有 `routing_warnings` 提示 |
| 同一份 sing-box 配置手工加入 `process_path` 规则 | 命中进程走代理，未命中进程直连 |
| 5 万条域名规则编译并发射 | sing-box 25 ms、2 个路由对象；Xray 33 ms、1 个；mihomo 34 ms、50,001 个 |
| 系统代理真实接管与还原、TUN 实机、安装包安装、GUI 启动冒烟 | NOT-RUN。前三项需要在独占账户上改写系统状态，GUI 冒烟未执行 |

范围：以上证明的是配置生成与内核数据面在本机回环上的行为，不代表真实节点、公网目标、系统代理或 TUN 的验收。验证过程中的意外事件：16:17 有一个 2026-11-11 构建的 0.1.1 安装包被安装到 `C:\Program Files\v2rayR` 并启动，不是验证脚本的操作；它移除了 `%LOCALAPPDATA%\v2rayR\` 下的 sidecar，`scripts/run-windows-loopback.sh` 的默认内核路径因此需要用 `V2RAYR_TEST_*` 覆盖。

## 接入与分流方案实施验证（2026-12-28）

针对 [接入与分流统一设计方案](access-and-routing-design.md) 阶段 1–4 的实现（工作区，未提交；基线 `main@1ffb268`）。Windows 11 x64，内核 sing-box 1.14.4 与 Xray 26.11.9（sha256 记录在证据目录的 `kernel-checks.log`）。数据目录隔离在 `%LOCALAPPDATA%\v2rayR-QA\` 下，没有读写 `%APPDATA%\v2rayR`。证据目录 `test-results/windows-20261228-225154/`：首轮日志在根下，终轮（内核守护进程接入、界面文案修正之后）在 `final/`，GUI 冒烟在 `gui/` 与 `gui-final/`。

| 项目 | 结果 |
| --- | --- |
| `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、桌面壳 clippy、`cargo test --workspace --locked` | PASS。331 passed、0 failed、10 ignored。10 个 ignored 中 6 个需要真实内核或真实系统代理，已在本轮显式运行（下面三行）；其余 4 个（TUN 实机、GNOME、需要独立账户的两个 WinINet 用例）NOT-RUN |
| `windows_loopback_vless_flows_through_both_cores`（`scripts/run-windows-loopback.sh flow`） | PASS。真实 sing-box 与 Xray，手动 + 全局：连接探测到达本机后端，经代理的请求与流量累计；切到坏节点失败并保留原会话；断开后入站端口释放 |
| `windows_application_rules_follow_the_origin_process`（`run-windows-loopback.sh rules`，本轮新增） | PASS。见下表 |
| `windows_system_proxy_takeover_writes_reads_back_and_restores`（`run-windows-loopback.sh takeover`） | PASS。真实系统代理接管与还原，`flags`、`server`、`bypass`、`pac` 前后一致，接管日志不存在。共运行两次（守护进程接入前后各一次），结果相同 |
| `imported_profiles_pass_release_kernel_checks`、`socks_http_and_local_forwarding_pass_sing_box_check`、`installed_sing_box_accepts_the_generated_bridge_config` | PASS。各 1 个用例：Vision/TLS、Hysteria2、WireGuard 的 sing-box 配置和 Vision/PQ REALITY（VLESS Encryption）的 Xray 配置通过真实内核 `check` / `-test`；SOCKS/HTTP 节点与本地转发配置通过 sing-box `check` |
| 前端类型检查、生命周期回归、构建；`cargo build --release --locked --workspace` | PASS |
| 桌面壳 | PASS。`scripts/package-desktop.sh --no-bundle` 在内核下载步骤失败（本机不走代理直连 GitHub 超时，未进入编译，暂存目录未被改动）；随后在 `apps/desktop` 直接执行 `tauri build --no-bundle`，使用已有且 sha256 与固定版本一致的暂存内核，构建通过 |
| GUI 冒烟：隔离数据目录 + 回环夹具节点 | PASS。见下文 |
| 界面矩阵：三种接入方式 × 三种策略（浏览器预览，mock 后端，不碰系统） | PASS。见下文 |
| Windows TUN 实机、真实节点与公网目标、安装包安装、macOS 实机 | NOT-RUN。阶段 5 未开始 |

`windows_application_rules_follow_the_origin_process`：真实 sing-box 1.14.4，手动端口 + 规则策略。把 `curl.exe` 复制为 `cursor.exe` 充当「另一个应用」，由它和测试进程自身各发一次请求，本机标记后端按端口区分经节点与直连。

| 规则 | 请求 | 结果 |
| --- | --- | --- |
| `scoped.test` → 代理（限 cursor.exe），其后 `scoped.test` → 阻止 | cursor.exe | 经节点 |
| 同上 | 测试进程 | 连接被重置 |
| `shared.test` → 代理（cursor.exe 或测试进程） | cursor.exe、测试进程 | 均经节点 |
| `open.test` → 代理（不限应用） | 测试进程 | 经节点 |
| 任意目标 → 阻止（限 cursor.exe） | cursor.exe | 不通（节点返回 502） |
| 回环例外 | 测试进程、cursor.exe → `127.0.0.1` | 直连 |
| `localhost` 内置解析 | 测试进程 → `localhost` | 直连 |

同一用例还断言：

- 下发的 sing-box 配置里三条应用规则携带普通 Win32 路径（不含 `\\?\`），旧进程名规则没有下发，连接状态给出「进程名不能作为可信身份」的警告。
- 内核调试日志中的命中顺序：`process_path=…\cursor.exe => route(proxy)`、`=> reject`、`ip_cidr=[127.0.0.0/8 …] => route(direct)`、`domain_suffix=localhost => resolve(dns-hosts)`，即基础设施例外排在应用规则之前。
- 连接后节点探测为「可用」并带延迟。`cursor.exe` 被替换后连接被拒（`config_invalid`，错误点名 `cursor.exe`），恢复原文件后可以连接。
- 强制 Xray 时，带应用条件的规则在连接时报错并说明只能在 sing-box 上生效。
- TUN + 全部直连在连接前报 `config_invalid`；TUN + 规则在未同意时报 `tun_rules_unsupported`。「仍按全局连接」的同意路径只有单元测试覆盖，界面上没有实际点过。
- 全局策略下回环直连；「局域网直连」开启时本机私网地址直连，关闭后经节点（本机有私网地址，分支实际执行）。

GUI 冒烟（`gui_smoke.sh`，隔离数据目录，回环夹具节点把全部流量导向本机后端，只用手动端口，不碰系统代理）：

- CLI：导入节点、连接手动 + 规则成功；TUN + 全部直连报 `error.config_invalid`；TUN + 规则报 `error.tun_rules_unsupported`；`run` 输出节点探测一行。
- 桌面应用（最终产物，开机自动连接）：进入「仅本地可用」，副标题「仅本地可用：127.0.0.1:10808，规则分流」，探测徽标、`SOCKS 127.0.0.1:10808 · API 10812`、`API v2 · schema 3`。截图为 `gui-final/desktop-connected.png`。
- 进程链：主应用 → `v2rayr-desktop.exe --internal-core-guardian` → `v2rayr-core-sing-box.exe`；连接期间 10808、10812、10813 由内核监听。`taskkill /F` 结束主应用后守护进程和内核随之退出，三个端口释放，接管日志不存在，WinINet 字段前后一致，没有残留进程。

真机测试发现并修复的问题：`main@1ffb268` 上内核守护进程（`--internal-core-guardian`）已经存在于 engine 中，但会话启动时从未写入恢复日志，前端也没有接入；强杀主应用后内核成为孤儿进程继续占着端口（`gui-attempt2-unguarded-kernel/`）。现由桌面壳和 CLI 通过 `AppOptions::with_core_guardian()` 接入，会话启动时记录恢复日志；上述清理结果是修复后的复测。

夹具下预期出现的现象：节点探测的正式地址是 `https://www.gstatic.com/generate_204`，回环夹具节点到不了公网，所以冒烟里徽标显示「节点不可用」、CLI 输出「节点探测 不可用」。探测成功路径由上面的 `rules` 用例覆盖（用例把探测地址设为本机）。

界面矩阵在浏览器预览里逐项操作并读取页面文字（`vite preview` 托管同一份前端产物，mock 后端），记录在 `final/ui-matrix-part*.json`，截图在 `final/ui-matrix/`。mock 后端为此补齐到与真实会话相同的状态形状：上报 TUN 可用性与规则分流能力、节点探测、所选策略与实际策略、路由警告；TUN + 规则未同意时报 `tun_rules_unsupported`，同意后按全局运行；`?tunRules=0` 切换到不支持 TUN 规则分流的平台形态。

| 接入方式 | 策略 | 标题 | 副标题与其它 |
| --- | --- | --- | --- |
| 系统代理 | 规则 | 已连接 | 系统代理已接管，规则分流：自定义规则 → PAC → 直连；显示规则提示与 `HTTP/SOCKS 127.0.0.1:10808 · API 10812` |
| 系统代理 | 全局 | 已连接 | 系统代理已接管，全部经节点（局域网与回环直连） |
| 系统代理 | 直连 | 已连接 | 系统代理已接管，全部直连，不经过节点 |
| 手动端口 | 规则 / 全局 / 直连 | 仅本地可用 | 仅本地可用：127.0.0.1:10808，规则分流 / 全局代理 / 全部直连；`SOCKS 127.0.0.1:10808 · API 10812` |
| TUN，平台支持 TUN 规则分流 | 只提供规则、全局代理 | 未同意：「TUN 接管失败」；同意后：「已连接」 | 未同意：「TUN 接管未完成，请查看下方原因。」、「当前平台尚未开放 TUN 规则分流」、按钮「重试」与「仍按全局连接」。同意后：「TUN 已接管，全部经节点（不接管回环与私网）」、警告「TUN 规则分流不可用，已按你的选择改用全局代理：…」、策略下方「实际按全局代理运行（你选择的规则在此接入方式下不可用）」，下拉框仍显示所选的「规则」 |
| TUN，平台不支持 TUN 规则分流（Windows 现状） | 只提供全局代理 | — | 提示「TUN 固定使用全局代理，需要管理员部署的助手和使用固定 IPv4 的 sing-box 节点。」；选不到规则，也就不会出现「仍按全局连接」 |
| 节点探测徽标 | — | — | 规则或直连策略下的 sing-box 节点显示「节点可用 · 58 ms」或「节点不可用」；Xray 节点与全局策略没有徽标 |

断开后端口行消失。这是界面层在模拟数据下的渲染结果，不代表系统代理或 TUN 的真实接管。

范围：以上证明的是本机回环上的配置生成、内核数据面、系统代理接管与还原、桌面应用启动与退出清理，不代表真实节点、公网目标或 TUN 的验收。真机上的界面只核对了连接页在手动端口 + 规则下的状态：系统代理会改写正在使用的真实系统代理，TUN 需要交互式授权，都不适合由脚本操作；其余组合以上表为准。设置页没有在真机上逐项操作。

## Singport 0.2.0：移除 Xray 与改名（2026-12-29）

产品改名为 Singport（仓库 `richenlin/SingPort`），内核只保留 sing-box，版本 0.2.0；代码在工作区，未提交。证据目录 `test-results/windows-20261229-singport/`。

| 项目 | 结果 |
| --- | --- |
| Xray 移除 | 删除 Xray 发射器、`coreOverride` 设置、Xray 分发与 geo 资源；设置 schema 3→4（迁移丢弃 `coreOverride`），API v3。VLESS Encryption 节点仍可导入保留，连接时在 `config_invalid` 中说明原因。回环测试的远端夹具改为 sing-box VLESS 入站 + 路由规则 `override_address`/`override_port`（该字段在 sing-box 1.13 起只属于路由规则） |
| 改名 | crate、二进制（`singport`、`singport-desktop`、`singport-helper`、`singport-core-sing-box`）、标识（`app.singport.client` 等）、环境变量（`SINGPORT_*`）、数据目录（Windows `%APPDATA%\Singport`）全部改名；首次启动时把旧的 `%APPDATA%\v2rayR` 整体改名过去并把 `v2rayr.db*` 改为 `singport.db*`，迁移失败则继续使用旧目录（有单元测试）。CI 中仓库变量 `V2RAYR_UPDATER_PUBLIC_KEY` 保留原名 |
| 图标 | 新图标（青柠底 + 深绿 S 形闪电）全套尺寸与 `.ico` / `.icns` 已替换；生成脚本在 `scripts/render-icon.ps1`、`scripts/build-icon-set.ps1`、`scripts/pack-icons.py`。`.icns` 未经 macOS 验证 |
| `cargo fmt --all --check`、两项 clippy、`cargo test --workspace --locked` | PASS，25 个测试套件全部通过 |
| 真实内核回环 `flow`、`rules`、3 项 `--ignored --lib` 内核检查 | PASS（仅 sing-box） |
| 前端类型检查、生命周期回归、构建 | PASS |
| 清理后完整重建（`cargo clean` × 2 → debug CLI、release workspace、桌面应用） | PASS，`singport-desktop.exe` / `singport.exe` 0.2.0 |
| 隔离数据目录冒烟（`%LOCALAPPDATA%\Singport-QA\`，回环 sing-box 夹具） | PASS：CLI 导入、连接与 TUN 组合报错符合预期；桌面应用自动连接，标题与侧栏为 Singport 与新标志，`API v3 · schema 4`，`BUILD 0.2.0`；强杀主应用后守护进程与内核退出，端口释放，系统代理未变 |
| 真实 Hysteria2 节点（隔离目录，只有 sing-box） | PASS：导入、连接验证节点通过并断开，生成的配置通过 `sing-box check` |
| 真机安装包、TUN 实机、系统代理接管在改名后复测、macOS | NOT-RUN |

## 设计文档审计修复（2026-12-29）

对 [接入与分流统一设计方案](access-and-routing-design.md) 的完备性/正确性审查（三路并行核对 §5–§14 并抽查关键结论）发现的问题已全部修复；证据目录 `test-results/windows-20261229-singport/audit-fixes/`，冒烟在 `gui-audit-final/`。

| 缺陷 | 修复 |
| --- | --- |
| macOS 无法编译：`collect_bundle_helpers` 调用了不存在的 `executable_identity` | 改走 `executable_identity_with` 并传入 `IdentityCache`（Windows 无法编译该 `cfg` 块，靠代码核对） |
| 删除节点确认被 ACL 拒绝（`plugin:dialog\|confirm`） | 删除节点、删除订阅和重置设置改用应用内确认框，取消或按 Esc 不执行操作 |
| `geo-ip` / `geo-site` 界面无法添加、标签错误 | 存储层接受 `geoip` / `geosite` 别名；下拉改为 `geo-ip` / `geo-site`，标签映射修正；mock 种子同步 |
| 被拒绝的 TUN 组合污染策略记忆；UI 重发 `requestedPolicy`；已连接切换 TUN+直连先断线 | 非法组合不写入策略记忆；连接按钮发送下拉实际值；`set_policy` 先校验组合再决定是否替换会话 |
| 订阅网络错误携带完整 URL（含 userinfo/查询参数） | `reqwest` 错误 `without_url()` 只保留主机名；新增真实请求测试断言不含凭据与 token |
| 助手令牌未每请求校验 | JSON 协议每条请求带 `token`，缺失或不匹配输出 `permission_denied` 并以 77 退出；一次性命令必须带 `--token`；TUN 通道仍由 sudo/UAC 授权；协议测试覆盖 |
| TUN 局域网直连开关无效、例外表重复 | 固定/私网网段常量移入 `singport_domain` 共享；`TunRequest.lan_direct` 传递开关并控制路由排除段；测试覆盖 true/false |
| 被例外遮蔽的规则静默失效 | `RuleView.inactiveReason` 标记（进程名、固定例外、局域网例外，随开关变化）；连接编译给出 `routingWarnings`；表单对重叠的代理/阻断 IP 规则即时提示（含 IPv4/IPv6） |
| TUN 规则未去重；用假请求校验大小；128 KiB 边界差一字节；缺「精简 PAC」引导 | 自定义+PAC 去重后按 `MAX_RULES` 检查；大小校验在真实端口与上游上执行并支持显式同意回退；边界改为「超过 128 KiB」；提示补充精简 PAC |
| xhttp / mKCP 拒绝没有说明 | `unsupported_protocol` 文案与 VLESS Encryption 一致，说明 Xray 已移除并建议换节点或协议；补 mKCP 能力测试 |
| §12 表述与实现不符（Unix 哈希校验、URL 脱敏） | 文档按实现改写（Windows 清单哈希；macOS/Linux 属主/权限/ACL；网络错误只留主机名）；测试固定 |
| 其它：`process` 仍可新增、发射器仍支持 `process_name`；`maintenance.*` 与 `settings.rules.explicit` 文案缺失；§7.4 说明缺 UDP/QUIC；CLI 不接受 `pac`；非 GNOME 无系统代理回退不完整；托盘重连断开后无效；探测竞态与阻塞 tick；失败文案；macOS 旧助手错误码；IPv6 CIDR 未规范化；`protocol_ids` 仍列 naive；文档多处过时 | 逐项修复，见下 |

| 项目 | 结果 |
| --- | --- |
| `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、桌面壳 clippy、`cargo test --workspace --locked` | PASS，25 个测试套件 |
| 真实内核回环 `flow`、`rules` 与 3 项 `--ignored --lib` 内核检查 | PASS |
| 前端类型检查、生命周期回归、构建 | PASS |
| `scripts/package-desktop.sh --no-stage` | PASS：重建 `dist/` 下 `singport-desktop.exe`、`singport.exe`、msi 与 nsis 安装包；`SHA256SUMS` 校验通过；安装包与暂存目录只含 sing-box 与 TUN 组件，无 xray 字样 |
| 隔离目录冒烟（dist 产物） | PASS：导入/连接/错误分支符合预期，桌面自动连接、强杀后守护进程与内核退出、端口释放、系统代理未变 |
| 未验证：macOS 编译（只能在 macOS 上确认）、macOS/Linux 真机、TUN 实机、`delete` 确认框的实际点击（ACL 已加入并构建）、Windows 安装包安装 | NOT-RUN |

### 免安装版内核与登录启动（2026-12-29 补充）

- `dist/` 的免安装发行包现在带 `singport-core-sing-box.exe` 与 `core-licenses/`（从已暂存的 `apps/desktop/embedded-cores` 复制）；打包脚本清理旧 staging 时保留 sidecar。MSI 文件表与生成的 NSIS 脚本都包含 `singport-core-sing-box.exe`、`sing-box-LICENSE`、`singport-helper.exe`、`wintun.dll`，不含 xray。
- 桌面程序每次启动调用 `App::sync_autostart()`，按当前可执行文件路径核对并写入登录项（修复设置里 `launchAtLogin=true` 但注册表无条目、或路径移动后失配的情况）；识别 `--background`，登录启动时停在托盘、不创建可见主窗口。
- CLI 同样从可执行文件旁发现内核 sidecar；`apps/cli/tests/smoke.rs` 改为运行临时目录中的二进制副本，保持「无内核」场景独立于构建目录残留。
- 验证（证据 `test-results/windows-20261229-singport/gui-portable/`）：免安装版冒烟不向 `data/cores` 拷贝内核，CLI 连接 exit=0、桌面自动连接、强杀后清理、系统代理未变；隔离目录下登录项 enable → 注册表值为 `"…\dist\singport-desktop.exe" --background`，disable → 条目删除，再 enable → 恢复；`--background` 启动时窗口枚举没有 `Tauri Window`（普通启动有）。`cargo fmt --check`、workspace/桌面壳 clippy、25 个测试套件、`pnpm --dir ui check` 通过。

### 应用条件改为路径 / 进程名匹配（2026-12-29）

按用户要求参考 Proxifier 调整应用规则模型，取代原来的「路径 + SHA-256，指纹不一致拒绝连接」：

- 应用条件 `RuleApplication` 改为 `{ path }` 或 `{ name }` 二选一：完整路径匹配（`process_path`，普通 Win32 形式）或可执行文件名匹配（`process_name`，如 `Cursor.exe`）；同一条规则内多个条件为「或」，与目标条件为「且」。sing-box 同规则不同字段是「且」，因此同时含路径与进程名时拆成两条相邻路由规则；TUN 助手的规则表同样拆成 `process_path` / `process_name` 两条规则。
- 连接时不再读取或哈希应用文件：原地更新的应用按路径继续命中；移动、重装或同名不同位置的进程可用进程名命中；路径不存在只是不匹配，不拒绝连接。旧数据里的 `{path, sha256}` 自动按路径条件解析，`sha256` 被忽略且不再写回。
- 界面：规则编辑器可选择应用路径，也可输入进程名添加条件；候选列表标明「路径 / 进程名」，可混合勾选。旧 `process` 类型仍标记废弃并引导使用应用条件。
- 文档：设计文档 §7 重写（v4）、§0 记录、§6.1/§8.3/§12/§14 同步；`architecture.md`、`README.md` 同步。
- 验证：真实 sing-box 1.14.4 回环用例 `windows_application_rules_follow_the_origin_process` 覆盖路径条件命中、进程名条件命中（含同名不同目录的 `cursor.exe`）、未命中落到后续规则、应用文件被替换后连接不中断且恢复后仍命中；`singbox` 单测覆盖一条规则同时含路径与名称时拆成两条「或」规则；workspace 25 个测试套件、3 项内核检查、回环 flow、UI 检查/生命周期/构建、`package-desktop.sh --no-stage` 与免安装版冒烟均通过；`dist/` 校验和有效。证据：`test-results/windows-20261229-singport/gui-matchers/`。

### 发行包集成完整组件（2026-12-29）

- 免安装版 `dist/` 现在包含 `windows-tun/`（`singport-helper.exe`、`sing-box.exe`、`wintun.dll`、`bundle-v2.sha256`、`Wintun-LICENSE.txt`），与安装包内的 TUN 组件一致；MSI 文件表与生成的 NSIS 脚本均已核对包含全部组件，不含 xray。
- 连接页在支持 TUN 的平台始终显示 TUN 选项：未部署助手时置灰并显示原因，同时提供「安装 TUN 组件」按钮。点击后桌面壳校验随包 `windows-tun` 的清单与当前构建内嵌的 manifest 一致、逐个核对 SHA-256，再通过一次 UAC 管理员授权运行 PowerShell 脚本：复制到 `C:\Program Files\Singport\windows-tun`、复制后再次核对哈希、按安装包同样规则设置属主与 ACL（SYSTEM/Administrators 完全控制、Users 只读执行）、调用部署后的 `singport-helper.exe tun-verify-install-v2` 校验，成功后刷新快照并切到 TUN。
- `snapshot` 新增 `tunSupported`（平台是否有 TUN 实现），与 `tunAvailable`（是否已部署可用）分离；契约测试固定。
- 验证：`verify_portable_bundle` 单元测试通过（版本/manifest/哈希不匹配均拒绝）；`dist/windows-tun` 的清单哈希经 `sha256sum -c` 全部一致；桌面壳二进制内嵌了预期 manifest（搜索哈希命中）；workspace 25 个测试套件、fmt/clippy、UI 检查通过；免安装版冒烟通过。TUN 组件部署本身需要交互式 UAC 确认，未由自动化执行，待用户点击验证。
- Windows TUN 会话排障补强（2026-12-29）：应用端在请求写入失败时读取助手在管道里写下的错误文本并带上助手退出码（不再只显示管道 `ERROR_NO_DATA`）；助手把失败阶段（lock/restore/guard/bridge/recovery）与错误写入 `C:\Program Files\Singport\windows-tun\run\helper.log`；设置 → 维护与诊断新增「部署 / 更新 TUN 组件」按钮（`snapshot.tunDeployable`，Windows），可在程序升级后重新部署助手组件并经 UAC 校验。助手重新构建后同步更新了随包 manifest，桌面壳内嵌的新 manifest 哈希与 `dist/windows-tun` 一致。

## Windows 桌面回归 · VMess / QUIC 与确认对话框

- sing-box 1.14.4 的 V2Ray QUIC 传输需要 TLS。VMess、VLESS、Trojan 标准 QUIC 配置通过随包内核检查。缺少 TLS、额外 QUIC 加密、密钥、伪装头或 REALITY 会在启动前提示具体原因。普通连接和 PAC 首次下载使用相同的校验逻辑。
- 经典 VMess JSON 的 QUIC 模式用 host、path 和 type 记录额外加密、密钥和伪装头。旧版导入遗失的字段需通过刷新订阅或重新导入原始链接恢复。旧版误将 none 保存为 SNI 的 VMess QUIC 节点会回退到节点地址。
- Windows 回环用例 windows_loopback_vmess_quic_tls_forwards_real_http 使用临时证书和真实 sing-box，验证链接导入、手动端口连接、HTTP 204、流量累计及断开。仅测试客户端对本地自签证书跳过验证。未测试用户的远端节点。
- 删除节点、删除订阅和重置设置使用应用内确认框。隔离的 Windows WebView2 实测取消、Esc、确认删除和重新加载后的节点列表。权限拒绝模拟覆盖文件、剪贴板、订阅、更新、维护等操作，运行中错误保留主界面。

## Windows x64 节点协议核验 · 随包 sing-box 1.14.4

| 分享链接 | 实测范围 | 限制 |
| --- | --- | --- |
| vless、vmess | 应用连接回环、随包内核请求转发 | VMess 标准 QUIC 需要 TLS。VLESS Encryption、XHTTP、mKCP 不在支持范围内 |
| trojan、trojan-go | Trojan TLS 和 WebSocket 回环转发，兼容链接转换为 Trojan | 没有独立 trojan-go 出站，不支持附加加密或插件 |
| ss | AES-256-GCM 回环转发 | 仅覆盖代表性加密方式 |
| hysteria2、hy2、tuic、anytls | 随包内核回环转发 | TUIC 测试使用双端 h3。AnyTLS 不下发 TCP Fast Open |
| socks、socks4、socks5 | SOCKS4、SOCKS5 回环转发 | socks 默认为 5。SOCKS4 仅支持用户 ID，旧版未保留版本号的链接需要重新导入 |
| wireguard、wg | 两个独立 sing-box 实例通过 WireGuard 对端真实转发 HTTP | 用户态端点，未创建系统网卡 |
| naive、naive+https、naive+quic | Windows x64 真实转发通过 | 默认 HTTPS。QUIC 通过仅 UDP 的 HTTP/3 服务验证，要求可信 TLS 证书 |

全局多路复用仅下发到支持该字段的 VMess、无 flow 的 VLESS、Trojan 和 Shadowsocks。服务端仍须兼容。配置回归用例 imported_profiles_pass_release_kernel_checks 通过分享链接构造正式会话与首次下载 PAC 的配置，分别调用 SINGPORT_TEST_SING_BOX 指定的内核进行检查。回环转发使用本机临时服务和测试凭据，无需访问用户节点。

## Naive 和 WireGuard 转发回归

Windows x64 使用项目固定的 [sing-box 1.14.4 官方发行包](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4)。下载器先验证压缩包 SHA-256，再从同一目录安装内核和 libcronet.dll。官方压缩包中的 DLL SHA-256 为 3217c6260fbca5f16072e0b79735742f40109a63bb0ff88fd6b96dd6b54a2928。便携版请完整解压，保留该文件与内核在同一目录。

| 场景 | 正式连接 | 首次下载 PAC 的独立代理入口 |
| --- | --- | --- |
| naive+https，服务端仅监听 TCP，ALPN h2 | HTTP 200 | HTTP 200 |
| naive+quic，服务端仅监听 UDP，ALPN h3 | HTTP 200 | HTTP 200 |
| wg，临时对端密钥，用户态 WireGuard | HTTP 200 | HTTP 200 |

测试以分享链接创建配置，每次请求携带不同的随机标识。远端重定向到本机后端，校验到达路径和返回正文。Naive 客户端仅在测试配置中信任临时证书。目标地址位于测试隧道私网，测试会话关闭局域网直连。Windows 上回环 WireGuard 对端不再绑定默认物理接口，远端节点仍沿用自动选取网卡的行为。本轮未改写系统信任库、系统代理或 TUN。

在仓库根目录运行 Windows 实机回归

~~~powershell
$env:SINGPORT_TEST_SING_BOX = (Resolve-Path dist/singport-core-sing-box.exe).Path
cargo test --locked -p singport-config --lib real_forwarding -- --ignored --test-threads=1
~~~

## Windows 节点连接失败诊断

全局连接在接管前探测失败会显示连接失败原因。规则和直连模式的节点探测只更新状态卡片，保留已建立的本地入口。首次下载 PAC 失败时继续沿用原来的缓存或内置规则回退策略，同时在警告中显示已确认的节点错误。

诊断只读取探测开始后新增的内核日志，按目标主机、端口和代理出站筛选。程序仅展示预定义的原因和建议，未知错误保留通用提示。UDP 节点探测超时表示规定时间内未完成探测，无法据此判断端口是否被封锁。

Windows 回归用例 hysteria2_connection_failures_report_the_actual_cause 使用临时自签名证书、错误测试密码及不响应的本地 UDP 套接字。覆盖证书不受信任、认证失败、UDP 超时、首次 PAC 下载失败和规则模式下探测失败。前端生命周期测试检查提示可见性和断开后的清理。
