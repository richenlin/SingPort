# Singport

[![CI](https://github.com/richenlin/SingPort/actions/workflows/ci.yml/badge.svg)](https://github.com/richenlin/SingPort/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)

面向 macOS、Windows 和 Linux 的代理客户端。Rust 负责节点、订阅、内核和系统接管，React 负责工作台。界面默认中文，也提供英文；左侧栏底部的「设置 → 通用 → 外观与语言」可选择跟随系统、浅色或深色。

A desktop and command-line proxy client. The workspace version is **0.1.2**. Signed installers are not published yet; build from source below.

连接状态、失败恢复和设置保存遵循三条约束：

- **状态不说谎。** 内核端口就绪且系统接管成功，才显示已连接。接管失败就显示失败。
- **失败不破坏已有配置。** 订阅更新失败保留旧节点；接管写入失败按快照回滚。
- **设置可以撤销。** 按组保存，保存前校验；影响正在运行的会话时，失败后尝试恢复旧会话。

### Windows x64 的 Naive 节点

支持 naive+https 和 naive+quic 分享链接。naive 默认使用 HTTPS。服务端应提供可验证的 TLS 证书。使用 IP 地址连接时可通过 sni 指定证书域名。便携版请完整解压，保留 libcronet.dll 与 singport-core-sing-box.exe 在同一目录。详见[转发验收记录](docs/delivery-status.md#naive-和-wireguard-转发回归)。

## 截图

| 连接（浅色） | 连接（深色） |
| --- | --- |
| ![连接 · 浅色](docs/images/app-connection-light.png) | ![连接 · 深色](docs/images/app-connection-dark.png) |

| 节点 | 订阅 | 设置 |
| --- | --- | --- |
| ![节点](docs/images/app-nodes.png) | ![订阅](docs/images/app-subscriptions.png) | ![设置](docs/images/app-settings.png) |

这些图来自浏览器里的离线预览（`ui/` 使用模拟后端）。预览不读写本机配置，也不启动内核。数据目录、系统代理和内核进程只在桌面应用里生效。

## 功能

- **节点。** 导入 VLESS、VMess、Trojan、Shadowsocks、SOCKS、HTTP、Hysteria2、TUIC、WireGuard、AnyTLS 分享链接，支持整段 Base64 和多行文本。按连接指纹去重，保留收藏、标签和延迟。节点列表可虚拟滚动。
- **节点测速。** 在「节点」页点击「全部测速」右侧的设置图标，可调整同时测试的节点数（1–16，默认 4）。保存后下次测速生效。
- **订阅。** 识别链接列表、Base64 列表、SIP008 JSON、Clash YAML 和 sing-box JSON。按指纹合并：新增、原地更新、删除未收藏节点。更新失败只记录错误。桌面运行时按间隔自动检查。在「设置 → 规则 → 高级设置 → 节点订阅」可调整请求超时、下线节点保留策略和 User-Agent。原生配置里被跳过的条目会逐条说明原因；一条都无法导入时直接报错，不清空现有节点。
- **内核。** sing-box 是唯一的代理内核。VLESS 的 xhttp / mKCP 传输与 VLESS Encryption 节点只有已移除的 Xray 支持，导入后可以查看但无法运行，连接时会明确提示。版本固定，下载时校验 SHA-256，解压后原子替换。配置先经内核自检，再启动，并用本地 HTTP 代理确认链路，然后才接管系统。
- **接入。** 系统代理、手动端口，以及经管理员部署的 TUN 助手。旧的 PAC 接管会转成系统代理。系统代理覆盖 macOS、GNOME，以及 Windows 的默认 LAN。写入前保存恢复记录，恢复失败时保留记录以便重试。局域网共享使用单独端口和当次凭据，默认关闭。
- **PAC 规则订阅。** 首次启动无需手动更新。没有缓存时，连接代理节点会通过所选节点自动下载规则。规则模式当次生效，全局代理会缓存规则供切换后使用，全部直连不下载。下载失败时，规则模式临时使用内置 Google 基础规则，下次连接代理节点时重试。在「设置 → 规则 → PAC 规则订阅」可修改地址、设置启动时更新和自动更新间隔（1–168 小时，默认 12 小时）。开启启动更新后，每次启动首次连接代理节点时都会更新 PAC。间隔从上次成功写入缓存起算，到期未连接则等到下次连接，在线定时更新成功后下次连接生效。已有缓存时如需更新，请连接规则或全局模式的节点，再到「设置 → 规则 → PAC 规则订阅」点击「更新 PAC 规则」。程序经本地代理读取 HTTP(S) 来源的 v2rayN 格式域名表（含 `var rules = ...;`），不执行脚本。手动更新成功后下次连接生效，更新失败保留上次可用的缓存。地址保存在本机设置中，请避免使用含敏感凭据的链接。节点订阅按各自的计划独立更新，新订阅默认间隔为 12 小时。
- **DNS。** 在「设置 → 规则 → 分流与 DNS」选择解析策略，展开「自定义 DNS」可填写最多 8 个服务器地址，也可恢复内核默认值。
- **分流。** 规则模式按「基础设施直连例外 → 自定义规则 → PAC 列表 → 默认直连」首次命中；回环与局域网默认直连，可在设置里关闭。规则可以限定到可执行路径或进程名。macOS 可选择整个应用包，连接时重新识别主程序、Helper、XPC 和部分内嵌命令行工具。已有路径规则保持原范围。全局和全部直连不执行业务规则，但保留直连例外。规则保存后下次连接生效。说明见 [接入与分流设计](docs/access-and-routing-design.md)。
- **连接诊断。** 在「设置 → 内核」查看当前内核命中、系统代理读回和脱敏历史。macOS 系统代理下可查看进程的外部握手等待数与混合端口连接数。节点探测默认开启，独立于流量采样，可关闭。自动重连默认关闭，仅适用于受限的手动端口场景。系统代理仅覆盖遵循系统设置的连接。
- **桌面。** 登录时启动，关闭窗口后可保持连接，单实例，托盘菜单提供显示、重连、断开和退出。支持 `singport://import/<base64>` 和命令行导入分享链接。
- **端口转发。** 在「设置 → 规则 → 高级设置」开启后，可将多个本地端口分别转发到固定目标。例如将 `127.0.0.1:13306` 转到 `db.example.com:3306`，数据库客户端只需连接本地端口。每条规则可跟随分流、强制直连或强制使用当前代理节点。仅监听本机，不能与 TUN 同时使用。默认关闭，关闭后保留规则。
- **维护。** 导出和恢复白名单里的偏好与自定义规则，可经 HTTPS WebDAV 上传下载。「设置 → 内核 → 维护」提供版本信息与应用更新。「设置 → 内核 → 内核状态」提供 sing-box 和 TUN 助手的探测与离线修复。备份与恢复、重置在「内核 → 高级设置」中。
- **命令行。** 同一套后端提供 `singport`，可在没有界面的机器上导入、连接、测速和诊断。

## 平台支持

| | macOS | Linux | Windows |
| --- | --- | --- | --- |
| 系统代理 | 活动网络服务 | GNOME（GSettings）。KDE 和其他桌面使用本地端口 | 默认 LAN（WinINet），不含拨号、VPN 专用连接和 WinHTTP |
| 登录时启动 | LaunchAgent | XDG 桌面入口 | 当前用户 Run 键 |
| TUN | 本机 ARM64 已复验转发、DNS 和恢复 | 隔离环境已复验转发和清理 | 助手已实现，尚未在 Windows 上做 UAC 和 Wintun 实机验收 |
| 安装包 | `.pkg` | `.deb`、`.rpm`、AppImage | MSI、NSIS |

三端桌面程序默认内置 TUN 助手和专用 sing-box。macOS PKG 和 Windows 安装包随应用部署。Windows x64 运行 MSI 或 NSIS 时一次授权即可安装应用、普通内核、助手、专用内核和 Wintun。连接 TUN 时系统仍会请求 UAC 授权。macOS 安装前请退出 Singport，用当前登录的桌面账号打开 PKG，在系统安装器中授权一次。Linux 和 Windows 便携版首次使用时在「设置 → 内核」授权安装。应用本身不提权。部署步骤见 [Linux](docs/tun-linux.md) 和 [macOS / Windows](docs/tun-desktop.md)。各平台已经验证和尚未验收的范围见 [开发验收记录](docs/delivery-status.md)。

## 从源码构建

需要 Rust 1.85+、Node.js 22 和 pnpm 10。编译桌面应用另需 Tauri CLI 2。macOS 还需要 Xcode Command Line Tools。

```bash
git clone https://github.com/richenlin/SingPort.git
cd Singport

# 命令行与后端
cargo build --workspace
./target/debug/singport --help

# 浏览器预览：模拟数据，不写本机配置
pnpm --dir ui install
pnpm --dir ui dev          # http://localhost:1420

# 桌面安装包与测试用程序（当前平台；产物统一在仓库根目录 dist/）
bash scripts/package-desktop.sh
```

桌面包内置当前平台的 sing-box。重新安装会在用户数据目录创建与当前包摘要匹配的副本，后续优先使用校验通过的修复副本。TUN 助手使用单独部署的内核，不从用户数据目录取可执行文件。

仓库目前没有已签名的正式安装包。签名、公证和更新源的配置见 [签名候选包](docs/signed-release.md)。

## 命令行

`singport connect` 连上并确认内核就绪后立即断开，用来自检。需要保持连接时用 `singport run`。命令行默认 `manual`，不改系统代理，避免进程退出后系统仍指向一个已经消失的端口。`test` 只测量到节点的 TCP 延迟。所有命令都可以加 `--json`。`--home` 或环境变量 `SINGPORT_HOME` 指定数据目录。

```bash
export SINGPORT_HOME=/tmp/singport

singport status
singport import 'vless://...'          # 也可以是文件路径，或用 - 读取标准输入
singport sub add 'https://example/sub' --name Example
singport sub update
singport nodes
singport install sing-box              # 下载固定版本并校验 SHA-256
singport connect 'Tokyo' --mode manual
singport run 'Tokyo' --mode manual     # Ctrl-C 断开
singport test
singport export 'Tokyo'
singport backup export preferences.json
singport paths
```

常用子命令还有 `disconnect`、`cores`、`logs`、`pac-update`，以及 `sub list|remove`、`backup import|pull|push`。WebDAV 密码从 `SINGPORT_WEBDAV_PASSWORD` 读取，不写进命令行参数。

## 数据目录

可用 `singport paths` 查看本机实际路径。`SINGPORT_HOME` 会覆盖默认位置。

| 系统 | 默认路径 |
| --- | --- |
| macOS | `~/Library/Application Support/Singport` |
| Linux | `${XDG_DATA_HOME:-~/.local/share}/Singport` |
| Windows | `%APPDATA%\Singport` |

```
config/settings.json      设置，带 schema 版本
config/secrets/           本地密钥材料
data/singport.db            节点、订阅、规则、流量样本
data/cores/               自行安装的 sing-box
data/rules/               可选规则集（*.srs），放进来才会被引用
run/                      运行中的内核配置、接管记录、单实例锁
logs/                     应用日志与内核日志
```

## 协议与内核

sing-box 是唯一内核，连接前会检查它能不能表达这个节点。不能表达时直接拒绝，而不是先启动再失败。

| 节点 | 内核 |
| --- | --- |
| 普通 VLESS、Reality、XTLS Vision | sing-box |
| VMess、Trojan、Shadowsocks、SOCKS、HTTP | sing-box |
| Hysteria2、TUIC、AnyTLS、WireGuard、Shadowsocks 2022 | sing-box |
| VLESS + xhttp / mKCP 传输 | 无法运行（仅已移除的 Xray 支持） |
| VLESS Encryption（`mlkem768x25519plus.*` 等） | 无法运行（仅已移除的 Xray 支持）；连接时明确提示 |

Naive 分享链接可以导入，但当前没有内核能运行它，连接会被拒绝。代理链同样未实现。Clash 与 sing-box 原生配置里不认识的协议、插件和传输会被跳过，并给出原因。

## 文档

| 文档 | 内容 |
| --- | --- |
| [连接稳定性与验收记录](docs/connection-reliability-plan.md) | 应用绕行、规则诊断、节点复测和 TUN 预检 |
| [架构说明](docs/architecture.md) | 分层、会话状态机、端口、错误模型和安全边界 |
| [开发指南](docs/development.md) | 工具链、桌面壳、如何加协议或设置项 |
| [设置取舍](docs/config.md) | 哪些设置交给用户，哪些留在程序里 |
| [验收记录](docs/delivery-status.md) | 已验证的范围和尚未通过的发行门槛 |
| [Linux TUN](docs/tun-linux.md)、[macOS / Windows TUN](docs/tun-desktop.md) | 助手的安装和验收 |
| [签名发布](docs/signed-release.md) | 签名候选包和更新源 |
| [接入与分流设计](docs/access-and-routing-design.md) | 代理矩阵、规则引擎、应用分流与内核策略；含尚未实施的目标态 |

## 开发

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
pnpm --dir ui check
pnpm --dir ui build
```

`apps/desktop` 不在根 workspace 里，所以没有桌面工具链时也能跑上面的后端测试。持续集成在 macOS、Windows 和 Linux 上执行同样的检查，并单独构建桌面壳，见 [.github/workflows/ci.yml](.github/workflows/ci.yml)。

提交使用 [Conventional Commits](https://www.conventionalcommits.org/)，例如 `feat(engine): ...`、`fix(app): ...`。一个拉取请求只做一件事；改到 `crates/ipc` 的契约时，同时改前端、后端和契约测试。更具体的约定在 [开发指南](docs/development.md)。

问题请开 [Issue](https://github.com/richenlin/SingPort/issues)。改代码前先看 [验收记录](docs/delivery-status.md)，避免把尚未在目标平台跑通的能力写成已经发布。

## 当前限制

- 规则集（`*.srs`）不随仓库分发。未放入 `data/rules/` 时，Geo 规则无法解析。
- macOS TUN 可以按规则分流；其他平台请求 TUN + 规则会得到明确错误，可选择「仍按全局连接」。TUN + 全部直连不提供。TUN 仍要求固定 IPv4 的 sing-box 节点，且不接管回环、私网和链路本地地址。未部署助手时，连接页不提供可用的 TUN 开关。
- 便携备份和 WebDAV 只保存白名单中的偏好与自定义规则，不包含节点、订阅和密钥。
- Windows 的系统代理写入，以及 Windows、Linux 安装包的安装与升级，还没有完成原生验收。
- 正式代码签名、公证和公网更新源尚未配置。未配置签名更新服务时，「检查更新」按钮不可用。

## 许可

本程序以 [GPL-3.0-or-later](LICENSE) 发布，版权声明见 [NOTICE](NOTICE)。

内核二进制不在仓库里。自行安装或打进安装包的内核保留各自的许可证：sing-box 为 GPL-3.0。分发这些二进制时需要遵守对应许可证。清单见 [resources/licenses/README.md](resources/licenses/README.md)。

## 相关项目

Singport 使用 [sing-box](https://github.com/SagerNet/sing-box) 作为唯一的代理内核，桌面壳使用 [Tauri](https://tauri.app/)。
