# macOS / Windows TUN 助手

两个平台都沿用同一条链路：普通权限的节点内核提供本机 SOCKS，管理员授权的 helper 只启动固定的 sing-box TUN 网关。GUI 不提权，也不读取或转交管理员密码。节点须使用固定 IPv4 和 sing-box，避免主内核的节点连接被重新接管。Windows 目前使用全局代理。macOS 可用新版 helper 与 sing-box 1.14 或更新版本开启规则分流，未命中默认直连。助手只使用固定路径，握手接受本地端口、节点 IPv4 和有界结构化规则。详见 [接入与分流统一设计方案](access-and-routing-design.md#83-tun)。

升级后若探测提示不可用，请重新安装助手。以普通用户执行已安装的 `singport-helper tun-capabilities`，macOS 规则模式需要 `tun-rules-v3`。新版 Linux 助手返回 `tun-global-v3`，关闭局域网直连时需确认助手支持该选项。旧助手仍可使用默认局域网直连的全局模式。规则模式使用独立的回环 SOCKS 端口和会话口令，应用应连接界面显示的混合端口。

## 规则助手能力与预检

保留 `tun-capabilities` 的 v3 应答。新增独立的 `tun-features` 查询，只有明确返回 `tun-rules-v4` 才传递后缀数组和可选的公网 IPv4 DoH 地址。v3 仍可表达小表。桌面安装摘要校验独立执行，升级后若显示组件不匹配，请在「设置 → 内核」修复并重新探测。

macOS 选择 TUN 和规则策略后，可在未连接时点击「规则预检」。预检在当前缓存或内置规则上构造候选配置，校验助手和内核，不请求网络接管。下载 PAC 后会重新校验。只合并 PAC 中相邻且动作相同的后缀。完整 JSON 请求上限 131072 字节，最多 256 个顶层条目，累计不超过 8192 个后缀。规则过大时停止切换。选择全局会忽略自定义直连与拒绝规则，不能用作自动恢复。

Windows 与 Linux 的普通发行构建仍只开放 TUN 全局模式。内部跨平台测试编译选项不代表已完成实机验收，不能据此发布规则接管能力。

## 随包安装与修复

桌面构建脚本为当前目标编译助手。桌面可执行文件内包含压缩的修复源和 SHA-256 摘要，独立于外部安装目录。打开「设置 → 内核」自动探测，亦可点击「重新探测」。系统代理或手动端口连接时，可直接点击 TUN 助手的「安装 / 修复」，当前连接保持不变。正在使用 TUN 时请先断开 TUN。连接切换过程中暂时禁用按钮。更换普通 sing-box 仍需先断开连接。普通内核恢复至用户数据目录的 `cores/recovery/<摘要>`，不会覆盖已签名应用。Windows 一并恢复 libcronet.dll。TUN 使用独立的管理员安装目录，Windows 使用系统 UAC 部署助手、专用内核、Wintun 和清单。

macOS 首次安装、覆盖升级和同版本重装修复都使用 PKG。原先从 DMG 拖入的同标识应用无需卸载。安装器整体替换应用包，清除包内过期文件，不写用户数据目录。若系统跳过应用替换，安装脚本会检查主程序摘要，防止旧助手覆盖新版。先退出 Singport，再以实际使用的桌面用户打开安装包。系统安装器请求管理员授权，将应用固定安装至 `/Applications/Singport.app`，并从包内独立资源安装与桌面内嵌摘要一致的助手和专用内核。授权对象是安装时的控制台用户，即使批准安装的管理员是其他账户也不改变授权对象。仅支持当前启动卷和已有登录会话。安装不会主动启动 TUN、切换节点或修改会话数据。其他本机账号仍需在「设置 → 内核」单独授权。直接复制应用或仅更新应用文件不会执行 PKG 脚本。

默认使用 `bash scripts/package-desktop.sh` 构建。已有同版本 Tauri 应用和对应的 `embedded-cores` 时，可单独运行 `bash scripts/package-macos-pkg.sh`。组件不匹配会中止打包。仅在可丢弃的 macOS 测试机上运行 `bash scripts/test-macos-tun-package.sh /path/to/Singport.pkg`，该命令会实际安装和重装应用。

macOS 手动修复通过系统管理员对话框安装。安装器校验固定目录和暂存文件摘要，使用 visudo 检查授权规则，仅允许当前 UID 无交互调用固定助手的 tun-stdio 命令。规则文件为 `/etc/sudoers.d/singport-tun-<UID>`。移除授权时由管理员删除对应的规则文件。取消授权后可重新尝试。安装后的文件与授权检查不包含真实流量验收。

## macOS 手动部署

从可信构建取得 `singport-helper`，校验管理员专用 sing-box 的发布摘要。管理员将二进制安装在 root 控制的固定目录；不要用 Homebrew 或用户数据目录的可写路径：

```sh
sudo install -d -o root -g wheel -m 0755 /Library/PrivilegedHelperTools/singport
sudo install -o root -g wheel -m 0755 ./singport-helper /Library/PrivilegedHelperTools/singport/singport-helper
sudo install -o root -g wheel -m 0755 ./sing-box /Library/PrivilegedHelperTools/singport/sing-box
sudo visudo -f /etc/sudoers.d/singport-tun
```

sudoers 仅授权实际测试账户（把 `DESKTOP_USER` 替换成用户名）：

```sudoers
Cmnd_Alias SINGPORT_TUN = /Library/PrivilegedHelperTools/singport/singport-helper tun-stdio
Defaults!SINGPORT_TUN !use_pty
DESKTOP_USER ALL=(root) NOPASSWD: SINGPORT_TUN
```

应用用 `sudo -n` 运行该固定命令。sing-box 自动选择 `utun`，helper 按会话地址识别接口，并读回 IPv4/IPv6 的路由。普通应用退出或被强杀会关闭租约管道；helper 正常关闭网关后检查接口和路由。现版本没有安装 LaunchDaemon，也不承诺 helper 本身被强杀时能自动恢复。

TUN 就绪后，helper 使用 macOS Dynamic Store 的临时解析器接管系统默认 DNS，查询经 TUN 转成 DoH；无需修改系统设置中的 DNS。更具体的 VPN 分流域保留原有规则。验证时可比较接管前后 `scutil --dns`，并用未缓存的系统查询及物理接口抓包区分 DoH、明文回退和缓存命中。具体实测范围见 [验收记录](delivery-status.md)。

## Windows x64

安装阶段只需一次管理员授权，无需再去设置里部署助手。用可信的 MSI 或 NSIS 安装包按机器安装到固定目录 `C:\Program Files\Singport`。安装包在 `windows-tun` 子目录内放置独立 helper、专用 sing-box、官方 Wintun 0.14.1 DLL、许可与版本及 SHA-256 清单。启动前校验路径、所有者、ACL、版本和文件摘要。旧版 `C:\Program Files\Singport-TUN` 目录可由管理员在确认旧会话已停止后清理。

连接仍需要当前账号完成 UAC。只有安装目录里的 helper 会被提升。应用和 helper 检查对方的命名管道 PID，并使用异步管道同时处理回复与租约断开。Windows CLI 也复用安装目录中的组件。

异常退出后，helper 使用受保护的恢复记录核对 TUN 路由与接管前已启用的 `WeakHostSend`。如果 helper 被强杀，客户端在断开、重试或再次连接时可请求管理员恢复。恢复记录按接口 GUID 和地址族存储，尚未通过读回的记录会保留。会话期间才出现且被上游 core 修改的接口可能缺少启动前记录，热插拔恢复须单独验收。

升级前先断开 TUN。桌面内置更新会先等待网络恢复，再启动安装器。修复时可重新运行可信 NSIS 安装包，或以管理员身份运行 `msiexec /fa "路径\Singport.msi"`。也可运行以下命令确认安装目录的内容、版本和权限一致。

```powershell
& 'C:\Program Files\Singport\windows-tun\singport-helper.exe' tun-verify-install-v2
```

## 实机验收

在一次性虚拟机或专用测试机上部署后，以普通桌面用户开启全局分流，选固定 IPv4 的 sing-box 节点，再选择 TUN。验证实际转发、DNS、IPv6、正常断开、强杀普通客户端和切换网络。也可以用本地 SOCKS 测试服务跑应用级验收：

```sh
SINGPORT_TUN_ISOLATED_TEST=1 SINGPORT_TEST_TUN_ADDRESS=192.168.77.2 cargo test -p singport-app --test native_tun --locked -- --ignored
```

macOS 安装新版 helper 后，可在同一条命令前另加 `SINGPORT_TEST_TUN_RULES=1`，验证测试进程的精确应用规则能通过 TUN 到达该 SOCKS 服务。该用例仅覆盖匹配后的 TCP 代理及正常清理。

Windows 实机应分别从 MSI 与 NSIS 安装，使用同账号的非提升桌面进程验证首次 UAC、拒绝后重试、TCP/UDP、IPv4/IPv6、DNS，以及正常断开和分别强杀 GUI、helper、core 后的恢复。用 `Get-NetIPInterface`、`Get-NetRoute` 和 `Get-DnsClientServerAddress` 比对接管前后的状态，包含 `WeakHostSend`、切换网卡、升级及损坏文件修复。

Windows 可先只读检查安装与空闲网络。

```powershell
cargo test --locked -p singport-app --test native_tun windows_tun_install_and_idle_network -- --ignored
```

以下命令会真实改写当前用户的代理或整机路由。只在独立测试环境逐条执行，替换示例 IP 为本机已绑定的私有 IPv4。TUN 测试需处理 UAC。正常断开用例检查拒绝切换后仍可通过原 TUN 访问受控目标。强杀用例单独启动并终止租约持有进程，检查助手是否自动清理路由及恢复记录。

```powershell
$env:SINGPORT_TEST_SING_BOX = 'C:\Program Files\Singport\windows-tun\sing-box.exe'
$env:SINGPORT_TEST_WININET = '1'
cargo test --locked -p singport-platform wininet -- --ignored --test-threads=1
cargo test --locked -p singport-app --test windows_loopback_flow windows_system_proxy -- --ignored
cargo test --locked -p singport-cli --test windows_guardian killing_cli_restores_the_native_proxy -- --ignored
$env:SINGPORT_TUN_ISOLATED_TEST = '1'
$env:SINGPORT_TEST_TUN_ADDRESS = '192.168.77.2'
cargo test --locked -p singport-app --test native_tun app_tun_captures -- --ignored
cargo test --locked -p singport-app --test native_tun windows_tun_lease_recovers -- --ignored
foreach ($scenario in 'roundtrip','probe') {
    $env:SINGPORT_TEST_TUN_SWITCH = $scenario
    cargo test --locked -p singport-app --test native_tun windows_system_proxy_tun_switch -- --ignored --nocapture
    if ($LASTEXITCODE -ne 0) { throw "TUN switch failed ($scenario)" }
}
```

`roundtrip` 验证系统代理切入 TUN 再切回。`probe` 在 TUN 接管后让健康检查返回 HTTP 503，核对原系统代理恢复并能访问本机测试服务。两者均需允许提升。若系统显示交互式授权弹窗，可单独设置 `$env:SINGPORT_TEST_TUN_SWITCH = 'cancel'` 并运行同一切换测试，在弹窗选择“否”。自动允许提升的主机无法验收取消分支。

### Windows 双栈、DNS 与助手异常退出

沿用上面的隔离测试机和本机 IPv4 设置。双栈测试还需要一个接管前可用的本机 HTTP 代理，将示例端口换成它的实际端口。测试服务只接受本机连接，IPv6 HTTP 以及 IPv4、IPv6 UDP 的对端为受控 SOCKS 服务。DNS 用例在接管前通过该 HTTP 代理预建到 `cloudflare-dns.com:443` 的隧道，转交网关发往 `1.1.1.1:443` 的 TLS 流，证书仍由网关验证。测试会向该 DoH 服务发送真实查询。

```powershell
$env:SINGPORT_TEST_DOH_PROXY_PORT = '1080'
cargo test --locked -p singport-app --test native_tun windows_dual_stack_and_dns -- --ignored --nocapture
```

强杀助手测试需要另一名操作者或外部监控进程。测试本身只检查恢复，不会按进程名终止助手。

```powershell
$env:SINGPORT_TEST_HELPER_EXIT = '1'
cargo test --locked -p singport-app --test native_tun windows_recovers_after_elevated_helper_exit -- --ignored --nocapture
```

看到 `LEASE_READY caller=<PID>` 后，在 30 秒内核对提权进程路径为已安装的 `windows-tun\singport-helper.exe`，命令行为 `tun-pipe-v2 <32 位十六进制值> <PID>`，最后一项必须等于本次测试的调用方 PID。唯一匹配且创建时间晚于测试进程时，才可强制结束该助手。允许恢复助手提升。测试在显式断开前检查失败状态、原节点、端口释放和恢复记录，再检查网卡和路由。另比对接管前后的系统代理、DNS、路由、WeakHostSend 和运行目录，确认没有残留会话。

### Windows 重复安装验证

Windows 配置固定 MSI UpgradeCode 为既有默认值 `6aea8c01-633d-535f-9a13-898e41d9d957`，并设置 `allowDowngrades: false`，使 Tauri 的 WiX 模板启用 `AllowSameVersionUpgrades`，让同版本重新构建的 MSI 替换旧产品注册。低版本安装包将被拒绝。NSIS 继续使用固定产品名、按机器安装和默认 Program Files 路径。

已有安装时，可在项目根目录运行 `./scripts/test-windows-tun-package.ps1 -VerifyOnly`。脚本只读检查产品注册、安装目录权限和助手自检，并将五个 TUN 文件逐一与 `dist/windows-tun` 比对，避免旧助手搭配旧清单通过自检。

普通和签名构建均执行安装回归。签名构建先校验或签署组件，再生成清单和内置修复源，避免打包时补签改变文件摘要。完整脚本检查 MSI 拒绝非默认路径、取消可选功能后仍包含应用和普通内核，逐项比对安装文件摘要并启动专用内核查询版本。脚本还会损坏测试 DLL、删除助手、专用内核和 DLL，分别验证 MSI 修复和 NSIS 覆盖安装，最后卸载产品。静默测试无法统计交互式 UAC 弹窗次数。请在隔离的 Windows 测试环境中运行。默认检查 MSI 和 NSIS 重复安装后注册唯一且不变。可用 `-RebuiltMsi <同版本第二次构建的MSI路径>` 验证相同 TUN 组件、不同 ProductCode 的同版本 MSI 升级，升级后原注册必须被替换。
