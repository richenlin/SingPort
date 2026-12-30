# Linux TUN 部署与验收

当前接入范围是 Linux、全局分流和固定 IPv4 的 sing-box 节点。macOS 与 Windows 的部署见 [平台 TUN 助手](tun-desktop.md)。未部署可信 helper 时，连接页不会显示可用的 TUN 选项。

特权进程使用专用 sing-box，只读取它自己生成的固定结构配置。它把流量送到普通用户进程的本地 SOCKS 入口；订阅、认证 LAN、节点秘密和下载的普通内核留在非特权侧。接口为 `singport-tun0`，独占路由表和规则基址为 `18622`；发现残留或冲突会拒绝接管。

桌面程序已内置助手和专用 sing-box。打开「设置 → 内核 → 内核状态」，选择 TUN 助手的「安装 / 修复」。系统代理和手动端口连接可以保持运行，使用 TUN 时需先断开 TUN。需要系统提供 pkexec、图形授权代理、sudo、visudo 和启用的 /etc/sudoers.d。应用通过系统授权安装到下述固定目录，写入当前 UID 专用的 `/etc/sudoers.d/singport-tun-<UID>`，仅允许执行固定的 tun-stdio 命令。重新探测会核对文件权限、版本对应的摘要和 sudo 授权。系统还需要可用的 /dev/net/tun 和 iproute2。

### 手动部署

管理员需先验证待部署 helper 的来源与签名，并校验官方 Linux sing-box 资产的 SHA-256。不要将用户数据目录的内核、符号链接或任意路径放进 sudo 策略。下列命令是管理员手动部署步骤，不在应用启动时运行：

```sh
sudo install -d -o root -g root -m 0755 /usr/local/libexec/singport
sudo install -o root -g root -m 0755 ./singport-helper /usr/local/libexec/singport/singport-helper
sudo install -o root -g root -m 0755 ./sing-box /usr/local/libexec/singport/sing-box
sudo visudo -f /etc/sudoers.d/singport-tun
```

将 `DESKTOP_USER` 替换为明确授权的本机账户。只授权这个完整命令：

```sudoers
Cmnd_Alias SINGPORT_TUN = /usr/local/libexec/singport/singport-helper tun-stdio
Defaults!SINGPORT_TUN !use_pty
DESKTOP_USER ALL=(root) NOPASSWD: SINGPORT_TUN
```

应用用 `sudo -n` 启动；无需读取或传递管理员密码。管道就是会话租约，关闭或控制进程退出会触发清理。普通退出检查接口及 IPv4/IPv6 路由表；恢复未通过时提示重试，不把它当成断开成功。若内核与 helper 均被强制终止，需按宿主机策略处理残留；应用不盲删系统路由。

在**隔离 Linux 网络命名空间**内，配置好设备、权限和已安装 helper 后，以被授权的普通用户运行：

```sh
SINGPORT_TUN_ISOLATED_TEST=1 python3 crates/helper/tests/linux_tun_smoke.py
SINGPORT_TUN_ISOLATED_TEST=1 SINGPORT_TEST_TUN_ADDRESS=192.168.77.2 cargo test -p singport-app --test native_tun --locked -- --ignored
```
