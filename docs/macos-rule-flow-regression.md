# macOS 自定义规则实流回归

2026-12-30 至 31，Apple Silicon。当前工作区的 App 会话、SQLite、原生系统代理适配器、已安装的特权助手与 sing-box。测试使用独立临时目录和本机受控 SOCKS 节点，未替换已安装的客户端。

## 结论

系统代理和原生 TUN 各从 24/28 提升到 28/28。手动端口修复后 28/28。四处错误都发生在同一应用使用不同条件表示时。应用包兜底曾遮蔽主程序或助手路径，进程名兜底曾遮蔽指定路径，路径兜底也会遮蔽对应进程名。现在保存、读取旧记录和应用包展开后都检查应用范围重叠。完整路径仍只匹配原路径。同一匹配条件的动作冲突保留首条优先，界面按相对位置提示。停用行不参与连接。

## 取证方法

- 系统代理由 URLSession 自动继承，检查系统代理端口和接管状态。首次 19 项在原 TUN 关闭且系统代理初始禁用时执行。扩展矩阵替换原节点的本机系统代理后，测试结束恢复原值。
- TUN 使用直接 TCP 套接字、系统解析器和 HTTP Host，确认目标走 utun 路由。扩展测试期间原节点保留系统代理，裸套接字不读取该配置。首轮测试节点无法连通 1.1.1.1 的 DoH，19 个请求超时；切换隔离配置为 223.5.5.5 后重新测试。未修改用户 DNS。
- 受控节点通过物理接口请求真实站点，在响应中加入 X-Route-Test 标记。客户端要求 HTTP 200 且有 Example Domain 正文。表中直连表示未经过测试节点。通过相反的 PAC、应用兜底、不同路径或进程的对照请求排除默认直连造成的误判。
- 额外恢复检查在已恢复原 TUN 的情况下临时设置系统代理端口 19879。四个网络服务共 12 个禁用的本机回环代理地址恢复为原 10810，scutil 和 networksetup 的代理、PAC、绕过列表与基线逐字一致。只恢复未认证的禁用回环端点，不激活已停用的外部或认证代理。
- 范围为 macOS 的 HTTP/TCP 和本地 SOCKS 测试节点，未覆盖 UDP、QUIC、HTTPS 目标站和所有第三方客户端。真实网络测试使用 Rust 集成测试创建会话，Desktop 开发版另行回归 9 条界面规则。

## 逐请求结果

粗体表示修复前路由错误。SpWildP 和 SpWildD 分别使用全目标代理、直连。SpBase 是对照应用，SpMixed 包含编辑后的路径例外。

| 进程或路径 | 域名 | 预期 | 系统修复前 | TUN 修复前 | 系统修复后 | TUN 修复后 | 手动修复后 | 恢复专项 |
|---|---|---|---|---|---|---|---|---|
| Sp.app/Contents/Helpers/Child.app/Contents/MacOS/SpChild | example.org | 直连 | **代理** | **代理** | 直连 | 直连 | 直连 | 直连 |
| Sp.app/Contents/Helpers/Child.app/Contents/MacOS/SpChild | www.example.com | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 |
| Sp.app/Contents/MacOS/SpMain | example.com | 直连 | **代理** | **代理** | 直连 | 直连 | 直连 | 直连 |
| Sp.app/Contents/MacOS/SpMain | example.org | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 |
| SpBase | example.com | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 |
| SpBase | example.org | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| SpBase | www.example.com | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| SpBase | www.example.net | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| SpBase | www.example.org | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 |
| SpMixed | example.org | 代理 | **直连** | **直连** | 代理 | 代理 | 代理 | 代理 |
| SpName | example.com | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| SpName | example.net | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 |
| SpName | www.example.com | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| SpName | www.example.org | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 |
| SpOther | example.org | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 |
| SpPath | example.org | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 |
| SpReverse | example.com | 直连 | **代理** | **代理** | 直连 | 直连 | 直连 | 直连 |
| SpSuffix | www.example.org | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| SpWildD | example.com | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| SpWildD | example.net | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| SpWildD | example.org | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 |
| SpWildP | example.com | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| SpWildP | example.net | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 |
| SpWildP | example.org | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 | 代理 |
| other/SpMain | example.org | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| other/SpMixed | example.org | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| other/SpName | example.com | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |
| other/SpPath | example.org | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 | 直连 |

## 复测

在无其他接管的隔离网络上运行。需要已安装的 Singport 助手、Swift 编译器和可访问示例域名的物理网卡。按本机替换 en0 和空闲端口。测试会临时切换真实系统设置，结束后检查恢复情况。

```sh
python3 scripts/verify-macos-rule-flow.py system en0 19879
python3 scripts/verify-macos-rule-flow.py tun en0
python3 scripts/verify-macos-rule-flow.py manual en0
```
