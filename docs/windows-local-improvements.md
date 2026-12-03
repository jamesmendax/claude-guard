# Claude Guard 2.0.8：Windows 本地能力对照与改进

## 固定范围

继续使用 Windows 本机、原生 WPF、Windows 自带 .NET Framework 和系统防火墙。保留 Desktop / 原生 CLI 覆盖、全隧道严格校验、Anthropic 签名校验、MCP 配置保护、可恢复隔离清理、事件驱动守卫和弱网重试。没有加入云端服务、账号托管或新的 SDK。

## 对照来源

- 我们的基线：`jamesmendax/claude-guard`，`c92852a7c08dce2922fc55d6cc66c3bb7dce113c`。
- 截图项目：原地址 `zxl3305479573-max/claude-damn` 已跳转至 [snowpear-lab/claude-damn](https://github.com/snowpear-lab/claude-damn)，本次固定源码 `a46920625d734e5980eaaa5049ce772751fae7e1`。
- 参考文件：`NativeNetworkEvidence.cs`、`NetworkProbe.Evidence.cs`、`EvidenceFreshness.cs` 中的实际路径和证据处理；不以 README 的项目数或“防封”宣传代替验证。
- 该参考快照没有项目级 LICENSE；`THIRD_PARTY_NOTICES.md` 中 MIT 声明只覆盖指定第三方组件。本次依据功能思路独立实现，没有复制对方源码或引入对方二进制。
- Windows socket 网卡绑定依据 [Microsoft IPPROTO_IP socket options](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options)；`IP_UNICAST_IF` 使用网络字节序接口索引。时区 ID 对照 [Unicode CLDR windowsZones.xml](https://github.com/unicode-org/cldr/blob/main/common/supplemental/windowsZones.xml)，并在运行时检查本机是否安装。

## 取舍与实现

| 能力 | 我们现有的优势或边界 | 2.0.8 处理 |
| --- | --- | --- |
| 本地架构 | 系统自带工具可构建，不需要 .NET 8 / WebView2 SDK | 保留 |
| 路由与防火墙 | 枚举公网 IPv4 路由区间，可发现更具体的物理旁路；非 VPN 接口和全 IPv6 有应用级阻断 | 保留既有严格策略，不为兼容旁路而放宽 |
| 探测自身的网络路径 | 守卫已有源 IPv4 绑定；界面及独立 CLI 原来没有同样的入口门禁 | 统一手动入口，外部探测前先验证本机全隧道路由；套接字校验源地址、接口索引和 GUID，再设置出站接口并绑定地址 |
| 异常失败 | 已有失败阻断、进程身份校验与退出确认；不保证所有进程都能结束 | 继续保留；手动探测无隧道时明确返回零尝试和 Route 失败 |
| 地区匹配 | 原来仅 JP；临时时区有恢复日志并保护用户后续修改 | 增加 SG、KR、TW、HK、GB、DE、FR；US/CA/AU 等多时区国家保持未知，不猜测 |
| 检测证据时间 | 旧界面会因重绘更新“上次校验”；导出只有报告生成时间 | 传递真实检查与出口探测时间；重绘不刷新证据，旧出口结果保留原时间，缺失显示 Unknown |
| Desktop / CLI 和 MCP | 识别签名 Desktop、MSIX 和 Code worker；清理保护 MCP | 保留并运行原有回归 |
| 官网 MSIX | 旧版把官网直装的签名类别当作异常，导致桌面端和同机 CLI 都无法完成识别 | 核验官网包的注册族、发布者、清单和桌面程序签名，覆盖 Windows 应用卷中注册路径及实际程序路径 |
| Cowork 后台服务 | 官网版的受信服务曾被识别为正在使用的客户端，阻止首次配置 | 核对 Windows 服务注册、运行进程和已覆盖的程序路径；在退出客户端后允许配置，并继续覆盖该服务 |
| STUN / WebRTC、ASN、信誉、出口漂移历史 | 对照项目拥有额外诊断面板；本次没有实现同等诊断矩阵 | 未声称补齐；现有应用级 UDP 路径约束也不等于做过 WebRTC 实测 |
| 多账号、加密账号快照、OTA、WFP 内核锁 | 属于独立产品与维护能力 | 不在这次兼容增强中替换我们的架构；不把防火墙规则宣称为 WFP 严格模式 |

## 验证边界

离线回归覆盖路由、防火墙、Desktop Code 清单、守卫启动与异常、出口白名单与重试、恢复清理、时间证据和实际 Windows 套接字接口设置。套接字接口设置测试只绑定本地源地址，不发起外部连接。

Windows 实机安装验证覆盖官网签名 MSIX 的注册入口、应用卷上的实际程序路径，以及同机原生 CLI 的发现。真实断隧道抓包、Claude 消息发送、Store 原地升级和会话时区恢复仍待专项实机验证。

接口绑定覆盖 Guard 的 HTTPS 探测套接字。Windows DNS 解析和证书吊销检查由系统处理。

## 构建与验证

运行 `native/Build-NativeGuard.ps1`，再运行 `Test-NetworkAdapters.ps1`、`Test-FirewallPolicy.ps1`、`Test-DesktopCodeInventory.ps1`、`Test-NativeGuard.ps1`、`Test-ExitAndMonitor.ps1`、`Test-GuardShutdown.ps1` 和 `Test-EvidenceFreshness.ps1`。CI 已加入时间证据测试。

便携使用须将两个 2.0.8 EXE 与 `SHA256SUMS.txt` 放在同一目录。源码和测试可从本仓库直接构建。
