> **Source archive only.** This branch preserves the local 2.1.2 native worktree changes. See [Archive notes](Archive.md) for scope and the unchanged public base.

# Claude Guard（本机 Windows 防火墙与出口守卫）

[English](README.md) · [简体中文](README.zh-SG.md)

**2.1.0 更新**　使用 Claude Desktop 时，可以从 Guard 总览或托盘多次点击「启动 CLI」，最多同时运行 32 个独立的 Claude Code 会话。各个 CLI 终端可以单独关闭。桌面端使用应用内的「新对话」。Studio 0.8.1 中，每个 Claude 会话由 Guard 在独立的 Windows 作业中守护。实机验证了 4 个 Studio 会话同时运行、逐个关闭。升级时，等旧版 Guard 的会话结束，再从同一份新版安装启动这些会话。

**2.0.17 更新**　Guard 可以同时核验几个 Claude 程序的数字签名，也可以按批查找已保存的防火墙规则。每次启动仍会在检查公网出口前后，各核对一次当前生效的防火墙规则和适用范围。Studio 换同事时，旧 Guard 收到停止请求就可以中断正在等待的后台读取，关闭旧会话。Windows 确认旧会话退出后才会启动下一位。

**2.0.15 更新**　点击启动 Claude Desktop 后，Guard 会留在屏幕上显示启动状态。开启自动收起时，它会在确认开始监控后再缩进托盘。如果出口检查网站有多个服务器地址，连接暂时失败后，Guard 可以通过已核验的 VPN 重试该网站的另一个地址。每次都按原来的规则检查网站看到的出口 IP。日志会记录每次尝试的结果，Guard 也会核实自己启动的桌面子进程是否已退出。

**2.0.14 更新**　修复 Claude Desktop 启动时拉起 Cowork 系统服务而导致的误拦截。Guard 会重新核对该服务，并在总览中显示进程核验失败的原因。

**2.0.13 更新**　接入 Studio 的会话关停。VPN 断开或 Studio 取消任务时，守卫按 Windows 记录核实 Claude Code 和受管子进程是否退出，再把关停结果交给 Studio。

**2.0.12 更新**　修复 Claude Desktop 误熔断。守卫按进程号和创建时间复查，跳过已确认退出的原进程。仍在运行且无法核实的进程会继续触发保护。

**2.0.11 更新**　VPN 断开后，守卫会关闭本次 Claude Code 会话启动的整棵进程树，包括多层 PowerShell 工具进程。只有 Windows 核实这些进程全部退出，才会显示“已确认关闭”。

2.0.10 候选版在公开发布前暂停。两次 Windows CI 检查发现，断线测试有时会在辅助程序写完输出前触发断线。2.0.11 修正了这个测试顺序，也包含在未登录的 Windows 测试环境中验证过的进程树关闭修复。

**2.0.9 更新**　在只安装原生 Claude Code 的电脑上，总览会识别通过签名核验的命令行程序。刷新页面或切换语言会保留上次检查时间。检查失败时，总览会同时显示本次检查完成时间和上次就绪时间。出口探测失败后也可以在总览重试。遇到 Windows 未显示隧道网卡优先级的情况，守卫会向 Windows 网络接口核对实际数值。

如果受保护的进程正在退出，Windows 有时会拒绝停止请求。守卫会再等最多两秒，让 Windows 确认同一个进程已经退出。如果进程仍在运行，守卫会报告关闭尚未确认。

**2.0.8 更新**　支持识别官网 MSIX 的签名 Cowork 后台服务。客户端退出后，后台服务仍纳入防火墙覆盖，也允许继续配置规则。本版包含 D 盘等非系统应用卷支持、固定网卡的出口探测、八个出口地区的会话时区匹配，以及路由与出口验证时间。完整对照与验证边界见[改进说明](https://github.com/jamesmendax/claude-guard/blob/27e1510418540a28bda096999ee66228f0c59504/docs/windows-local-improvements.md)。

**Claude Guard Native** 是一个开源、零外部 SDK 依赖的 Windows x64 本机守卫工具，面向 **Claude Desktop** 与原生 **Claude Code CLI**。它校验 Windows 公网 IPv4 路由是否统一落在已识别的全隧道 VPN / TUN 网卡上，通过 Windows Defender 防火墙为已识别的 Anthropic 签名程序及核验通过的应用包阻断非 VPN 网卡出站与 IPv6，在会话期间通过 Windows IP Helper 事件监听网络变化，并支持可选的只读 IPv4 TLS 公网出口核验、MCP 保护型桌面卫生清理以及可逆的时区、区域/输入法和加密 DNS（DoH）控制。

> **重要边界声明**：本工具仅负责 Windows 本机的路由校验、防火墙阻断与系统设置核验，**不能改变** Anthropic 的[支持地区政策](https://www.anthropic.com/legal/supported-regions)，也**不保证**账号不会被限制或封禁。使用前请先阅读[已知边界与限制](native/LIMITATIONS.md)。

<p align="center">
  
</p>

## 重大版本发布：Native Guard 2.0.0

- **全新原生 WPF 桌面端（~313 KB 零外部依赖）**：彻底告别老旧 WinForms，基于 Windows 系统内置 `.NET Framework` 原生 WPF（`WindowChrome` + Win11 原生圆角）1:1 重构。采用无边框 4 标签统一架构（**总览守卫 / 出口策略 / 桌面卫生 / 系统与维护**）、实时 **4 节点通道电路图**（直观标出放行链路或精确断点）、集中式可维护样式表（`native/ui/Theme.xaml`），以及全新纯矢量 **精密门闸 (Aperture Gate)** 多分辨率应用图标与系统托盘三态 LED（绿就绪 / 琥珀提醒 / 红熔断）。
- **可选只读公网 IPv4 出口核验（Fail-Closed + 弱网防误杀）**：开启后在启动前与会话期间直接通过 IPv4 TLS 请求 `https://<目标域名>/cdn-cgi/trace`（默认 `claude.ai`，不经过系统代理），按用户配置的允许国家码和/或独享 VPS IPv4 白名单核验；明确返回非白名单 IP/国家时 **0 容忍立即拦截**，而偶发丢包/超时支持可配置连续重试（默认 3 次，专为 HY2/CDN 抖动优化），界面与报告默认脱敏显示（`203.0.*.*`）。
- **事件驱动 + 分层会话监控**：通过 Windows IP Helper（`NotifyRouteChange2` / `NotifyIpInterfaceChange`）在路由或网卡变化时即时唤醒核验，并在平稳周期缓存耗时的磁盘与 Store 扫描，兼顾秒级响应与极低后台占用。
- **Claude Desktop 卫生体检、MCP 强保护清理与日常静默守卫**：扫描传统版与 Microsoft Store MSIX 版 Claude Desktop 数据目录及 Windows 开机自启项（防 Bettbox TUN 未就绪时抢跑）；一键归档清理旧缓存/Cookie/会话/日志并支持一键还原，**强制跳过并保留 `claude_desktop_config.json`（MCP 配置）**；支持启动后自动最小化到托盘静默守卫、一键安全结束 Claude 进程树（`--stop-claude`）与一键创建桌面受守卫快捷方式（`--launch-desktop`）。
- **精细化代理 / WPAD 冲突诊断**：明确区分进程环境变量、Windows 手动代理、PAC 脚本、WPAD 自动检测与 WinHTTP 代理，拦截时内联给出修复指引并直达 Windows 代理设置页。
- **实时中英双语切换与完整命令行套件**：侧栏底部一键切换 `中 | EN`，内置区域/输入法工具（`--region`）、会话临时时区自动恢复、加密 DNS（DoH）、安装包 SHA-256 校验（`--verify-package`）与脱敏诊断报告导出。

👉 **[Native Guard 2.1.2 详细说明、命令行与构建指南](native/README.md)** · **[已知边界与限制](native/LIMITATIONS.md)** · **[发布页 (Releases)](https://github.com/jamesmendax/claude-guard/releases)**

### 快速构建与离线测试（Windows x64）

```powershell
.\native\Build-NativeGuard.ps1
.\native\Test-NetworkAdapters.ps1
.\native\Test-FirewallPolicy.ps1
powershell.exe -NoProfile -File .\native\Test-DesktopCodeInventory.ps1
.\native\Test-NativeGuard.ps1
.\native\Test-ExitAndMonitor.ps1
.\native\Test-GuardShutdown.ps1
.\native\Test-CliProcessTree.ps1
.\native\Test-EvidenceFreshness.ps1
```

只读检查当前宿主机状态并生成实机/虚拟机手动验收清单：

```powershell
.\native\Verify-LiveGuard.ps1
```

可选：如本机装有 Inno Setup 6，可基于 `native\.build\` 产物编译标准图形安装器：

```powershell
iscc .\native\installer\ClaudeGuardNative.iss
```

---

## 历史源码归档：Claude Guard 1.0.1–1.0.4（Bettbox / WFP 旧路线）

仓库中的 `package/`、`release/`、`runtime/`、`tests/` 与 `tools/` 目录保留了早期 **Claude Guard 1.0.4** 的原创源码与测试夹具。

- 由于 1.0.4 完整安装包曾依赖 `gruskry/claude-vpn-guard` 的 8 个历史脚本（其锁定版本未附带再分发许可证），这些脚本和完整 1.0.4 安装包未纳入公开仓库，因此**不能从本公开仓库直接构建 1.0.4 完整安装包**。
- 如需可直接从公开源码完整构建并运行的成品，请使用 [`native/`](native/) 目录下的 **Native Guard 2.1.2**。
- 第三方声明见 [NOTICE.md](https://github.com/jamesmendax/claude-guard/blob/27e1510418540a28bda096999ee66228f0c59504/NOTICE.md)，历史校验和见 [checksums/](https://github.com/jamesmendax/claude-guard/tree/27e1510418540a28bda096999ee66228f0c59504/checksums/)。

## 仓库目录结构

- `native/` — **当前活跃主线**：Native Guard 2.1.2 完整源码（含 `ui/` 原生 WPF 模块与 `assets/` 矢量图标）、覆盖防火墙、路由与桌面端 Code 子进程的离线测试、只读实机验收脚本、Inno Setup 脚本与已知边界文档。
- `.github/workflows/native-guard-ci.yml` — Windows 自动化 CI，覆盖 Windows PowerShell 5.1 与 PowerShell 7 构建和全部离线测试。
- `package/`、`release/`、`runtime/`、`tests/`、`tools/` — 历史 1.0.4 Bettbox/WFP 公开源码归档与测试夹具。

项目原创部分采用 [GPL-3.0](LICENSE) 开源协议，第三方组件条款见 [NOTICE.md](https://github.com/jamesmendax/claude-guard/blob/27e1510418540a28bda096999ee66228f0c59504/NOTICE.md)。
