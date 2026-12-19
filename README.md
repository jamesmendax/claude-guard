> **Source archive only.** This branch preserves the local 2.1.2 native worktree changes. See [Archive notes](Archive.md) for scope and the unchanged public base.

# Claude Guard

**Version 2.1.2** requests the installed firewall refresh as soon as it finds newly verified Claude executables. Refresh retains blocks for recorded executables that are still installed, even when its PATH differs from the launcher. Guard checks the new blocks and exit again before admitting a launch. The Overview preserves the verified VPN status on firewall errors.

**Version 2.1.1** keeps workspace selection working after Claude Desktop replaces its bundled Claude Code. Guard still verifies the firewall blocks for each active interface and for IPv6.

**Version 2.1.0** lets you open several guarded Claude Code terminals while using Claude Desktop. Start another CLI from the Overview or tray. Use New chat inside Desktop to open another conversation. With Studio 0.8.1, Guard runs each Claude conversation in its own Windows job. A live test verified four Studio conversations running concurrently and closing independently.

**Version 2.0.17** overlaps independent Windows signature checks and looks up recorded firewall rules by generation. Each guarded launch still verifies the current rules, VPN route, and public exit. A Studio handoff can interrupt the old session's pending firewall read and start closing its Windows job immediately.

**Version 2.0.15** keeps the Guard window visible while Claude Desktop starts. If you enable automatic minimization, Guard moves to the tray after it confirms monitoring. After a temporary connection failure, Guard can try another server address for the same exit-check website through the verified VPN. Every response must still satisfy the saved exit policy. Diagnostic events record the outcome of each attempt. Guard also verifies shutdown of CLI children owned by its Desktop session.

**Version 2.0.14** fixes a Claude Desktop launch failure when Windows starts the signed Cowork background service during activation. Guard rechecks the service identity and identifies process verification failures in the Overview.

**Version 2.0.13** lets Studio request a stop for its own guarded Claude Code run and receive a structured result. Studio can verify when the guarded process tree has stopped and continue reading Claude's output from the usual stream.

**Version 2.0.12** fixes an unwanted Claude Desktop shutdown when a process exits between discovery and verification. Guard identifies the original process by its Windows creation time, skips confirmed exits, and still trips if it cannot verify a live process.

**Version 2.0.11** closes the entire guarded Claude Code process tree on VPN loss, including nested PowerShell tools. Guard reports a confirmed shutdown only after Windows verifies that the tracked processes have exited.

Version 2.0.10 was held before public release after two Windows CI runs exposed a timing issue in the disconnect test. Version 2.0.11 corrects the test ordering and includes the process-tree fix verified in signed-out Windows trials.

**Version 2.0.9** updates the Windows Overview. It selects the verified native Claude Code CLI on computers without Desktop. Refreshing the screen or switching languages preserves the check time. A failed check shows its completion time and the last ready time. The Overview also offers a retry for an exit probe failure. When Windows omits a tunnel metric, Guard checks the numeric route preference reported by Windows IP Helper.

If Windows denies a stop request while a guarded process is exiting, Guard waits up to two seconds for Windows to confirm that the same process exited. A process that is still running leaves shutdown unconfirmed.

**Version 2.0.8** added support for the official MSIX's verified Cowork background service during firewall setup. The service stays covered by the app's firewall rules. That version added support for official MSIX installs on other Windows drives, interface-bound exit probes, eight exit time zones, and timestamps for route and exit checks. See [comparison and validation scope](https://github.com/jamesmendax/claude-guard/blob/27e1510418540a28bda096999ee66228f0c59504/docs/windows-local-improvements.md).

[English](README.md) · [简体中文](README.zh-SG.md)

**Claude Guard Native** is an open-source, zero-external-SDK Windows x64 launch guard for **Claude Desktop** and native **Claude Code CLI**. It verifies that Windows routes public IPv4 traffic through a single recognized full-tunnel VPN/TUN adapter, enforces scoped Windows Defender Firewall outbound blocks on non-VPN interfaces and IPv6 for discovered Anthropic-signed binaries and verified packages, monitors sessions via Windows IP Helper change notifications, and provides optional fail-closed IPv4 TLS exit verification, MCP-safe Claude Desktop hygiene, and reversible Windows locale/timezone/DoH controls.

> **Important scope note**: Claude Guard is a local Windows routing, firewall, and settings hygiene tool. It does **not** change Anthropic's [Supported Regions policy](https://www.anthropic.com/legal/supported-regions) and does **not** guarantee against account restrictions. Read [Known Limitations](native/LIMITATIONS.md) before use.

<p align="center">
  
</p>

## Major Release: Native Guard 2.0.0

- **Redesigned Native WPF Desktop UI (~313 KB, Zero External SDK)**: Built directly with Windows inbox `.NET Framework` WPF (`PresentationFramework.dll` + `WindowChrome`), featuring a custom frameless rounded window, a slim 4-tab navigation rail (**Overview / Exit Policy / Desktop Hygiene / System**), a live **4-node Conduit Schematic** that pinpoints exact route or proxy breaks, modular XAML styling (`native/ui/Theme.xaml`), and a custom multi-resolution **Aperture Gate** `.ico` + 3-state system tray LED (Ready / Warning / Blocked).
- **Optional Fail-Closed Public Exit Verification (with Weak-Network Jitter Tolerance)**: Directly probes `https://<host>/cdn-cgi/trace` (default `claude.ai`) over IPv4 TLS (bypassing system proxies) against user-configured allowed ISO country codes and/or dedicated VPS IPv4 allowlists, before launch and during sessions. Explicit IP/country mismatch blocks immediately (0 retries), while transient packet loss/timeouts (e.g., HY2/CDN jitter) support configurable retry tolerance (default 3 attempts). IPv4 addresses are masked (`203.0.*.*`) by default.
- **Event-Driven + Tiered Session Monitor**: Registers Windows IP Helper notifications (`NotifyRouteChange2` / `NotifyIpInterfaceChange`) to wake verification immediately on route or interface changes while caching expensive disk/Store inventory scans across quiet ticks.
- **Claude Desktop Hygiene, MCP-Safe Quarantine & Daily Guardian UX**: Audits Classic and Microsoft Store MSIX Claude Desktop data directories plus Windows auto-start entries (`HKCU\...\Run` / Store `StartupTask`), archives old cache/cookies/session/logs to a 1-click restorable backup while **strictly protecting `claude_desktop_config.json` (MCP config)**, and supports auto-minimize-to-tray guarding with balloon alerts, safe Claude process-tree stop (`--stop-claude`), and guarded Desktop shortcut creation (`--launch-desktop`).
- **Granular Proxy / WPAD Diagnostics**: Distinguishes process proxy environment variables, Windows manual proxy, PAC scripts, Windows WPAD (`Automatically detect settings`), and WinHTTP proxy, with an inline repair prompt and one-click link to Windows Proxy Settings.
- **Bilingual UI (English / 简体中文) & Full Console Companion**: Live segmented `中 | EN` language switcher, Windows region/input tool (`--region`), session time-zone rollback, encrypted DNS (DoH) controls, SHA-256 package verification (`--verify-package`), and masked diagnostic report export.

👉 **[Native Guard 2.1.2 documentation, CLI reference, build & verification steps](native/README.md)** · **[Known limitations](native/LIMITATIONS.md)** · **[Releases](https://github.com/jamesmendax/claude-guard/releases)**

Native Guard 2.1.2 records where exit verification failed and whether Windows confirmed the guarded processes exited. Guarded startup checks the Windows system time zone against the verified exit. The current mapping covers JP, SG, KR, TW, HK, GB, DE and FR when their Windows time zones are installed.

### Quick build and offline verification (Windows x64)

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

For read-only live host diagnostics and the manual live-acceptance checklist:

```powershell
.\native\Verify-LiveGuard.ps1
```

---

## Historical Public Source Archive: Claude Guard 1.0.1–1.0.4 (Bettbox / WFP)

The directories `package/`, `release/`, `runtime/`, `tests/`, and `tools/` preserve the original public source components and test fixtures for the earlier **Claude Guard 1.0.4** Bettbox/WFP/AppContainer architecture.

- Because the complete 1.0.4 installer depended on eight inherited scripts from `gruskry/claude-vpn-guard` (whose pinned revision lacks a published redistribution license), those omitted scripts and the full 1.0.4 installer remain private. Building the full 1.0.4 installer from this public checkout is **not** supported; use **Native Guard 2.1.2** in [`native/`](native/) for a complete, self-contained public build.
- See [Third-party notices](https://github.com/jamesmendax/claude-guard/blob/27e1510418540a28bda096999ee66228f0c59504/NOTICE.md), [1.0.4 checksums](https://github.com/jamesmendax/claude-guard/blob/27e1510418540a28bda096999ee66228f0c59504/checksums/ClaudeGuardSetup-1.0.4-SHA256.txt), and [legacy test instructions](https://github.com/jamesmendax/claude-guard/blob/27e1510418540a28bda096999ee66228f0c59504/tests/README.md).

## Repository layout

- `native/` — **Active mainline**: complete source (`ui/`, `assets/`, `ExitProbe.cs`, `NetworkMonitor.cs`, `DesktopHygiene.cs`), offline tests covering the firewall, routing and Desktop Code worker inventory, live verification helper, Inno Setup script, and limitations doc for **Native Guard 2.1.2**.
- `.github/workflows/native-guard-ci.yml` — Automated Windows CI building and testing Native Guard under both Windows PowerShell 5.1 and PowerShell 7.
- `package/`, `release/`, `runtime/`, `tests/`, `tools/` — Historical 1.0.4 Bettbox/WFP public source snapshot and fixtures.

Original project components are licensed under [GPL-3.0](LICENSE). Third-party notices are documented in [NOTICE.md](https://github.com/jamesmendax/claude-guard/blob/27e1510418540a28bda096999ee66228f0c59504/NOTICE.md).
