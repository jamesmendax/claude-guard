# Claude Guard Native 2.1.2

The native dashboard lists six separate readings: Guard session, exit connectivity, exit verification, VPN/TUN, Windows proxy and firewall. A successful probe or a green launch-ready result is not an active Guard session. The top bar switches between the four native pages. The refresh task indicator is next to the overview preferences.

One guarded Claude Desktop instance can run alongside up to 32 Claude Code sessions started from the Overview, tray, `--cli`, or Studio. Each CLI has its own terminal streams, working directory and Windows job. Close a terminal or stop its Studio run independently. In Desktop, use the application's New chat action for additional conversations. Reopening a verified Desktop from Guard brings its existing window forward. Guard verifies the shared network and time-zone policy for each launch.

Start concurrent sessions from the same Guard installation. When upgrading, finish sessions from the earlier installation before starting the first session in the new version.

Guard reports enabled Claude Desktop startup entries separately from its own tray and prewarm entries. An upgrade moves an existing, enabled Guard tray registration to the new installed version. People who have not enabled the tray keep their existing preference.

During each application scan, Guard can run the Windows signature checks for independent executables at the same time. It verifies the file identity, revision and required publisher before using a result. For recorded rule generations, it requests matching active rules together and checks the exact names, enforcement and associated filters in both admission passes. When Studio requests a stop, the monitor can interrupt its wait for the background reader. During a local read it checks for the request between filter queries. The owning Guard verifies that the old job has exited before Studio launches its replacement.

The installed Guard prepares the Windows firewall reader at sign-in. Opening Guard or Studio 0.7.1 also starts it. Claude Desktop, standalone guarded Claude Code (`--cli`), and Studio's managed Claude Code sessions share this ordinary-user helper. Each verification reads the current firewall profiles, effective rules and associated filters for the requested applications and interfaces. Guard falls back to its original local verification when the helper is busy, unavailable, or cannot certify a request. Each launch still verifies the VPN route, application identities and public exit, and owns its own supervised process group.

Run the installed console with `--prewarm` to start the helper or `--prewarm-status` to check whether it is ready (exit code `0`). `--stop-prewarm` retires the helper for the current Windows user and session. Portable copies run local checks. A ready helper indicates that the check tools are loaded. The Guard window displays the result of verifying an actual session.

When you launch Claude Desktop from the window or the tray, Guard shows its startup status until it confirms monitoring. The automatic tray setting takes effect after that confirmation.

When Windows is refreshing Guard's firewall rules, a Desktop launch waits for the refresh to release its lock and then runs its protection checks. If it cannot reserve a session, the Overview identifies the busy session and marks checks that have not run as unchecked.

Opening Guard settings during a Desktop session started by the console checks which Guard owns the running processes. Once it verifies that ownership, the settings window checks the VPN, firewall and exit independently and displays the existing session. A failed check remains visible.

If all secure connection attempts time out, Guard reports that the public exit could not be verified and shows whether Windows confirmed shutdown. Failed checks can record per-attempt stage timings without recording IP addresses. During shutdown, a complete set of process exit notifications from Guard's Windows job can confirm an exit even when an earlier arrival notification was missing.

Version 2.0.15 retries another IPv4 address returned for the same website after a transient failure. Each attempt uses the verified VPN interface, authenticates the original hostname and checks the observed exit against the saved policy. A certificate rejection or a policy mismatch ends the check immediately.

Guard can supervise a Desktop session alongside a separately managed Studio CLI session. Each session owns its Windows process group. If Windows requires administrator approval to read effective firewall rules, a short-lived reader verifies the requested application and interface coverage. Claude and the session monitor continue with ordinary user permissions.

Version 2.0.14 verifies the current signed Cowork background service registration if Desktop activation starts the service after the original process inventory. The Overview identifies process verification failures and unconfirmed shutdown.

Version 2.0.13 adds per-run cancellation and a structured completion result for Studio. Guard uses the same Windows job verification for a Studio stop as it does for a protection-triggered stop.

Version 2.0.12 verifies Desktop process snapshots by process ID and creation time when discovering, tracking, or manually stopping a client. It ignores a confirmed exit and an unrelated replacement for a stale record. A live process that cannot be verified still raises a protection failure and is reported as a process identity failure.

Version 2.0.11 contains each guarded Claude Code session in a Windows job before the CLI starts. On VPN loss, Guard terminates the job and verifies that its processes have exited, including tools left running after their parent exits. If Windows cannot confirm the full shutdown, Guard reports it as unconfirmed.

Version 2.0.10 was held before public release after two Windows CI runs exposed a timing issue in the disconnect test. Version 2.0.11 corrects the test ordering and includes the process-tree fix verified in signed-out Windows trials.

Version 2.0.9 fixes Windows Overview, route verification and shutdown confirmation issues.

- On a CLI-only installation the Overview selects the verified native Claude Code executable. Returning from setup, rechecking or stopping a session preserves the client selection. Guard continues to verify the route and effective firewall rules before allowing a launch.
- The completed check time survives changes to the language, settings and session display. After a failed check the Overview shows both the attempt time and the last ready time. After an exit probe failure the Overview offers a retry.

When Windows 10 omits a connected adapter metric, Guard reads its numeric IPv4 metric from Windows IP Helper. The adapter GUID and current index must both match. Equal costs and unverifiable route preferences still block guarded use.

If Windows returns access denied while stopping an identified process, Guard waits up to two seconds for the original process handle to signal exit. A confirmed exit lets the descendant scan proceed. A live process still produces the original Windows error.

Version 2.0.8 improved Windows package recognition and local exit checks.

- **Official Claude Desktop MSIX:** recognizes the Anthropic website package after verifying the Windows registration, manifest, and Authenticode publisher of its registered launcher. For a package on another Windows app volume, Guard includes both the registered and physical executable paths in its firewall inventory.
- **Cowork service during setup:** the verified website MSIX service can stay running in Windows Session 0 while Guard configures its firewall rules. Close the interactive Claude clients before setup. The service executable stays in the firewall inventory.
- **Safe manual probes:** the Exit Policy page and `--check-exit` verify the full-tunnel route locally before resolving/contacting the probe host. An unavailable tunnel returns `FailureStage=Route`, `Attempts=0` and no observed exit. Guarded session probes also reverify the route. HTTPS probe sockets pin both the verified Windows interface identity and source IPv4; a missing/changed interface fails instead of falling back to an unbound connection.
- **Additional exit time zones:** verified JP, SG, KR, TW, HK, GB, DE and FR exits can match an installed Windows time zone. Multi-zone countries such as US, CA and AU remain unsupported; a country code alone cannot select their time zone. Matching does not grant an exit permission: the existing country/IP policy still applies. Session restore behavior is unchanged.
- **Actual evidence times:** the Overview retains the status check time across redraws. Diagnostic exports distinguish report creation, status check and the last actual exit probe; absent/invalid times remain `Unknown`. Reused exit evidence retains its original time.

See [the source comparison and validation scope](../docs/windows-local-improvements.md).

This folder contains the complete source for Windows x64 **Native Guard 2.1.2**. The build uses tools included with Windows to produce the WPF app (`ClaudeGuardNative-2.1.2-x64.exe`) and the console app (`ClaudeGuardNativeConsole-2.1.2-x64.exe`).

> Read [LIMITATIONS.md](LIMITATIONS.md) for scope boundaries, policy caveats, and the distinction between offline-verified checks and live-environment verification.

Guard follows a verified Store or official website MSIX installation and a Desktop Code folder moved through a local Windows directory junction. Guard verifies the worker's publisher and records firewall rules for its actual path as well as its original path. Moving conversations, changing projects, or setting `CLAUDE_CONFIG_DIR` does not change these program identities.

A new guarded Desktop or CLI launch requires a saved, enabled Exit Policy and a verified exit in JP, SG, KR, TW, HK, GB, DE or FR with the corresponding Windows time zone installed. Guard also checks the configured Windows display language and default country or region. Launch is blocked if either setting cannot be verified, if the display language is Simplified Chinese (mainland China), or if the default region is mainland China.

The Overview shows the current and required time zones and can open Windows Date & time settings. By default, a mismatch blocks launch. Under System, **Auto-match exit** can temporarily set the verified exit's time zone when the first guarded session starts. Concurrent sessions share that time zone. Guard restores the previous setting after it confirms that the last guarded job has exited and preserves later manual changes. If a job's exit remains unconfirmed, recovery waits for a fresh Windows boot and a subsequent guarded launch.

The local event log records the final failure stage, the number of attempts, and a short result for each attempt. For example, `exitHistory=TCP.Timeout,TLS.Reset,Policy.Verified` means the third attempt obtained an allowed exit after two transport failures. The history contains no addresses or raw exception messages. Process verification failures record `failureStage=ProcessIdentity`. The `shutdown` field records `Confirmed`, `Unconfirmed`, or `NotAttempted`.

The Overview offers **Re-check** after a probe failure and opens the configured exit policy after an allowlist mismatch. For release acceptance, run `New-ReleaseSignoff.ps1` with the candidate version, report path, and observed results. The report records the Git commit, package checksums, offline and live results, and the release decision.

With background refresh enabled, Guard can add and verify the missing rules while a client is open. The Guard window can take over an already running, verified session after the saved VPN, firewall coverage, and any enabled exit policy pass. The overview reports when monitoring has actually started. A session awaiting verification keeps its own processes and Windows time zone.

Version 2.0.3 adds firewall coverage for the Anthropic-signed Code worker installed by the Microsoft Store edition of Claude Desktop. Refresh the firewall rules after Desktop downloads a worker to a new path.

Version 2.0.2 keeps guarded sessions running across adapter changes when the saved VPN and firewall coverage still pass verification.

Version 2.0.1 prevents tray exit from interrupting an active guard, preserves newer files during restore, makes partial quarantine backups recoverable, adds saved-VPN firewall repair, and includes the Wi-Fi switch test.

## What's new in 2.0.0

- **Complete Native WPF UI & Custom Identity**: Replaces the legacy WinForms interface with a modular, zero-SDK Windows inbox WPF shell (`ui/Theme.xaml`, `ui/GuardMainWindow.cs`, `ui/OverviewPage.cs`, `ui/ExitPolicyPage.cs`, `ui/DesktopHygienePage.cs`, `ui/SystemMaintenancePage.cs`) featuring a custom frameless rounded window, a live **4-node Conduit Schematic**, live `中 | EN` language switching, and the multi-resolution **Aperture Gate** `.ico` + 3-state tray LED (`assets/ClaudeGuard.ico`, `ui/AppIcons.cs`).
- **Granular proxy / WPAD diagnostics**: Identifies the exact proxy source blocking launch (`EnvVar`, `ManualProxy`, `AutoConfig`, `AutoDetect` WPAD, or `WinHttp`) and displays an inline recovery card with a one-click **Open Windows proxy settings** button.
- **Optional fail-closed IPv4 TLS exit verification (with weak-network jitter tolerance)**: Direct IPv4 TLS `/cdn-cgi/trace` check (default host `claude.ai`, bypassing system proxies) against user-configured allowed country codes and/or IPv4 allowlists, before launch and during guarded sessions. Explicit IP/country mismatch blocks immediately (0 retries), while transient timeouts/packet loss (e.g., HY2/CDN jitter) support configurable retry tolerance (default 3 attempts). IPv4 addresses are masked (`203.0.*.*`) by default in the UI and diagnostic reports.
- **Event-driven + tiered session monitoring**: Registers Windows IP Helper notifications (`NotifyRouteChange2` / `NotifyIpInterfaceChange`) to wake verification immediately on route or interface changes while caching expensive disk/Store inventory scans across quiet ticks.
- **Claude Desktop hygiene, MCP-safe quarantine & daily guardian UX**: Scans Classic and Microsoft Store MSIX Claude Desktop data directories and Windows auto-start entries (`HKCU\...\Run` and Store `StartupTask`), quarantines cache/cookies/session/logs to a 1-click restorable backup while strictly protecting `claude_desktop_config.json` (MCP config), adds auto-minimize-to-tray guarding with balloon alerts, one-click safe Claude process-tree stop (`--stop-claude`), and guarded Desktop shortcut creation (`--launch-desktop`).
- **Live acceptance helper & optional Inno Setup script**: Adds `Verify-LiveGuard.ps1` (read-only host diagnostics + manual live-test checklist) and `installer/ClaudeGuardNative.iss`.

## Native desktop interface

Press Ctrl+1 through Ctrl+4 to open a page. Ctrl+Tab and Ctrl+Shift+Tab cycle through the pages. Changing the Guard language keeps the current check, draft exit policy and IPv4 visibility choice. Expand the check details to see the diagnostic message with addresses masked by default.

The overview separates a verified route, a reachable exit, a matching exit policy, permission to start a client and monitoring of an existing session. A verified Desktop owner enables **Show Claude Desktop**. A request to launch a new client still goes through Guard's checks.

If the active VPN adapter ID differs from the saved one, Guard requests confirmation when configuration is permitted. A matching name is insufficient. A newly discovered program on the saved VPN uses the normal repair and verification flow. After a confirmed shutdown and successful coverage repair, Guard checks status again. Starting a new session requires a fresh request.

Windows can use `zh-CN` resources for the `zh-Hans-SG` preference. Guard checks the configured display language, preference order, installed resources, Windows fallback mapping, pending changes and home region. The overview keeps the display and resource names visible when this combination is accepted.

| Tab | Capabilities |
| --- | --- |
| **Overview (`守卫概览`)** | See session protection, exit connectivity, exit verification, VPN/TUN, proxy and firewall results. Review a failure, check again, configure the firewall, show a verified Desktop window, launch a client or stop Claude. |
| **Exit Policy (`出口策略`)** | Enable/disable fail-closed IPv4 TLS exit checks (`claude.ai`, ISO country allowlist, dedicated VPS IPv4 allowlist with automatic masking, recheck interval, weak-network retry tolerance) plus live **Probe now** & **Add current IPv4**. |
| **Desktop Cleanup (`桌面端清理`)** | Scan Classic and Store installations, check Desktop startup separately from Guard tray startup, archive cache, cookies and logs, or restore a selected backup after confirmation. The MCP file `claude_desktop_config.json` stays in place. |
| **System (`系统与维护`)** | Apply/refresh or remove Windows Firewall rules, create a guarded Desktop shortcut (`--launch-desktop`), install/disable the 5-minute background refresh task, configure optional temporary session time zone, open Windows Region/Input (`--region`) and Encrypted DNS (DoH) tools, verify SHA-256 checksums, open logs, export masked diagnostics, or uninstall. |

The standalone region and input window also launches directly with `ClaudeGuardNative-2.1.2-x64.exe --region`, and guarded Desktop auto-launch works via `ClaudeGuardNative-2.1.2-x64.exe --launch-desktop`.

## Portable and console use

Keep the two executables and `SHA256SUMS.txt` together in the download folder or `native/.build/`. Double-click `ClaudeGuardNative-2.1.2-x64.exe` for the main window, or use the console:

```powershell
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --verify-package
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --status
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --status --cli
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --check-exit
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --check-exit --host claude.ai --allow-country US,JP
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --desktop
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --cli
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --cli --time-zone "Tokyo Standard Time" -- --help
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --stop-claude
```

A guarded Desktop or native CLI launch can request administrator approval to repair incomplete firewall coverage for the saved VPN. Guard checks the rules, the enabled Exit Policy and the Windows settings described above before opening Claude. Use `--time-zone Auto` to select the temporary automatic match from the console.

For standalone Claude Code, put the directory of an Anthropic-signed native `claude.exe` on the Windows user's `PATH` and refresh Guard's firewall rules. The installed console's `--refresh` operation keeps the configured VPN and verifies that the rules cover the selected executable. Launch CLI through Guard for session monitoring.

### Studio integration

Studio starts the console with `--cli -- <Claude arguments>` and sets `CLAUDE_GUARD_STUDIO_RUN_DIR` to a new directory directly under the Windows temporary directory. The directory name begins with `studio-claude-guard-`. Guard removes the variable before launching Claude. Claude's standard streams remain available to Studio.

Studio can create an empty `stop.request` in that directory to stop this run. After Guard exits, Studio reads `outcome.json`. Both schemas contain `schema`, `ok`, `shutdown`, and `exitCode`.

- **Schema 1** carries the normal run and shutdown results. Natural CLI completion returns Claude's exit code with `NotAttempted`. A successful Studio stop returns `130` with `Confirmed` after Windows verifies that the job has exited, or `130` with `NotAttempted` if the stop arrived before the CLI started.
- **Schema 2** carries a failed launch with `ok: false`, `shutdown: "NotAttempted"`, and a `reason` of `capacity`, `policy`, `ownership`, or `unavailable`.

An `Unconfirmed` or missing receipt leaves shutdown unverified.

## Optional installation and upkeep

Run from an elevated Windows Terminal under the Windows account that uses Claude (or trigger directly from the GUI **System** tab):

```powershell
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --install
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --install --enable-refresh
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --disable-refresh
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --remove-rules
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --uninstall
.\ClaudeGuardNativeConsole-2.1.2-x64.exe --uninstall --remove-rules
```

Installed files live in `%ProgramFiles%\Claude Guard Native\2.1.2` with administrator-only write ACLs.

## Build and verification

On Windows x64 with Windows PowerShell 5.1 or PowerShell 7:

```powershell
.\native\Build-NativeGuard.ps1
.\native\Test-NetworkAdapters.ps1
.\native\Test-FirewallPolicy.ps1
powershell.exe -NoProfile -File .\native\Test-DesktopCodeInventory.ps1
.\native\Test-NativeGuard.ps1
.\native\Test-PreparedAdmission.ps1
.\native\Test-PreparedFirewallReader.ps1 -GuardPath .\native\.build\ClaudeGuardNativeConsole-2.1.2-x64.exe
.\native\Test-ExitAndMonitor.ps1
.\native\Test-GuardShutdown.ps1
.\native\Test-CliProcessTree.ps1
.\native\Test-EvidenceFreshness.ps1
```

### Isolated interface checks

Use a fresh Windows PowerShell 5.1 STA process for the interface tests. Point the scripts at the same build folder. Set the process temporary directories to the test workspace before building. The interface fixture loads the GUI assembly without invoking its entry point. It supplies simulated results and in-memory settings, and renders the four WPF pages and both native dialog interiors in English and Chinese. Omit `-ScreenshotDirectory` for assertions only.

```powershell
$build = (Resolve-Path .\native\.build).Path
$console = Join-Path $build 'ClaudeGuardNativeConsole-2.1.2-x64.exe'
powershell.exe -NoProfile -NonInteractive -STA -File .\native\Test-SwissFrontend.ps1 -BuildDirectory $build -ScreenshotDirectory (Join-Path $build 'Screenshots')
powershell.exe -NoProfile -NonInteractive -STA -File .\native\Test-ExitAndMonitor.ps1 -ConsoleExe $console -Isolated
powershell.exe -NoProfile -NonInteractive -STA -File .\native\Test-LaunchWindow.ps1
```

Isolated mode omits binding to a host IPv4 interface and creating Windows shortcuts. The offscreen checks do not validate real launches, input focus in a displayed window, system tray behavior on a desktop, or live network and Windows changes.

For live host read-only diagnostics and the manual live-acceptance checklist:

```powershell
.\native\Verify-LiveGuard.ps1
.\native\Verify-LiveGuard.ps1 -CheckExit -ReportPath .\live-check.txt
```

### Live Wi-Fi switching test

With Native Guard configured and its saved VPN connected, use an alternate Wi-Fi profile already saved in Windows. Run the preview first, then run the test when a brief interruption is acceptable.

```powershell
.\native\Test-WifiSwitch.ps1 -AlternateProfile 'Phone Hotspot' -WhatIf
.\native\Test-WifiSwitch.ps1 -AlternateProfile 'Phone Hotspot'
```

Use `-AlternateSsid` if the broadcast network name differs from the saved profile name, or `-InterfaceAlias` if more than one Wi-Fi adapter is active. The test switches networks and attempts to reconnect to the original profile even if a check fails. On both networks it checks IPv4 and the default gateway, requests HTTPS through the saved VPN, and reads back the effective firewall rules. The address and gateway together must differ between the two networks. The VPN and Bettbox stay running throughout.

The built executables are unsigned. Source is licensed under [GPL-3.0](../LICENSE).
