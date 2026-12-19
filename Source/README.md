# Claude Guard Native 2.1.2.18

## Installed D drive build

Open the Guard shortcut after the verified switch and check the version in the window or tray. The installed program is D:\Program Files\Claude Guard Native\2.1.2.18\ClaudeGuardNative.exe.

This machine-specific build keeps the approved exit policy, preferences, log history and any new session journal in D:\GuardProfile\ClaudeGuardNative. The existing machine firewall policy is read-only. Startup verification and the independent monitor still require the current Windows blocks. If that policy is missing or coverage changes, stop and restore verified coverage before restarting a client.

The packaged installer also supports a read-only verification. From the normal user context run Deployment\InstallHost.exe with --verify and the SHA-256 digest pinned in Install-Guard.cmd. This mode verifies the D drive paths, permissions, build hashes, installed program versions and protected state directory. It cannot request administrator approval.

## Manual update mode

The D drive program uses the existing launch buttons and preserves the current preferences.

- The user's Claude Code preference and the environment of Guard's child processes set `DISABLE_AUTOUPDATER=1`. Explicit updates remain possible.
- This installation uses the current user's persistent Windows Desktop policy. The setting is `HKCU\SOFTWARE\Policies\Claude\disableAutoUpdates` with DWORD value `1`. Guard reads it as `managed-off` and refuses to relax it for a maintenance session. The policy applies independently of starting Guard, including after the user hive reloads. Only this policy and necessary Windows bookkeeping received a storage exception. No machine-wide update setting was changed.
- The private installer checks the permanent Desktop update policy and stops if it cannot verify the setting. It does not create or change this policy.
- The ordinary user cannot create version or revision directories in the existing Desktop Code cache during routine use. The folder rule remains between launches. A guarded session also holds the current root, version directories, revisions and executables against replacement. File contents and the chat folders are unchanged.
- The scope is the supported app updater and the observed update layout. It does not control Windows Store deployment, other accounts, or a future updater that changes the folder layout. It does not guarantee a particular server response or availability.
- All prior signature checks, network restrictions and deadlines remain. Signed updates that change the program inventory during planned maintenance may still end the maintenance session. Wait for Guard to verify the new coverage before doing work.

### Manual updates

Save work and end Claude sessions first. Keep the Guard window open for status. For Desktop, use [Manual-Desktop-Update.cmd](../Manual-Desktop-Update.cmd) from this release. Confirm only when you are ready. The helper opens a separate guarded maintenance session, requires all work sessions to be idle, and blocks joining that session. Use Help > Check for Updates and exit Desktop when finished. Keep the console open and accept the prompt to restore the policy after the session. If interrupted, use [Protect-Updates.cmd](../Protect-Updates.cmd) before resuming work.

For the independent CLI, use [Manual-CLI-Update.cmd](../Manual-CLI-Update.cmd) or the installed Guard console with `--cli -- update` from the desired local project. This is an explicit update request and keeps the Guard checks in place. Do not use an unguarded terminal to run the client.

Run the installed console with `--update-state` to inspect policy status without starting Claude. For the persistent setup expect `DesktopPolicy=managed-off`, `VersionGate=True` and `CliAutoUpdateDisabled=True`. This reports policy and file access. Recheck Guard's overview for route and firewall coverage. A normal work session should start only after those checks succeed.

The helper can stop version installation without suppressing all background download attempts. A release that requires a newer Code component may ask for a manual update. Install important security updates promptly.

## CLI permission mode

The window and tray pass `--permission-mode bypassPermissions` to Claude Code after the Guard argument separator. Most file edits and commands can run without approval. Only use this mode in workspaces you trust. At the Claude prompt, press Shift+Tab to change modes. To avoid bypass permissions entirely, start the console with `--cli --workspace "D:\Your project" -- --permission-mode auto` from an ordinary terminal.

Plain interactive console launches and direct session recovery (`--continue`, `-c`, `--resume` or `-r`, including a session name or ID) use this default. An explicit permission option wins. Other custom argument lists, redirected commands and Studio keep their caller-supplied arguments. Guard does not add a resume flag, dismiss Claude's own warnings or change Windows elevation. The Desktop client and the network admission and monitoring checks are unchanged.

## Working folders and trip history

Choose **Launch CLI** in Overview or the tray and select an existing local folder. Guard starts the picker at the last folder in this window, or at the local D drive when available. Cancel starts nothing. The console and suspended child validate the requested folder independently. A lost or changed request fails. This controls the initial working directory only. It leaves the client's configuration, sign-in and transcript locations alone.

Choose **Trip log** in Overview or **View trip log** in the tray. The newest incident appears first. A pending shutdown and its confirmation appear as one incident. The report separates an admission refusal from an interruption during use. Older records can lack a cause. Check the local timestamp and shutdown status, then refresh if the stop is still pending. Copy exports the displayed summary. The two rolling logs are local and finite. Preserve a relevant summary before rotation.

A live cutoff turns the window mark, tray icon and running taskbar button red. Background checks leave that alert visible. Use **Re-check** after the issue is resolved. A successful new manual check clears the alert without removing the record. An inactive pinned shortcut has no running window to update.

## Runtime checks

The process scanner uses its own thread and PowerShell runspace. After a complete baseline check, eligible firewall groups can use independent readers. The readers share matching complete requests only while those requests are active. Each group must still prove its own coverage. A changed application set, rule generation or network adapter contract requires fresh admission.

Each confirmed sample uses the start of the read that produced it. When the first reader cannot return a usable result, Guard starts a fresh verification of the active profiles and all seven rule associations. A successful second read uses its own start time. Waiting for a discarded request cannot make the successful read older. A retry alone never extends a deadline.

A live firewall request has a 15-second lifetime from queueing. The monitor also accounts for the earliest active or idle deadline and sets aside 19 seconds for independent verification where time remains. If an authenticated reply establishes that a rule changed, the session stops. An unavailable reply requires fresh, complete evidence. After local recovery, the worker must rebuild its full rule map before resuming partial checks.

An incomplete response cannot renew either group. A complete fallback may renew both groups. Shared in-flight queries retain their earliest start time. A stalled process scan cannot hold up a completed firewall result. The separate local deadline still applies if the process scan itself stalls.

Guard normally starts an exit check four seconds from the start of the last successful sample. Each attempt gets its own six-second budget for address resolution, connection, TLS and HTTP. Only transient failures can use another attempt. The saved maximum still applies, capped at three during a session. Two 500 ms pauses bring the nominal waiting budget for a fully timed-out sequence to 19 seconds. The third attempt no longer inherits a shorter budget.

After two transient TLS timeouts, resets or transport failures, Guard can open one more connection while the third TLS handshake is still pending. It does this only in a live session and only after two seconds of that handshake. The extra connection uses the same IPv4 destination, host, source interface and certificate checks. No extra site is contacted. A matching reply can replace a third transient TLS failure only if it finished strictly before that failure and still matches the opening IP, country and current policy. Neither a warning nor a retry renews any deadline. No extra waiting period is added. A confirmed mismatch, invalid certificate, lost binding or failed local protection still stops the session. The summary counts extra probes started, replacements accepted and denials separately.

Exit and local evidence expire separately at 30 seconds. A firewall group without an active verification also expires at 30 seconds. An active read normally has at most 45 seconds from the last accepted start. Only a direct split read with a current profile check completed before that deadline can use up to five more seconds. Its limit is the later of 45 seconds and its own start plus 30 seconds, capped at 50 seconds from the prior start. A queued request or retry alone cannot extend it. Failed checks stop protection immediately. A successful replacement must still be less than 30 seconds old. A slow complete read can keep verification in the complete mode. See the scheduling test report (private report omitted).

Before the first Desktop instruction runs, Guard checks the age of the exit, local and firewall results again. If the local or exit check started at least five seconds ago, or the oldest firewall group started at least eleven seconds ago, Guard can repeat verification once while the same process remains suspended. It checks policy, binding, application inventory, both firewall groups (or full coverage), the observed process, the pinned job, the package and the exit again. The original 6.5 second local and exit limits and 13 second firewall limit still apply. No retry is available for a denial or a second expiry. A failed start can record the failed step without recording addresses, arguments or exception messages.

The startup verification notes (private report omitted) describe the Windows job replay and its limits. The earlier scheduling report covers a different failure during a running session.

Guard requests cutoff before writing diagnostics. Operating system scheduling, suspension and shutdown can delay completion. A trip record distinguishes termination requested from termination confirmed. At the end of a live session Guard attempts to append one MonitorSummary to its existing rotating event log. It includes successful live renewals, retries that succeeded, successful exit checks taking at least three seconds, timing averages and maxima and the longest renewal gaps. No addresses, user data, commands or workspaces are included. An abrupt system shutdown can prevent the summary from being saved.

## Dashboard

The native dashboard lists six separate readings: Guard session, exit connectivity, exit verification, VPN/TUN, Windows proxy and firewall. A successful probe or a green launch-ready result is not an active Guard session. The top bar switches between the four native pages. The refresh task indicator is next to the overview preferences.

One guarded Claude Desktop instance can run alongside up to 32 Claude Code sessions started from the Overview, tray, `--cli`, or Studio. Each CLI has its own terminal streams, working directory and Windows job. Close a terminal or stop its Studio run independently. In Desktop, use the application's New chat action for additional conversations. Reopening a verified Desktop from Guard brings its existing window forward. Guard verifies the shared network and time-zone policy for each launch.

Start concurrent sessions from the same Guard installation. When upgrading, finish sessions from the earlier installation before starting the first session in the new version.

The Guard entry migration updates its own shortcuts, sign-in commands and existing maintenance action. Claude Desktop startup entries are independent.

During each application scan, Guard can run the Windows signature checks for independent executables at the same time. It verifies the file identity, revision and required publisher before using a result. For recorded rule generations, it requests matching active rules together and checks the exact names, enforcement and associated filters in both admission passes. When Studio requests a stop, the monitor can interrupt its wait for the background reader. During a local read it checks for the request between filter queries. The owning Guard verifies that the old job has exited before Studio launches its replacement.

Opening this Guard window or requesting prewarm starts the matching D drive reader. Claude Desktop, standalone guarded Claude Code (`--cli`), and Studio's managed Claude Code sessions share this ordinary-user helper. Each verification reads the current firewall profiles, effective rules and associated filters for the requested applications and interfaces. Guard falls back to its original local verification when the helper is busy, unavailable, or cannot certify a request. Each launch still verifies the VPN route, application identities and public exit, and owns its own supervised process group.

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

See the source comparison and validation scope (private report omitted).

This folder contains the complete source for Windows x64 **Native Guard 2.1.2**. The build uses tools included with Windows to produce the WPF app (`ClaudeGuardNative-2.1.2-x64.exe`) and the console app (`ClaudeGuardNativeConsole-2.1.2-x64.exe`).

> Read [LIMITATIONS.md](LIMITATIONS.md) for scope boundaries, policy caveats, and the distinction between offline-verified checks and live-environment verification.

Guard follows a verified Store or official website MSIX installation and a Desktop Code folder moved through a local Windows directory junction. Guard verifies the worker's publisher and records firewall rules for its actual path as well as its original path. Moving conversations, changing projects, or setting `CLAUDE_CONFIG_DIR` does not change these program identities.

A new guarded Desktop or CLI launch requires a saved, enabled Exit Policy and a verified exit in JP, SG, KR, TW, HK, GB, DE or FR with the corresponding Windows time zone installed. Guard also checks the configured Windows display language and default country or region. Launch is blocked if either setting cannot be verified, if the display language is Simplified Chinese (mainland China), or if the default region is mainland China.

The Overview shows the current and required time zones and can open Windows Date & time settings. By default, a mismatch blocks launch. Under System, **Auto-match exit** can temporarily set the verified exit's time zone when the first guarded session starts. Concurrent sessions share that time zone. Guard restores the previous setting after it confirms that the last guarded job has exited and preserves later manual changes. If a job's exit remains unconfirmed, recovery waits for a fresh Windows boot and a subsequent guarded launch.

The local event log records the final failure stage, the number of attempts, and a short result for each attempt. For example, `exitHistory=TCP.Timeout,TLS.Reset,Policy.Verified` means the third attempt obtained an allowed exit after two transport failures. The history contains no addresses or raw exception messages. Process verification failures record `failureStage=ProcessIdentity`. The `shutdown` field records `Confirmed`, `Unconfirmed`, or `NotAttempted`.

The Overview offers **Re-check** after a probe failure and opens the configured exit policy after an allowlist mismatch. For release acceptance, run `New-ReleaseSignoff.ps1` with the candidate version, report path, and observed results. The report records the Git commit, package checksums, offline and live results, and the release decision.

The existing Windows refresh task runs separately. Its completion is never sufficient to admit or continue a session. Guard must verify all effective blocks and the current exit again.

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

For a Singapore Chinese preference, Windows can load a compatible display resource. Guard reads the actual display language and system resources, preference order, Windows fallback mapping, pending changes and home region. It checks the observed values before presenting a readable language description.

| Tab | Capabilities |
| --- | --- |
| **Overview (`守卫概览`)** | See session protection, exit connectivity, exit verification, VPN/TUN, proxy and firewall results. Review a failure, check again, configure the firewall, show a verified Desktop window, launch a client or stop Claude. |
| **Exit Policy (`出口策略`)** | Enable/disable fail-closed IPv4 TLS exit checks (`claude.ai`, ISO country allowlist, dedicated VPS IPv4 allowlist with automatic masking, recheck interval, weak-network retry tolerance) plus live **Probe now** & **Add current IPv4**. |
| **Desktop Cleanup (`桌面端清理`)** | Scan Classic and Store installations, check Desktop startup separately from Guard tray startup, archive cache, cookies and logs, or restore a selected backup after confirmation. The MCP file `claude_desktop_config.json` stays in place. |
| **System** | Review Windows checks, create a guarded Desktop launcher on D, open logs and export masked diagnostics on D. The legacy task and installation controls are disabled. |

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

Guard reads the current firewall policy and rejects incomplete protection. Repair of a shared system policy stays with its owner. The optional administrator reader can verify coverage without replacing that policy.

For standalone Claude Code, put the directory of an Anthropic-signed native `claude.exe` on the Windows user's `PATH` and refresh Guard's firewall rules. The installed console's `--refresh` operation keeps the configured VPN and verifies that the rules cover the selected executable. Launch CLI through Guard for session monitoring.

### Studio integration

Studio starts the console with `--cli -- <Claude arguments>` and sets `CLAUDE_GUARD_STUDIO_RUN_DIR` to a new directory directly under the Windows temporary directory. The directory name begins with `studio-claude-guard-`. Guard removes the variable before launching Claude. Claude's standard streams remain available to Studio.

Studio can create an empty `stop.request` in that directory to stop this run. After Guard exits, Studio reads `outcome.json`. Both schemas contain `schema`, `ok`, `shutdown`, and `exitCode`.

- **Schema 1** carries the normal run and shutdown results. Natural CLI completion returns Claude's exit code with `NotAttempted`. A successful Studio stop returns `130` with `Confirmed` after Windows verifies that the job has exited, or `130` with `NotAttempted` if the stop arrived before the CLI started.
- **Schema 2** carries a failed launch with `ok: false`, `shutdown: "NotAttempted"`, and a `reason` of `capacity`, `policy`, `ownership`, or `unavailable`.

An `Unconfirmed` or missing receipt leaves shutdown unverified.

## Installation and upkeep

Use Install-Guard.cmd from the matching D drive release. The installer requires administrator consent, a protected D drive Program Files directory and idle clients. It verifies both executables, creates a protected State directory for proof records, and publishes the files together. It does not replace an existing pair with different hashes. The installed helper checks the exact path, owner, write permissions, Windows token, user, session and build identity.

Installation stages a verified pair before activation. Use the separate maintenance switch and update the existing launch entries only with all sessions idle. Keep the immediately preceding working pair as fallback. A fresh build needs fresh checksums.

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

## Idle startup observation

Run the installed console with --observe-startup as the signed-in user with output redirected to a fresh local file on D. Close Claude clients first and leave ChatGPT running until ARMED. This diagnostic occupies the idle Guard slots. It checks the saved exit, route, Windows firewall and local process inventory with live deadlines. It has no client job and cannot adopt one. It samples the oldest matching local desktop process start time. It records no account content or addresses. A completed observation requires the original process to end, a replacement to start and stay open, and fresh confirmations from every monitor over a further 120 seconds. It stops after 20 minutes if the observation cannot finish. An incomplete test grants no permission to launch a client.

### Reading firewall timing diagnostics

The five numbers in a firewall interruption record under `firewallTiming` are the read sequence number and the ages in milliseconds of the current queue request, direct read, direct validation and contract recheck. A missing stage has value -1. Durations overlap. The directOnlyReads counter tracks skipped duplicate requests separately from failed worker responses.
