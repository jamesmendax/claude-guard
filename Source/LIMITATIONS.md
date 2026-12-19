# Known limitations and scope boundaries for Native Guard 2.1.2.18

Manual update controls are scoped to the guarded Desktop, the local version folders and the configured CLI. See [manual updates](README.md#manual-update-mode) for policy lifetime and maintenance.

This installation reads the existing Windows firewall policy. A changed protected program set, rule generation or relevant adapter requires fresh admission. Windows can still delay a required check long enough to stop a session.

Exit and local evidence expire separately at 30 seconds. A firewall group without an active verification also expires at 30 seconds. An active read normally has at most 45 seconds from the last accepted start. Only a direct split read with a current profile check completed before that deadline can use up to five more seconds. Its limit is the later of 45 seconds and its own start plus 30 seconds, capped at 50 seconds from the prior start. A queued request or retry alone cannot extend it. Failed checks stop protection immediately. A successful replacement must still be less than 30 seconds old. The extra time increases the maximum period of unconfirmed coverage for a qualifying group by five seconds relative to the preceding build. Repeated extension is unavailable.

The default interactive CLI mode allows most tool actions without review. Switching modes with Shift+Tab changes the current mode. A launch with bypass permissions available can still allow some actions in plan mode. For sensitive work, launch directly with an explicit lower permission mode. Claude Code can require a first-use acknowledgement or enforce managed restrictions. Guard protects the network connection and does not evaluate file operations or shell commands.

A confirmed violation triggers a stop without waiting for expiry. If the last eligible TLS attempt fails and no timely matching result was obtained in parallel, Guard still stops. For example, a complete outage affecting all connections can still cause shutdown about 23 seconds after the previous exit check began, including three six-second attempts and both pauses. The 30-second deadline is an upper bound on evidence age, not a guaranteed grace period. Windows scheduling, sleep and shutdown can delay enforcement. A separate check of the approved exit cannot prove the status of a model request or identify which address a service saw during a gap.

Windows controls pinned shortcuts, tray overflow and progress indicators. Guard updates the live window and taskbar button when they exist. A closed window cannot receive the immediate warning. Reopen the trip log to inspect retained incidents.

The log retains two local files of up to 64 KiB each. A failed write, forced termination or log rotation may leave an incomplete history. A local timestamp is useful for investigation. It does not prove that an unrelated remote service was reachable. Preflight timings are cumulative from the start of the final check.

Guard controls the initial local working directory of the CLI. A client can change its own directory later. Account data and project transcripts remain subject to the client's separate storage settings.

This document records what **Claude Guard Native** verifies, what it does **not** cover, and which scenarios require live testing on your own Windows environment.

## 1. Service Terms and Region Policy

- Native Guard is a local Windows routing, firewall, and settings hygiene tool.
- Anthropic's [Supported Regions policy](https://www.anthropic.com/legal/supported-regions) applies based on the user's actual location and terms of service.
- Checking exit IP, Windows time zone, regional settings, or DNS-over-HTTPS **cannot** change policy applicability and does **not** guarantee against account restrictions or suspension.

## 2. Full-Tunnel Routing vs. Local Split-Tunnel Proxies

- Native Guard requires all public IPv4 routes (outside standard local/private ranges such as `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`, `127.0.0.0/8`, `224.0.0.0/3`) to resolve to one recognized virtual VPN adapter (`Wintun`, `WireGuard`, `OpenVPN TAP/DCO`, `Tailscale`, or Windows `WAN Miniport`).
- **Host `/32` bypass routes**: VPN clients that install a public `/32` host route via the physical NIC to reach their own VPN server (instead of socket interface binding such as `IP_UNICAST_IF`) will fail the strict full-tunnel check.
- **System proxy / WPAD**: System proxies, PAC scripts, process proxy environment variables, and Windows WPAD (`Automatically detect settings`) are rejected because Windows Firewall does not block loopback traffic to a local proxy listener.
- **User-space TUN split routing**: If you use a TUN-mode proxy client (such as Mihomo/Clash/sing-box TUN) that owns the Windows Wintun route while splitting domains internally in user space, the Windows route check alone cannot see whether `claude.ai` is routed to a remote node or `DIRECT`. Enabling **Exit Verification** (`Settings -> Exit verification`) with target `claude.ai` adds a direct IPv4 TLS probe for that domain, but note:
  - A probe proves only the exit observed for that probe connection at that moment, not a cryptographic proof over every future packet inside the TUN daemon.
  - Keeping your TUN client's rules pinned to the approved node remains essential.

## 3. Process, Service, and Child-Process Coverage

- **Desktop's bundled Code**: Guard follows one local directory junction at `Claude-Data`, the registered package family, or its `claude-code` folder. The target must be an ordinary folder on a fixed local drive. The worker must have the expected version and revision layout and a valid Anthropic signature. Both the original executable path and the resolved path enter the firewall policy. Network shares, chained redirects, and links below the worker root fail verification.
- **New executables and existing sessions.** A changed application set requires verified coverage and a new launch. The D drive build cannot rewrite the earlier installation or its policy.

- Firewall rules cover discovered Anthropic-signed executables (`Claude.exe`, `claude.exe`, `cowork-svc.exe`, etc.) and recognized package identities (`AppContainer SID`). The official website MSIX must match the supported package family and have a healthy Windows registration and a publisher-verified launcher. Unverified sideloads and development registrations fail verification.
- Guard tracks the signed native Claude Code session and the tools it starts in a Windows job. It continues monitoring if the CLI exits while a tool is still running. A failed shutdown verification is reported as unconfirmed. For a standalone CLI started outside Guard, monitoring can stop the processes it identifies, but cannot certify the entire pre-existing tree. Guard reports that shutdown as unconfirmed.
- **Generic child processes**: Tools spawned by Claude Code (such as `git.exe`, `node.exe`, `python.exe`, `curl.exe`, `pwsh.exe`) are **not** signed by Anthropic and are **not** individually blocked by Native Guard's firewall rules (blocking them would break unrelated work on the same machine).
- **npm-installed Claude Code**: Native Guard's CLI mode targets the standalone Anthropic-signed native `claude.exe` on `PATH`, not `node.exe`-hosted npm wrappers.
- **Hyper-V / Cowork VM NAT**: While the host-side signed `cowork-svc.exe` service binary is included in firewall rules, any VM traffic forwarded by Windows Hyper-V NAT does not carry a per-application process identity in Windows Defender Firewall.

## 4. Monitoring and Recovery Semantics

- Native Guard combines Windows IP Helper notifications (`NotifyRouteChange2` / `NotifyIpInterfaceChange`) with tiered periodic checks so route/interface changes wake verification promptly instead of waiting for a full sleep cycle.
- Even with event-driven wakeup, process termination after a fault is best-effort and asynchronous; if a process cannot be terminated, Native Guard surfaces an explicit error rather than claiming cleanup succeeded.
- **Startup checks.** A new guarded Desktop or CLI launch requires a saved, enabled Exit Policy and a verified exit in JP, SG, KR, TW, HK, GB, DE or FR with the corresponding installed Windows time zone. Guard blocks a new launch if the configured Windows display language is Simplified Chinese (mainland China), if the default country or region is mainland China, or if either setting cannot be verified.
- **Session time-zone recovery.** Guard restores a temporary time zone after it verifies that the last guarded job has exited. It preserves later manual changes. When a job's exit cannot be confirmed, including after a Guard crash, the pending journal (`%LOCALAPPDATA%\ClaudeGuardNative\session-zone.json`) is retained until a subsequent guarded launch after a fresh Windows boot.

## 5. Build Signing and Smart App Control

- Locally built and GitHub Release binaries are **unsigned**.
- Windows SmartScreen may display an unknown-publisher warning, and Windows 11 systems with **Smart App Control** set to Enforcement mode may block unsigned executables.

## 6. Verification Status Distinction

- **Offline test suite**: Verifies route, proxy and firewall policy, exit probe retry behavior and diagnostic fields, standalone CLI launch and trip behavior, Windows shutdown confirmation using an idle process, and session time-zone recovery.
- **Live acceptance**: Real VPN disconnect/reconnect behavior, packet-level leak verification, and production Microsoft Store / Claude Code updates must be verified on a real Windows host or disposable VM using `native/Verify-LiveGuard.ps1`.

- Native 2.0.8 manual exit probes require a locally verified full-tunnel VPN and pin the HTTPS socket to its source IPv4 and interface identity. Windows DNS and certificate revocation lookups are system-owned; this is not packet-level proof. See docs/windows-local-improvements.md for the remaining comparison gaps.
