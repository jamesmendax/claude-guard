# Claude Guard Native 2.1.2.16

An **unsigned Windows x64 prerelease** for launching an Anthropic-signed Claude Desktop or native Claude Code client through a verified VPN or TUN connection. This independent project is unaffiliated with Anthropic. It contains no account, client, VPN subscription, proxy profile or approved exit.

Guard may stop a running client if the observed public exit changes, an effective firewall rule fails, or a required check cannot be refreshed in time. Save work frequently. A successful dashboard check only describes the last observation. Check the session indicator after launch.

## Changes in this build

- The process inventory, exit probe and firewall monitor run independently.
- The firewall reader groups the seven types of filters according to the cost of reading them under an ordinary account. After an unavailable reader reply, a complete local check can establish a separate rule map. Further checks use that map to validate each group independently without repeatedly waiting for the same worker.
- The local reader checks how much time the other group has left. When 15 seconds or less remain for that group, the next check covers both groups. Only a successful read can renew the evidence.
- The monitor binds both sides of a read to the verified application inventory, network interfaces, rule identifiers and enforcement requirements. Every confirmation retains the start time of the underlying read.
- Trip records distinguish the interrupted check from the time spent waiting, reading filters and validating results. The window, taskbar and notification area show guard status.

## Install and configure

1. Use a 64-bit Windows desktop with the .NET Framework, Windows PowerShell 5.1, Windows Firewall, and a local account that can approve elevation. Install the supported client separately. Connect a full-tunnel VPN or TUN adapter carrying public IPv4 traffic. A browser proxy alone cannot meet these requirements.
2. Compare the setup file's SHA-256 digest with the published checksums. Run the installer with `--verify-only` to check the embedded package without installing. A matching hash alone cannot identify a publisher.
3. Save work and exit all Claude and Guard sessions. Start setup and approve elevation as the same Windows user. Setup installs a matching GUI and console under `%ProgramFiles%\Claude Guard Native\2.1.2.16` and registers a background reader for sign-in. The optional rule refresh runs at sign-in and every five minutes. Leaving this option clear preserves a previously installed task.
4. Open Guard as an ordinary user. Choose **Configure firewall** and approve the request. Verify the intended VPN and review which client identities receive blocks on other interfaces and over IPv6.
5. Under **Exit Policy**, enable exit verification. Enter trusted public IPv4 addresses, two-letter country codes or both. When both lists are present, both must match. The default HTTPS probe contacts `claude.ai`. A country alone allows different addresses at admission. During a session, the opening address and country must remain unchanged.
6. Review the Windows language, home region and time zone checks. A temporary time zone change affects the whole Windows session. Start Desktop or select a local project folder for CLI. Close protected sessions before intentionally changing exits.

## Console

From a normal PowerShell window in your local project folder, run

```powershell
$guard = Join-Path $env:ProgramFiles 'Claude Guard Native\2.1.2.16\ClaudeGuardNativeConsole.exe'
& $guard --status --cli
& $guard --cli --workspace $PWD.Path -- --continue
```

Omit `-- --continue` to start a new conversation. Arguments after `--` go to Claude Code. This distribution retains the client's own permission settings. An existing local directory without redirected components is required. Use `--desktop` to start Desktop. Diagnostic output from `--check-exit` includes the observed public IP. Keep it private.

## Maintenance and removal

Update management is optional. Close both clients and use the installed console's `--protect-updates` command to request the Desktop update policy, protect existing worker versions and disable the CLI updater in Guard-launched processes. Inspect the result with `--update-state`. Leave the console open during a `--manual-desktop-update` session. Run `--restore-updates` before removing Guard if you enabled this feature.

For removal, close the clients and Guard, extract the portable release with its checksums, and run the **matching portable** `ClaudeGuardNativeConsole-2.1.2.16-x64.exe --uninstall` from an elevated terminal under the same account. Add `--remove-rules` if you also want to remove Guard firewall rules.

## Build and inspect

Run `native\Build-Setup.ps1` from Windows PowerShell 5.1 to compile the GUI, console and setup program in `native\.build`. For just the portable pair, use `native\Build-NativeGuard.ps1`. Every build creates a fresh shared identifier. Keep the GUI, console and manifest from the same build together.

See [limitations and testing](native/LIMITATIONS.md) before relying on a guarded session. Review any output for personal information before sharing. This project is distributed under the [GNU General Public License](LICENSE).
