# Claude Guard Native 2.1.3

An **unsigned Windows x64 prerelease** for launching an Anthropic-signed Claude Desktop or native Claude Code client through a verified VPN or TUN connection. This independent project is unaffiliated with Anthropic. It contains no account, client, VPN subscription, proxy profile or approved exit.

Guard may stop a running client if the observed public exit changes, an effective firewall rule fails, or a required check cannot be refreshed in time. Save work frequently. A successful dashboard check only describes the last observation. Check the session indicator after launch.

## Changes in this build

- The home screen brings together Desktop, CLI workspaces, the option to continue a CLI session and a review of launch permissions. The shield reflects the current state in the window, on the taskbar and in the notification area.
- A protected launch requires an approved public IPv4 address. An optional country list adds a second condition. The device location check reads Windows settings without requesting coordinates.
- Guard checks firewall groups separately and limits how long it waits for the reader. The trip history shows which check stopped the session. When protection stops a client, Guard leaves it closed.

## Install and configure

1. Use a 64-bit Windows desktop with the .NET Framework, Windows PowerShell 5.1, Windows Firewall, and a local account that can approve elevation. Install the supported client separately. Connect a full-tunnel VPN or TUN adapter carrying public IPv4 traffic. A browser proxy alone cannot meet these requirements.
2. Compare the setup file's SHA-256 digest with the published checksums. Run the installer with `--verify-only` to check the embedded package without installing. A matching hash alone cannot identify a publisher.
3. Save work and exit all Claude and Guard sessions. Start setup and approve elevation as the same Windows user. Setup installs a matching GUI and console under `%ProgramFiles%\Claude Guard Native\2.1.3` and registers a background reader for sign-in. The optional rule refresh runs at sign-in and every five minutes. Leaving this option clear preserves a previously installed task.
4. Open Guard as an ordinary user. Choose **Configure firewall** and approve the request. Verify the intended VPN and review which client identities receive blocks on other interfaces and over IPv6.
5. Under **Exit Policy**, enable exit verification. Approve the exact public IPv4 address of each trusted exit. If you also specify country codes, the country must match. The default HTTPS probe contacts `claude.ai`. During a session, the opening address and country must remain unchanged.
6. Check that Windows device location is off. Review the Windows language, home region and time zone checks. A temporary time zone change affects the whole Windows session. Start Desktop or select a local project folder for CLI. Close protected sessions before intentionally changing exits.

## Console

From a normal PowerShell window in your local project folder, run

```powershell
$guard = Join-Path $env:ProgramFiles 'Claude Guard Native\2.1.3\ClaudeGuardNativeConsole.exe'
& $guard --status --cli
& $guard --cli --workspace $PWD.Path -- --continue
```

Omit `-- --continue` to start a new conversation. Arguments after `--` go to Claude Code. The default launch keeps the client's own permission settings. Review any explicit permission choice in the window before launch. An existing local directory without redirected components is required. Use `--desktop` to start Desktop. Diagnostic output from `--check-exit` includes the observed public IP. Keep it private.

## Maintenance and removal

Update management is optional. Close both clients and use the installed console's `--protect-updates` command to request the Desktop update policy, protect existing worker versions and disable the CLI updater in Guard-launched processes. Inspect the result with `--update-state`. Leave the console open during a `--manual-desktop-update` session. Run `--restore-updates` before removing Guard if you enabled this feature.

For removal, close the clients and Guard, extract the portable release with its checksums, and run the **matching portable** `ClaudeGuardNativeConsole-2.1.3-x64.exe --uninstall` from an elevated terminal under the same account. Add `--remove-rules` if you also want to remove Guard firewall rules.

## Build and inspect

Run `native\Build-Setup.ps1` from Windows PowerShell 5.1 to compile the GUI, console and setup program in `native\.build`. For just the portable pair, use `native\Build-NativeGuard.ps1`. Every build creates a fresh shared identifier. Keep the GUI, console and manifest from the same build together.

See [limitations and testing](native/LIMITATIONS.md) before relying on a guarded session. Review any output for personal information before sharing. This project is distributed under the [GNU General Public License](LICENSE).
