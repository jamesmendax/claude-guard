# Claude Guard Native 2.1.24

An **unsigned Windows x64 prerelease** for launching an Anthropic-signed Claude Desktop or native Claude Code client through a verified VPN or TUN connection. This independent project is unaffiliated with Anthropic. It contains no account, client, VPN subscription, proxy profile or approved exit.

Guard may stop a running client if the observed public exit changes, an effective firewall rule fails, or a required check cannot be refreshed in time. Save work frequently. A successful dashboard check only describes the last observation. Check the session indicator after launch.

## Release and rollback

**2.1.24 is the selected usable fallback for future releases.** Keep the [tagged source and matching release files](https://github.com/jamesmendax/claude-guard/releases/tag/v2.1.24) together. Save work, close protected sessions, verify the checksums and use one complete build. After switching versions, check the launchers, exit policy and firewall paths before opening Claude. This designation does not guarantee uninterrupted sessions or restore client data.

The public build uses standard Windows folders and empty approval lists. It contains no local deployment settings. The setup and portable archives contain the same program pair. A fresh build has its own shared identifier.

## Changes since 2.1.10

- The firewall monitor renews separate groups and tracks the age of each check. Preparing or replacing a reader cannot renew evidence.
- A backup HTTPS check can use `api.ip2location.io` after repeated transport failures. Like the primary service, it can see and log the request's public IP.
- An established session with missing replies can retry for at most 90 seconds from the start of the last successful exit check. This requires fresh local and firewall evidence and an unchanged observed connection. A changed exit or invalid proof can still stop the session sooner. A matching reply that finishes too late can be rejected.
- Desktop maintenance checks the original Microsoft Store identity and the firewall paths for an in-place update. It does not migrate accounts between editions.

## Install and configure

1. Use a 64-bit Windows desktop with the .NET Framework, Windows PowerShell 5.1, Windows Firewall, and a local account that can approve elevation. Install the supported client separately. Connect a full-tunnel VPN or TUN adapter carrying public IPv4 traffic. A browser proxy alone cannot meet these requirements.
2. Compare the setup file's SHA-256 digest with the published checksums. Run the installer with `--verify-only` to check the embedded package without installing. A matching hash alone cannot identify a publisher.
3. Save work and exit all Claude and Guard sessions. Start setup and approve elevation as the same Windows user. Setup installs a matching GUI and console under `%ProgramFiles%\Claude Guard Native\2.1.24` and registers a background reader for sign-in. The optional rule refresh runs at sign-in and every five minutes. Leaving this option clear preserves a previously installed task.
4. Open Guard as an ordinary user. Choose **Configure firewall** and approve the request. Verify the intended VPN and review which client identities receive blocks on other interfaces and over IPv6.
5. Under **Exit Policy**, enable exit verification. Approve the exact public IPv4 address of each trusted exit. If you also specify country codes, the country must match. The default HTTPS probe contacts `claude.ai`. During a session, the opening address and country must remain unchanged.
6. Check that Windows device location is off. Review the Windows language, home region and time zone checks. A temporary time zone change affects the whole Windows session. Start Desktop or select a local project folder for CLI. Close protected sessions before intentionally changing exits.

## Console

From a normal PowerShell window in your local project folder, run

```powershell
$guard = Join-Path $env:ProgramFiles 'Claude Guard Native\2.1.24\ClaudeGuardNativeConsole.exe'
& $guard --status --cli
& $guard --cli --workspace $PWD.Path -- --continue
```

Omit `-- --continue` to start a new conversation. Arguments after `--` go to Claude Code. The default launch keeps the client's own permission settings. Review any explicit permission choice in the window before launch. An existing local directory without redirected components is required. Use `--desktop` to start Desktop. Diagnostic output from `--check-exit` includes the observed public IP. Keep it private.

## Maintenance and removal

Close the clients before maintenance. Use the installed console as your ordinary Windows user. Check the original Microsoft Store edition with `--check-desktop-update`. Use `--manual-desktop-update` for an in-place Store update and follow the prompts. Keep the console open until it finishes. Check the updated app and its protection before launching again.

Optional policy management starts with `--protect-updates`. This requests the Guard-owned Desktop policy, protects existing worker versions and disables the CLI updater in Guard-launched processes. Use `--update-state` to inspect it. The `--desktop-auto-on` and `--desktop-auto-off` commands control the enrolled Desktop setting. They do not change the global Microsoft Store update setting. Run `--restore-updates` before removing Guard if you enabled policy management.

For removal, close the clients and Guard, extract the portable release with its checksums, and run the **matching portable** `ClaudeGuardNativeConsole-2.1.24-x64.exe --uninstall` from an elevated terminal under the same account. Add `--remove-rules` if you also want to remove Guard firewall rules.

## Build and inspect

Run `native\Build-Setup.ps1` from Windows PowerShell 5.1 to compile the GUI, console and setup program in `native\.build`. For just the portable pair, use `native\Build-NativeGuard.ps1`. Every build creates a fresh shared identifier. Keep the GUI, console and manifest from the same build together.

Run `tests\Test-Release.ps1` from the repository root after building. It checks the pair and replays the exit, timing and reader handoff tests without starting Claude.

See [limitations and testing](native/LIMITATIONS.md) before relying on a guarded session. Review any output for personal information before sharing. This project is distributed under the [GNU General Public License](LICENSE).
