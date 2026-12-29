# Claude Guard Native 2.1.33 with MCP Bridge

**Use the assets labelled MCP-Bridge** on the [2.1.33 release page](https://github.com/jamesmendax/claude-guard/releases/tag/v2.1.33). The original unlabelled files on that page are Guard only. This supplement has its [own source tag](https://github.com/jamesmendax/claude-guard/tree/v2.1.33-mcp-bridge.1). Keep the original checksums for the original files.

The optional Bridge page and tray controls are built in. The switch is off on a new profile. For the local Node.js and Python requirements, connection snippets, exclusions and shutdown procedure, see [Connect your apps](bridge/README.md).

Claude Guard is an independent Windows x64 launcher for Claude Desktop and the native Claude Code CLI. It checks a full-tunnel VPN or TUN connection, the approved public exit and the applicable Windows Firewall rules. A failed check can prevent startup or end a running client. Save your work frequently.

**This is an unsigned prerelease.** It is unaffiliated with Anthropic. The public distribution uses standard Windows folders and starts with empty exit approval lists. You supply the client, the connection and the approved exit. This package includes neither accounts nor VPN profiles.

[Download the 2.1.33 release](https://github.com/jamesmendax/claude-guard/releases/tag/v2.1.33) · [Review coverage and limits](native/LIMITATIONS.md) · [Previous public fallback](https://github.com/jamesmendax/claude-guard/releases/tag/v2.1.24)

## What changed since 2.1.24

- Guard rechecks ageing firewall evidence before releasing a suspended client. A failed connection can trigger a new dashboard check. Only the user can start another launch.
- Two groups of live firewall checks can progress independently. Guard limits competing requests and can retry a delayed group without discarding the other group's valid result. Each group has a hard 45-second limit measured from the start of its last verified check. Some failures stop the client sooner.
- Guard checks process identity and distinguishes a confirmed child exit from a live process whose identity cannot be verified. The dashboard combines redundant work for a recently checked, unchanged process list.
- A managed CLI caller can request stricter memory and query limits. This distribution includes the local message relay, per-user Claude project exclusions and optional protected assistant integration. It contains no preconfigured workstation, account or chat identities. Ordinary CLI launches retain the client's permission settings unless the user explicitly selects a mode.

## Choosing a package

Use the setup executable for installation or the portable ZIP for the matched GUI and console. Verify the downloaded file against the release's `MCP-Bridge-SHA256SUMS.txt`. The portable ZIP has a separate checksum list for its two executables. The source ZIP matches the supplementary Git tag. Keep files from the same build together.

**Already using Guard 2.1.33?** Setup checks the contents of an existing version directory. It will not overwrite a different build of the same version. Back up your own settings, close protected sessions and quit Guard. Use the matched Bridge portable pair in an empty folder, or remove the previous public installation using its own matching portable console before installing this edition. Do not copy the new GUI onto an old console or mix the refresh task between builds. Leave private or managed installations under their existing deployment process.

## Install and configure

1. Use a 64-bit Windows desktop with the .NET Framework, Windows PowerShell 5.1, Windows Firewall, and a local account that can approve elevation. Install the supported client separately. Connect a full-tunnel VPN or TUN adapter carrying public IPv4 traffic. A browser proxy alone cannot meet these requirements.
2. Compare the setup file's SHA-256 digest with the published checksums. Run the installer with `--verify-only` to check the embedded package without installing. A matching hash alone cannot identify a publisher.
3. Save work and exit all Claude and Guard sessions. Start setup and approve elevation as the same Windows user. Setup installs a matching GUI and console under `%ProgramFiles%\Claude Guard Native\2.1.33` and registers a background reader for sign-in. The optional rule refresh runs at sign-in and every five minutes. Leaving this option clear preserves a previously installed task.
4. Open Guard as an ordinary user. Choose **Configure firewall** and approve the request. Verify the intended VPN and review which client identities receive blocks on other interfaces and over IPv6.
5. Under **Exit Policy**, enable exit verification. Approve the exact public IPv4 address of each trusted exit. If you also specify country codes, the country must match. The default HTTPS probe contacts `claude.ai`. During a session, the opening address and country must remain unchanged.
6. Check that Windows device location is off. Review the Windows language, home region and time zone checks. A temporary time zone change affects the whole Windows session. Start Desktop or select a local project folder for CLI. Close protected sessions before intentionally changing exits.

## Console

From a normal PowerShell window in your local project folder, run

```powershell
$guard = Join-Path $env:ProgramFiles 'Claude Guard Native\2.1.33\ClaudeGuardNativeConsole.exe'
& $guard --status --cli
& $guard --cli --workspace $PWD.Path -- --continue
```

Omit `-- --continue` to start a new conversation. Arguments after `--` go to Claude Code. The default launch keeps the client's own permission settings. Review any explicit permission choice in the window before launch. An existing local directory without redirected components is required. Use `--desktop` to start Desktop. Diagnostic output from `--check-exit` includes the observed public IP. Keep it private.

## Maintenance and removal

Close the clients before maintenance. Use the installed console as your ordinary Windows user. Check the original Microsoft Store edition with `--check-desktop-update`. Use `--manual-desktop-update` for an in-place Store update and follow the prompts. Keep the console open until it finishes. Check the updated app and its protection before launching again.

Optional policy management starts with `--protect-updates`. This requests the Guard-owned Desktop policy, protects existing worker versions and disables the CLI updater in Guard-launched processes. Use `--update-state` to inspect it. The `--desktop-auto-on` and `--desktop-auto-off` commands control the enrolled Desktop setting. They do not change the global Microsoft Store update setting. Run `--restore-updates` before removing Guard if you enabled policy management.

For removal, close the clients and Guard, extract the portable release with its checksums, and run the **matching portable** `ClaudeGuardNativeConsole-2.1.33-x64.exe --uninstall` from an elevated terminal under the same account. Add `--remove-rules` if you also want to remove Guard firewall rules.

## Build and verify

Use an x64 Windows PowerShell 5.1 session with .NET Framework 4.8, its C# compiler, WPF, Windows PowerShell and Microsoft Management Infrastructure. From the repository root run

```powershell
.\native\Build-Setup.ps1
.\tests\Test-Release.ps1
```

The build creates a new shared identifier for the GUI and console, embeds the same pair in Setup and verifies the package without installing it. The output directory defaults to `native\.build`. Use `native\Build-NativeGuard.ps1` for the pair alone. Rebuilt binaries will have different checksums.

The Bridge build compiles three Windows helper programs, embeds the named runtime files and binds the GUI to the exact console hash. No npm install is needed for the bundled SDK. Run [the Bridge-specific checks](bridge/README.md#verification) as well.

The release suite uses simulated observations and clocks. A pass does not establish stability on a particular machine. Review [the test scope and host checks](native/LIMITATIONS.md) before relying on a live session.

## Returning to 2.1.24

The [2.1.24 release](https://github.com/jamesmendax/claude-guard/releases/tag/v2.1.24) remains the designated public fallback. Save work, close protected sessions, verify the older package and restore one matched build. Check launchers, maintenance settings, exit policy and firewall coverage before opening a client. Switching Guard versions does not restore client data.

Guard is distributed under the [GNU General Public License](LICENSE). The embedded Bridge includes the [MIT-licensed codex-mcp-bridge](bridge/LICENSE) and [third-party dependencies](bridge/vendor/THIRD-PARTY-NOTICES.txt).
