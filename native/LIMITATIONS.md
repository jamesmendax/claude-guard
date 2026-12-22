# Coverage and limits

Guard applies program and package rules to the verified client inventory on the Windows host. Generic tools such as Git, Node.js and curl, browser extensions, separate clients and virtual machine traffic can have different network paths. Closing Guard does not provide continuous verification for applications launched on their own.

A successful exit probe concerns a specific HTTPS request. It cannot establish the route of every other request, rule out DNS or WebRTC leaks, guarantee account access, or determine how a service will evaluate a connection. Use the service in accordance with its terms and availability.

## Freshness

Guard measures evidence age from the start of a successful check. The normal exit, local and idle firewall deadlines are 30 seconds. The initial firewall evidence window is 45 seconds. An active verified group read has separate time limits. Its read time is capped at 40 seconds and the age of the previous proof at 75 seconds. The applicable stop may be earlier. Preparing a second reader never renews either group. The primary continues checking both groups until a safe transfer. Guard can stop a client sooner if a check fails or the verified exit changes.

At launch, the firewall evidence must be less than 13 seconds old. The admission and running checks have different purposes. A status screen or a diagnostic observation does not authorize a client to run.

### Missing exit replies

The 30-second exit deadline has a conditional exception. An established session can enter recovery only after unanswered transport attempts with current local checks, both firewall groups verified and no observed network change. The outer limit is 90 seconds from the **start of the last successful check**. Retries cannot move that limit. This can delay detection of a silent exit change. Conflicting evidence, a connection event during recovery or loss of the required local checks can stop the session earlier.

The secondary check uses `api.ip2location.io` over HTTPS. Both check services can observe the public address used to reach them. A reply must meet its own timing and validation requirements. A late matching result does not establish what happened during the gap.

## Host checks

Windows device location, display language and home region are checked separately from the exit. Unknown values and restricted configurations can prevent startup. A Singapore Chinese preference can use a compatible installed Windows resource. That does not change the Windows region or what other software can read.

- `--verify-local-monitor` measures eight authenticated firewall reads.
- `--observe-monitor` runs a six-and-a-half-minute monitor observation after admission checks without obtaining a client handle. Redirect its output to a private local file. Leave other Guard sessions idle until the command ends.
- The observation contacts the configured exit-check host and may use the secondary service on failures. It will not send a prompt or sign in. It does not exercise client authentication, application updates, or the full Desktop or CLI lifecycle.

Review the application trip history and the local event file under `%LOCALAPPDATA%\ClaudeGuardNative`. Do not publish that directory, the exit policy file, subscription information, process command lines or raw probe results.

## Regression tests

Use Windows PowerShell 5.1 at the repository root to build and check the release.

```powershell
.\native\Build-Setup.ps1
.\tests\Test-Release.ps1
```

The release suite checks both compiled images with simulated traffic and an injected clock. Its four-hour exercise advances virtual time. It does not perform a four-hour live session or install the release.

Additional tests use generated data and do not require a Claude account. Run these commands from the native source directory.

```powershell
$exe = Join-Path $PWD.Path '.build\ClaudeGuardNativeConsole-2.1.24-x64.exe'
.\Test-PeerHandoff.ps1 -ImageFile $exe
.\Test-FirewallTail.ps1 -ConsoleExe $exe
.\Test-FirewallMonitor.ps1 -ConsoleExe $exe
.\Test-SessionProtection.ps1
```

The timing suite checks slow handoffs, rejected results, stale evidence and the hard cutoff. The monitor suite checks rule coverage and mapping changes. Passing these tests does not predict an uptime percentage on any particular host.
