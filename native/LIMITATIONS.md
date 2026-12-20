# Coverage and limits

Guard applies program and package rules to the verified client inventory on the Windows host. Generic tools such as Git, Node.js and curl, browser extensions, separate clients and virtual machine traffic can have different network paths. Closing Guard does not provide continuous verification for applications launched on their own.

A successful exit probe concerns a specific HTTPS request. It cannot establish the route of every other request, rule out DNS or WebRTC leaks, guarantee account access, or determine how a service will evaluate a connection. Use the service in accordance with its terms and availability.

## Freshness

Guard measures evidence age from the start of a successful check. The normal exit, local and idle firewall deadlines are 30 seconds. The initial firewall evidence window is 45 seconds. An active verified group read has separate time limits. Its read time is capped at 40 seconds and the age of the previous proof at 75 seconds. The applicable stop may be earlier. Preparing a second reader never renews either group. The primary continues checking both groups until a safe transfer. Guard can stop a client sooner if a check fails or the verified exit changes.

At launch, the firewall evidence must be less than 13 seconds old. The admission and running checks have different purposes. A status screen or a diagnostic observation does not authorize a client to run.

## Host checks

Windows device location, display language and home region are checked separately from the exit. Unknown values and restricted configurations can prevent startup. A Singapore Chinese preference can use a compatible installed Windows resource. That does not change the Windows region or what other software can read.

- `--verify-local-monitor` measures eight authenticated firewall reads.
- `--observe-monitor` runs a six-and-a-half-minute monitor observation after admission checks without obtaining a client handle. Redirect its output to a private local file. Leave other Guard sessions idle until the command ends.
- The observation contacts the configured exit-check host. It will not send a prompt or sign in. It does not exercise client authentication, application updates, or the full Desktop or CLI lifecycle.

Review the application trip history and the local event file under `%LOCALAPPDATA%\ClaudeGuardNative`. Do not publish that directory, the exit policy file, subscription information, process command lines or raw probe results.

## Regression tests

Use Windows PowerShell 5.1 after building the matching pair. The following tests use generated data and do not require a Claude account. Run the commands from the native source directory.

```powershell
$exe = Join-Path $PWD.Path '.build\ClaudeGuardNativeConsole-2.1.10-x64.exe'
.\Test-PeerHandoff.ps1 -ImageFile $exe
.\Test-FirewallTail.ps1 -ConsoleExe $exe
.\Test-FirewallMonitor.ps1 -ConsoleExe $exe
.\Test-SessionProtection.ps1
```

The timing suite checks slow handoffs, rejected results, stale evidence and the hard cutoff. The monitor suite checks rule coverage and mapping changes. Passing these tests does not predict an uptime percentage on any particular host.
