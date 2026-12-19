# Coverage and limits

Guard applies program and package rules to the verified client inventory on the Windows host. Generic tools such as Git, Node.js and curl, browser extensions, separate clients and virtual machine traffic can have different network paths. Closing Guard does not provide continuous verification for applications launched on their own.

A successful exit probe concerns a specific HTTPS request. It cannot establish the route of every other request, rule out DNS or WebRTC leaks, guarantee account access, or determine how a service will evaluate a connection. Use the service in accordance with its terms and availability.

## Freshness

Guard measures evidence age from the start of the last successful relevant check. The ordinary live limits are 30 seconds for exit checks, local checks and each idle firewall group. A firewall read in progress normally has a 45-second limit. During separate concurrent reads, a group can have up to 50 seconds from its previous proof, depending on when its current read started. The other group keeps its own clock. Lost replies, retries, elapsed time and partial results cannot renew a different group. A confirmed change can stop the session immediately. A busy provider or a genuine loss of connectivity may still cause a stop.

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
$exe = Join-Path $PWD.Path '.build\ClaudeGuardNativeConsole-2.1.3-x64.exe'
.\Test-FirewallTail.ps1 -ConsoleExe $exe
.\Test-FirewallMonitor.ps1 -ConsoleExe $exe
.\Test-SessionProtection.ps1
```

The timing suite checks slow handoffs, rejected results, stale evidence and the hard cutoff. The monitor suite checks rule coverage and mapping changes. Passing these tests does not predict an uptime percentage on any particular host.
