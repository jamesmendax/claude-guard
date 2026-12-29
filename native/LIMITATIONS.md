# Coverage and verification

Guard applies Windows Firewall rules to the client programs and packages in its verified inventory. A browser, plug-in, MCP server, command-line utility or new executable outside that inventory can have a different network path. The launcher is intended to guard sessions it starts. Do not infer continuous verification from a tray icon or a dashboard check.

An exit probe describes the HTTPS request used for that observation. It cannot prove the absence of DNS, WebRTC or other leaks. It also cannot guarantee account access. Use each service according to its terms and availability. The public release contains no local profiles, accounts or personal network rules. The optional MCP Bridge is a local relay. The client applications can send received content to their own services and act with their own permissions. Only connect accounts, projects and peers you intend to trust. The Bridge does not add Windows firewall coverage to Node.js, Python, Codex, Antigravity, external tools or third-party plug-ins.

## Before launch

A firewall check can finish successfully and still be too old by the time the client is ready. The preparation path checks both groups, signed identity, local binding, route, scope and policy. It can request a fresh pair before releasing the suspended client. A slow second group cannot borrow the first group's time. A rejected check, a cancellation or a change of scope cannot be converted into a pass by retrying.

A managed assistant request can select stricter resource limits only after Guard validates a managed CLI run directory. Memory pressure can hold the new launch. It does not extend the time available to a running session. Rechecking dashboard status after a failed connection leaves the client closed.

## During a session

- Guard measures evidence age from the start of the last successful observation. The ordinary exit and local freshness budgets are 30 seconds. Several checks can stop a session sooner.
- The two firewall groups have independent limits of at most 45 seconds during a live session. The idle threshold is 30 seconds. An active read has its own limit of at most 40 seconds and remains subject to the earlier proof deadline.
- Calling a provider, receiving partial progress, starting a retry or receiving a valid result for the other group cannot renew a group's proof. A dashboard refresh cannot authorise a session.
- The exception for unanswered public exit probes is separate from firewall checking. An established session can retry for up to 90 seconds measured from the start of its last successful exit check. This requires current local evidence, both firewall groups verified and no observed network change. Retries cannot extend the deadline. A conflicting reply, lost protection or a network change during recovery can still end the session. Delayed replies can leave a period when a silent change of exit is harder to detect.
- The configured HTTPS target and exit-check services can see the public address that reaches them. After repeated transport failures the backup can contact `api.ip2location.io`. A late matching result cannot establish what happened during a gap.

## Host checks

Windows device location, display language and home region are checked separately from the exit. Unknown values and restricted configurations can prevent startup. A Singapore Chinese preference can use a compatible installed Windows resource. That does not change the Windows region or what other software can read.

- `--verify-local-monitor` measures eight authenticated firewall reads.
- `--observe-monitor` runs a six-and-a-half-minute monitor observation after admission checks without obtaining a client handle. Redirect its output to a private local file. Leave other Guard sessions idle until the command ends.
- The observation contacts the configured exit-check host and may use the secondary service on failures. It will not send a prompt or sign in. It does not exercise client authentication, application updates, or the full Desktop or CLI lifecycle.

Review the application trip history and the local event file under `%LOCALAPPDATA%\ClaudeGuardNative`. Do not publish that directory, the exit policy file, subscription information, process command lines or raw probe results.

## Reproducing the offline suite

Build and test from the public repository root in 64-bit Windows PowerShell 5.1.

```powershell
.\native\Build-Setup.ps1
.\tests\Test-Release.ps1
```

The setup builder invokes `--verify-only` to check the embedded executables and checksums without installing. The release suite validates image identities, uses synthetic records, injects provider failures and advances a simulated clock. It covers both executables and a source-level query budget test. The 12-hour clock workload advances 1,920 rounds per group. It does not run a live client for 12 hours.

The public release has not been validated with a live account, a full installation and removal cycle, a network fault on your device or a real assistant exchange. Other diagnostic scripts may require a particular test environment. Review their behaviour before running them.
