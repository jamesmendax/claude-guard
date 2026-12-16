# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
[CmdletBinding()]
param([string]$ConsoleExe = (Join-Path $PSScriptRoot '.build\ClaudeGuardNativeConsole-2.1.2.16-x64.exe'), [switch]$Isolated)

$ErrorActionPreference = 'Stop'

# The compiled Guard uses .NET Framework and its WPF controls need an STA thread.
if ($PSVersionTable.PSEdition -ne 'Desktop' -or [Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    # Keep a real argument array even when -Isolated is the only optional switch.
    $options = @('-NoProfile', '-NonInteractive', '-STA', '-ExecutionPolicy', 'RemoteSigned',
        '-File', $PSCommandPath, '-ConsoleExe', $ConsoleExe)
    if ($Isolated) { $options += '-Isolated' }
    & $windowsPowerShell @options
    if ($LASTEXITCODE -ne 0) { throw "The Windows PowerShell tests exited with code $LASTEXITCODE." }
    return
}

$script:Checks = 0

function Assert-Case([bool]$Condition, [string]$Description) {
    if (-not $Condition) { throw "FAIL: $Description" }
    $script:Checks++
    Write-Output "PASS: $Description"
}

function Assert-Throws([scriptblock]$Action, [string]$Expected) {
    try { $null = & $Action }
    catch {
        if ($_.Exception.Message -like "*$Expected*") {
            $script:Checks++
            Write-Output "PASS: Rejected invalid input ($Expected)"
            return
        }
        throw
    }
    throw "Expected failure containing '$Expected'."
}

if (-not (Test-Path -LiteralPath $consoleExe -PathType Leaf)) {
    throw "Build Native Guard first with ./native/Build-NativeGuard.ps1 (missing $consoleExe)."
}

# Load compiled Native Guard types directly from the built executable for offline unit tests.
$guardAssembly = [Reflection.Assembly]::LoadFrom($consoleExe)

# --- 1. ExitProbe.ParseTrace ---
$validTrace = "fl=123f45`nh=claude.ai`nip=203.0.113.42`nts=1700000000.000`ncolo=NRT`nloc=JP`n"
$parsed = [ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', $validTrace, 85)
Assert-Case ($parsed.Ok -and $parsed.Ip -ceq '203.0.113.42' -and $parsed.MaskedIp -ceq '203.0.*.*' -and
    $parsed.Country -ceq 'JP' -and $parsed.Colo -ceq 'NRT' -and $parsed.LatencyMs -eq 85 -and
    $parsed.FailureStage -ceq '') 'ParseTrace extracts canonical IPv4, masked IPv4, country, and colo.'

$unknownLoc = [ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', "ip=198.51.100.7`nloc=XX`ncolo=SJC`n", 40)
Assert-Case ($unknownLoc.Ok -and $unknownLoc.Country -ceq '') 'ParseTrace discards special non-country codes like XX.'

$torLoc = [ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', "ip=198.51.100.7`nloc=T1`n", 40)
Assert-Case ($torLoc.Ok -and $torLoc.Country -ceq '') 'ParseTrace discards Tor pseudo-country code T1.'

$ipv6Trace = [ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', "ip=2001:db8::1`nloc=US`n", 30)
Assert-Case (-not $ipv6Trace.Ok -and -not $ipv6Trace.TransientFailure -and $ipv6Trace.FailureStage -ceq 'Trace') 'ParseTrace identifies a non-transient trace failure for an IPv6 address.'

$emptyTrace = [ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', '', 10)
Assert-Case (-not $emptyTrace.Ok -and $emptyTrace.TransientFailure -and $emptyTrace.FailureStage -ceq 'Trace') 'ParseTrace identifies a transient trace failure for an empty response.'

$badHost = [ClaudeGuardNative.ExitProbe]::Probe('bad host/path', 1000)
Assert-Case (-not $badHost.Ok -and -not $badHost.TransientFailure -and
    $badHost.FailureStage -ceq 'Configuration' -and $badHost.Attempts -eq 0) 'An invalid host fails configuration before any network attempt.'

# --- 2. ExitProbe.ExtractHttp200Body ---
$plainHttp = "HTTP/1.1 200 OK`r`nContent-Type: text/plain`r`n`r`nip=203.0.113.42`nloc=US`n"
$body1 = [ClaudeGuardNative.ExitProbe]::ExtractHttp200Body($plainHttp)
Assert-Case ($body1 -like '*ip=203.0.113.42*') 'ExtractHttp200Body parses plain HTTP/1.1 200 responses.'

$chunkPayload = "ip=203.0.113.9`nloc=SG`n"
$hexLen = [Convert]::ToString($chunkPayload.Length, 16)
$chunkedHttp = "HTTP/1.1 200 OK`r`nTransfer-Encoding: chunked`r`n`r`n$hexLen`r`n$chunkPayload`r`n0`r`n`r`n"
$body2 = [ClaudeGuardNative.ExitProbe]::ExtractHttp200Body($chunkedHttp)
Assert-Case ($body2 -ceq $chunkPayload) 'ExtractHttp200Body decodes chunked Transfer-Encoding responses.'

Assert-Throws { [ClaudeGuardNative.ExitProbe]::ExtractHttp200Body("HTTP/1.1 403 Forbidden`r`n`r`nblocked") } '403 Forbidden'

# --- 3. ExitProbe.Evaluate ---
$disabledPolicy = [ClaudeGuardNative.ExitPolicy]::CreateDefault()
$evalOff = [ClaudeGuardNative.ExitProbe]::Evaluate([ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', $validTrace, 50), $disabledPolicy)
Assert-Case ($evalOff.Ok -and $evalOff.PolicyAllowed) 'Disabled exit policy allows observation without blocking.'

$emptyEnabled = [ClaudeGuardNative.ExitPolicy]::CreateDefault()
$emptyEnabled.Enabled = $true
$evalEmpty = [ClaudeGuardNative.ExitProbe]::Evaluate([ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', $validTrace, 50), $emptyEnabled)
Assert-Case (-not $evalEmpty.PolicyAllowed -and $evalEmpty.Message -like '*no allowed country codes or IPv4*') 'Enabled exit policy with empty allowlists fails closed.'

$countryPolicy = [ClaudeGuardNative.ExitPolicy]::CreateDefault()
$countryPolicy.Enabled = $true
$countryPolicy.AllowedCountries = @('US', 'JP')
$evalCountryOk = [ClaudeGuardNative.ExitProbe]::Evaluate([ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', $validTrace, 50), $countryPolicy)
Assert-Case ($evalCountryOk.PolicyAllowed) 'Country allowlist permits matching country code (JP).'

$outsideTrace = "ip=203.0.113.99`nloc=SG`ncolo=SIN`n"
$evalCountryDeny = [ClaudeGuardNative.ExitProbe]::Evaluate([ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', $outsideTrace, 50), $countryPolicy)
Assert-Case (-not $evalCountryDeny.PolicyAllowed -and $evalCountryDeny.Message -like '*outside allowed countries*') 'Country allowlist blocks non-allowlisted country.'

$ipPolicy = [ClaudeGuardNative.ExitPolicy]::CreateDefault()
$ipPolicy.Enabled = $true
$ipPolicy.AllowedIpv4s = @('203.0.113.42')
$evalIpOk = [ClaudeGuardNative.ExitProbe]::Evaluate([ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', $validTrace, 50), $ipPolicy)
Assert-Case ($evalIpOk.PolicyAllowed) 'IPv4 allowlist permits exact IPv4 match.'

$evalIpDeny = [ClaudeGuardNative.ExitProbe]::Evaluate([ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', $outsideTrace, 50), $ipPolicy)
Assert-Case (-not $evalIpDeny.PolicyAllowed -and $evalIpDeny.Message -like '*not in the allowlist*') 'IPv4 allowlist blocks non-matching IPv4.'

$bothPolicy = [ClaudeGuardNative.ExitPolicy]::CreateDefault()
$bothPolicy.Enabled = $true
$bothPolicy.AllowedCountries = @('US')
$bothPolicy.AllowedIpv4s = @('203.0.113.42')
$evalBothMismatch = [ClaudeGuardNative.ExitProbe]::Evaluate([ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', $validTrace, 50), $bothPolicy)
Assert-Case (-not $evalBothMismatch.PolicyAllowed) 'Combined country and IPv4 allowlists require both to match.'

# --- 4. ExitPolicyStore validation & atomic persistence ---
Assert-Case ([ClaudeGuardNative.ExitPolicyStore]::MaskIpv4('198.51.100.25') -ceq '198.51.*.*') 'MaskIpv4 preserves only the first two octets.'
Assert-Throws { [ClaudeGuardNative.ExitPolicyStore]::NormalizeCountries([string[]]@('XX')) } 'Invalid ISO'
Assert-Throws { [ClaudeGuardNative.ExitPolicyStore]::NormalizeIpv4s([string[]]@('2001:db8::1')) } 'Invalid canonical IPv4'
Assert-Throws { [ClaudeGuardNative.ExitPolicyStore]::NormalizeHost('bad host/path') } 'Invalid exit probe host'

$tempDir = Join-Path ([IO.Path]::GetTempPath()) ('exit-policy-fixture-' + [guid]::NewGuid().ToString('N'))
$policyFile = Join-Path $tempDir 'exit-policy.json'
try {
    $toSave = [ClaudeGuardNative.ExitPolicy]::CreateDefault()
    $toSave.Enabled = $true
    $toSave.TargetHost = 'CLAUDE.AI'
    $toSave.AllowedCountries = @('jp', 'us', 'JP')
    $toSave.AllowedIpv4s = @('203.0.113.42', '198.51.100.7')
    $toSave.MonitorIntervalSeconds = 5
    $toSave.TransientFailureTolerance = 9
    [ClaudeGuardNative.ExitPolicyStore]::Save($toSave, $policyFile)
    $loaded = [ClaudeGuardNative.ExitPolicyStore]::Load($policyFile)
    Assert-Case (
        $loaded.Enabled -and $loaded.TargetHost -ceq 'claude.ai' -and
        ($loaded.AllowedCountries -join ',') -ceq 'JP,US' -and
        ($loaded.AllowedIpv4s -join ',') -ceq '198.51.100.7,203.0.113.42' -and
        $loaded.MonitorIntervalSeconds -eq 15 -and
        $loaded.TransientFailureTolerance -eq 5
    ) 'ExitPolicyStore normalizes, deduplicates, clamps interval & retry tolerance, and saves atomically.'

    $toSave.MonitorIntervalSeconds = 999
    $toSave.TransientFailureTolerance = 0
    [ClaudeGuardNative.ExitPolicyStore]::Save($toSave, $policyFile)
    $reloaded = [ClaudeGuardNative.ExitPolicyStore]::Load($policyFile)
    Assert-Case ($reloaded.MonitorIntervalSeconds -eq 300 -and $reloaded.TransientFailureTolerance -eq 3 -and [IO.Directory]::GetFiles($tempDir).Length -eq 1) 'ExitPolicyStore defaults zero retry tolerance to 3 and replaces atomically.'
} finally {
    if ([IO.File]::Exists($policyFile)) { [IO.File]::Delete($policyFile) }
    if ([IO.Directory]::Exists($tempDir)) { [IO.Directory]::Delete($tempDir) }
}

# --- 4b. Weak-network jitter tolerance vs zero-tolerance mismatch ---
$retryPolicy = [ClaudeGuardNative.ExitPolicy]::CreateDefault()
$retryPolicy.Enabled = $true
$retryPolicy.AllowedCountries = @('US')
$retryPolicy.TransientFailureTolerance = 3

$attemptList = [Collections.Generic.List[int]]::new()
$timings = @('1/2:5/6000/-1/-1/-1/6005', '2/2:5/15/5980/-1/5980/6000', '1/2:4/8/20/30/5988/62')
$jitterProbe = [Func[int, ClaudeGuardNative.ExitProbeResult]]{
    param([int]$attempt)
    $attemptList.Add($attempt)
    if ($attempt -lt 3) {
        $r = [ClaudeGuardNative.ExitProbeResult]::new()
        $r.Ok = $false; $r.TransientFailure = $true; $r.Message = 'Simulated HY2 packet drop'
        $r.FailureStage = @('TCP', 'TLS')[$attempt - 1]
        $r.FailureReason = @('Timeout', 'Reset')[$attempt - 1]
    } else {
        $r = [ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', "ip=203.0.113.10`nloc=US`ncolo=SJC`n", 60)
    }
    $r.AttemptTiming = $timings[$attempt - 1]
    return $r
}
$jitterOk = [ClaudeGuardNative.ExitProbe]::CheckWithProbe($retryPolicy, $true, 0, $jitterProbe)
Assert-Case ($jitterOk.Ok -and $jitterOk.PolicyAllowed -and $attemptList.Count -eq 3 -and
    $jitterOk.Attempts -eq 3 -and $jitterOk.FailureStage -ceq '') 'Recovered packet loss records three attempts and no final failure stage.'
Assert-Case ($jitterOk.AttemptHistory -ceq 'TCP.Timeout,TLS.Reset,Policy.Verified') 'A recovered probe retains each transport failure in order.'
Assert-Case ($jitterOk.AttemptTiming -ceq ($timings -join ',')) 'The result retains each attempt timing in retry order.'

$allFailCount = 0
$allFailProbe = [Func[int, ClaudeGuardNative.ExitProbeResult]]{
    param([int]$attempt)
    $script:allFailCount = $attempt
    $r = [ClaudeGuardNative.ExitProbeResult]::new()
    $r.Ok = $false; $r.TransientFailure = $true; $r.Message = 'Timeout'
    $r.FailureStage = @('DNS', 'TCP', 'HTTP')[$attempt - 1]
    return $r
}
$jitterFail = [ClaudeGuardNative.ExitProbe]::CheckWithProbe($retryPolicy, $true, 0, $allFailProbe)
Assert-Case (-not $jitterFail.PolicyAllowed -and $script:allFailCount -eq 3 -and
    $jitterFail.Attempts -eq 3 -and $jitterFail.FailureStage -ceq 'HTTP' -and
    $jitterFail.Message -like '*3 attempts*') 'An exhausted retry budget records the final failure stage and true attempt count.'

foreach ($stage in @('DNS', 'Bind', 'TCP', 'HTTP')) {
    $networkFault = [Func[int, ClaudeGuardNative.ExitProbeResult]]{
        param([int]$attempt)
        $r = [ClaudeGuardNative.ExitProbeResult]::new()
        $r.TransientFailure = $true
        $r.FailureStage = $stage
        return $r
    }
    $singleFailure = [ClaudeGuardNative.ExitProbe]::CheckWithProbe($retryPolicy, $false, 0, $networkFault)
    Assert-Case (-not $singleFailure.PolicyAllowed -and $singleFailure.TransientFailure -and
        $singleFailure.FailureStage -ceq $stage -and $singleFailure.Attempts -eq 1) "A synthetic $stage fault retains its stage and one attempt with retry disabled."
}

$mismatchCalls = 0
$mismatchProbe = [Func[int, ClaudeGuardNative.ExitProbeResult]]{
    param([int]$attempt)
    $script:mismatchCalls = $attempt
    return [ClaudeGuardNative.ExitProbe]::ParseTrace('claude.ai', "ip=203.0.113.99`nloc=SG`ncolo=SIN`n", 40)
}
$mismatchRes = [ClaudeGuardNative.ExitProbe]::CheckWithProbe($retryPolicy, $true, 0, $mismatchProbe)
Assert-Case ($mismatchRes.Ok -and -not $mismatchRes.PolicyAllowed -and $script:mismatchCalls -eq 1 -and
    $mismatchRes.Attempts -eq 1 -and $mismatchRes.FailureStage -ceq 'Policy') 'A disallowed country records an immediate policy rejection.'

$tlsCalls = 0
$tlsProbe = [Func[int, ClaudeGuardNative.ExitProbeResult]]{
    param([int]$attempt)
    $script:tlsCalls = $attempt
    $r = [ClaudeGuardNative.ExitProbeResult]::new()
    $r.Ok = $false; $r.TransientFailure = $false; $r.Message = 'TLS verification failed'
    $r.FailureStage = 'TLS'
    return $r
}
$tlsRes = [ClaudeGuardNative.ExitProbe]::CheckWithProbe($retryPolicy, $true, 0, $tlsProbe)
Assert-Case (-not $tlsRes.PolicyAllowed -and $script:tlsCalls -eq 1 -and
    $tlsRes.Attempts -eq 1 -and $tlsRes.FailureStage -ceq 'TLS') 'A synthetic TLS verification error records one attempt without retrying.'

# Exercise the address selection used by the network probe with local DNS fixtures.
$probeMethods = [Reflection.BindingFlags]'Static,NonPublic'
$choose = [ClaudeGuardNative.ExitProbe].GetMethod('SelectProbeAddress', $probeMethods)
$classify = [ClaudeGuardNative.ExitProbe].GetMethod('ClassifyProbeError', $probeMethods)
$tried = [Collections.Generic.HashSet[Net.IPAddress]]::new()
$first = [Net.IPAddress]::Parse('192.0.2.11')
$second = [Net.IPAddress]::Parse('192.0.2.12')
$third = [Net.IPAddress]::Parse('192.0.2.13')
$v6 = [Net.IPAddress]::Parse('2001:db8::1')
$answers = [Net.IPAddress[]]@($v6, $first, $first, $second)
$chooseArgs = [object[]]@($answers, $tried, 0, 0)
Assert-Case ($choose.Invoke($null, $chooseArgs).Equals($first) -and $chooseArgs[2] -eq 1 -and $chooseArgs[3] -eq 2) 'A fresh probe selects the first distinct IPv4 destination and records its ordinal and count.'
Assert-Case ($choose.Invoke($null, $chooseArgs).Equals($second) -and $chooseArgs[2] -eq 2 -and $chooseArgs[3] -eq 2) 'A retry selects an untried IPv4 address when DNS repeats the same answer.'
$reordered = [Net.IPAddress[]]@($second, $third, $first)
$chooseArgs = [object[]]@($reordered, $tried, 0, 0)
Assert-Case ($choose.Invoke($null, $chooseArgs).Equals($third) -and $chooseArgs[2] -eq 2 -and $chooseArgs[3] -eq 3) 'A changed DNS answer contributes a new address without repeating an earlier attempt.'
$single = [Net.IPAddress[]]@($second)
$chooseArgs = [object[]]@($single, $tried, 0, 0)
Assert-Case ($choose.Invoke($null, $chooseArgs).Equals($second) -and $chooseArgs[2] -eq 1 -and $chooseArgs[3] -eq 1) 'After exhaustion a retry can use the only address in the current answer.'
Assert-Throws { $choose.Invoke($null, [object[]]@([Net.IPAddress[]]@($v6), $tried, 0, 0)) } 'No IPv4 address'

$timingType = [ClaudeGuardNative.ExitProbe].GetNestedType('ProbeTiming', [Reflection.BindingFlags]::NonPublic)
$timing = [Activator]::CreateInstance($timingType, $true)
$timingMethods = [Reflection.BindingFlags]'Instance,NonPublic'
$enter = $timingType.GetMethod('Enter', $timingMethods)
$finish = $timingType.GetMethod('Finish', $timingMethods)
$timingType.GetField('Ordinal', $timingMethods).SetValue($timing, 2)
$timingType.GetField('Count', $timingMethods).SetValue($timing, 3)
$timingType.GetField('TlsTimeout', $timingMethods).SetValue($timing, 5947)
$null = $enter.Invoke($timing, [object[]]@('DNS', 7L))
$null = $enter.Invoke($timing, [object[]]@('TCP', 13L))
$null = $enter.Invoke($timing, [object[]]@('TLS', 53L))
Assert-Case ($finish.Invoke($timing, [object[]]@(6007L)) -ceq '2/3:6/40/5954/-1/5947/6007') 'TLS elapsed time, configured socket timeout, and whole-attempt time are distinct.'

$reset = [Net.Sockets.SocketException]::new([int][Net.Sockets.SocketError]::ConnectionReset)
$timedOut = [Net.Sockets.SocketException]::new([int][Net.Sockets.SocketError]::TimedOut)
$authError = [Security.Authentication.AuthenticationException]::new('fixture')
foreach ($case in @(
    @{ Error = [IO.IOException]::new('fixture', $reset); Rejected = $false; Code = 'Reset' }
    @{ Error = [IO.IOException]::new('fixture', $timedOut); Rejected = $false; Code = 'Timeout' }
    @{ Error = [IO.IOException]::new('fixture', $authError); Rejected = $false; Code = 'Authentication' }
    @{ Error = [IO.IOException]::new('fixture', $reset); Rejected = $true; Code = 'Certificate' }
)) {
    Assert-Case ($classify.Invoke($null, [object[]]@($case.Error, $case.Rejected)) -ceq $case.Code) "The TLS exception chain preserves the $($case.Code) cause."
}

# Exercise the PowerShell result adapter and actual event formatter without writing the active log.
$staticNonPublic = [Reflection.BindingFlags]::Static -bor [Reflection.BindingFlags]::NonPublic
$readResult = $guardAssembly.GetType('ClaudeGuardNative.GuardEngine').GetMethod('ReadResult', $staticNonPublic)
$formatEvent = $guardAssembly.GetType('ClaudeGuardNative.GuardDiagnostics').GetMethod('FormatEvent', $staticNonPublic)
$fixtureIp = '203.0.113.42'
$fixtureCredential = 'fixture-user:fixture-password'
$fixture = [pscustomobject]@{
    Ok = $false; Ready = $false; CanConfigure = $false; CanRepair = $false
    Route = 'VPN route verified'; Firewall = 'Effective blocks verified'; Claude = 'Not checked'
    Message = "Simulated raw exception https://$fixtureCredential@$fixtureIp"
    ExitCode = 1; ExitStatus = 'Probe failed'; ExitIp = $fixtureIp
    ExitFailureStage = 'DNS'; ExitProbeAttempts = 3; ShutdownStatus = 'Unconfirmed'
}
$guardResult = $readResult.Invoke($null, [System.Management.Automation.PSObject[]]@($fixture))
Assert-Case ($guardResult.ExitFailureStage -ceq 'DNS' -and $guardResult.ExitProbeAttempts -eq 3 -and
    $guardResult.ShutdownStatus -ceq 'Unconfirmed') 'The native result preserves all three diagnostic fields from PowerShell.'

$eventLine = $formatEvent.Invoke($null, [object[]]@('LaunchCli', $guardResult))
Assert-Case ($eventLine -cmatch ' LaunchCli failed exit=Probe failed exitStage=DNS exitAttempts=3 shutdown=Unconfirmed\s*$' -and
    -not $eventLine.Contains($fixtureIp) -and -not $eventLine.Contains($fixtureCredential)) 'The event formatter logs the stage, count, and shutdown result without raw exception text, a full IP, or credentials.'

$fixture.ExitProbeAttempts = 0
foreach ($shutdown in @('Confirmed', 'NotAttempted')) {
    $fixture.ExitFailureStage = 'Bind'
    $fixture.ShutdownStatus = $shutdown
    $guardResult = $readResult.Invoke($null, [System.Management.Automation.PSObject[]]@($fixture))
    $eventLine = $formatEvent.Invoke($null, [object[]]@('Adopt', $guardResult))
    Assert-Case ($eventLine -cmatch " exitStage=Bind exitAttempts=0 shutdown=$shutdown\s*$") "The event formatter preserves zero attempts and shutdown=$shutdown."
}

$fixture.ExitFailureStage = $fixture.Message
$fixture.ShutdownStatus = $fixture.Message
$guardResult = $readResult.Invoke($null, [System.Management.Automation.PSObject[]]@($fixture))
$eventLine = $formatEvent.Invoke($null, [object[]]@('Adopt', $guardResult))
Assert-Case ($eventLine -cnotmatch ' exitStage=| exitAttempts=| shutdown=' -and
    -not $eventLine.Contains($fixtureIp) -and -not $eventLine.Contains($fixtureCredential)) 'The event formatter rejects unexpected values in diagnostic fields.'

$fixture | Add-Member -NotePropertyName ProcessIdentityFailure -NotePropertyValue $true
$fixture.ExitStatus = 'Not checked'
$fixture.ShutdownStatus = 'Unconfirmed'
$fixture.Message = 'Synthetic process 44099 at C:\Guard Fixture\Claude.exe'
$guardResult = $readResult.Invoke($null, [System.Management.Automation.PSObject[]]@($fixture))
$eventLine = $formatEvent.Invoke($null, [object[]]@('Launch', $guardResult))
Assert-Case ($guardResult.ProcessIdentityFailure -and
    $eventLine -cmatch ' Launch failed failureStage=ProcessIdentity shutdown=Unconfirmed\s*$' -and
    -not $eventLine.Contains('44099') -and -not $eventLine.Contains('Guard Fixture')) 'The event log identifies a process verification failure without disclosing its PID, executable path, or an invented exit-probe result.'

foreach ($property in @('ExitFailureStage', 'ExitProbeAttempts', 'ProcessIdentityFailure', 'ShutdownStatus')) { $fixture.PSObject.Properties.Remove($property) }
$guardResult = $readResult.Invoke($null, [System.Management.Automation.PSObject[]]@($fixture))
Assert-Case ($guardResult.ExitFailureStage -ceq '' -and $guardResult.ExitProbeAttempts -eq 0 -and
    -not $guardResult.ProcessIdentityFailure -and $guardResult.ShutdownStatus -ceq '') 'The result adapter accepts older results with no diagnostic fields.'

# Manual probe preflight must fail before DNS/TCP when local route evidence is absent.
& {
    $nativeAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'NativeGuard.ps1'), [ref]$null, [ref]$null)
    $definition = $nativeAst.Find({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Invoke-GuardExitCheck'
    }, $true)
    . ([scriptblock]::Create($definition.Extent.Text))
    $expectedGuid = 'e66722c7-d6e4-460c-b254-22c1abb25e45'
    function Get-GuardVpnAdapter([string]$Pin) {
        if ($Pin -cne $expectedGuid) { throw 'The expected original VPN GUID was not supplied.' }
        throw 'Fixture original VPN no longer owns the route, even with the same source IP.'
    }
    Assert-Throws { Invoke-GuardExitCheck $countryPolicy $false '198.18.0.1' $expectedGuid } 'original VPN no longer owns'
}
$checkAfterPreflight = [ClaudeGuardNative.ExitProbe].GetMethod('CheckAfterPreflight', $staticNonPublic)
$routeDenied = [Func[ClaudeGuardNative.ExitProbeBinding]]{ throw 'Fixture tunnel disconnected.' }
$routeFailure = $checkAfterPreflight.Invoke($null, [object[]]@($disabledPolicy, $routeDenied))
Assert-Case (-not $routeFailure.Ok -and -not $routeFailure.PolicyAllowed -and
    -not $routeFailure.TransientFailure -and $routeFailure.Attempts -eq 0 -and
    $routeFailure.FailureStage -ceq 'Route' -and $routeFailure.CheckedUtc -and
    -not $routeFailure.Ip) 'A disconnected tunnel skips the manual external probe with zero attempts and explicit route evidence.'
foreach ($invalidSource in @('', 'garbage', '::1')) {
    $sourceValue = $invalidSource
    $badSource = [Func[ClaudeGuardNative.ExitProbeBinding]]{ return [ClaudeGuardNative.ExitProbeBinding]@{
        Address = $sourceValue; InterfaceIndex = 1; InterfaceId = 'fixture' } }
    $invalidResult = $checkAfterPreflight.Invoke($null, [object[]]@($disabledPolicy, $badSource))
    Assert-Case (-not $invalidResult.Ok -and $invalidResult.Attempts -eq 0 -and
        $invalidResult.FailureStage -ceq 'Route') 'Missing or invalid VPN sources never fall back to an unbound manual probe.'
}
Assert-Throws { [ClaudeGuardNative.ExitProbe]::CheckWithPolicy($disabledPolicy, 1000, $false, 'garbage') } 'Invalid IPv4 source binding'
$bindToInterface = [ClaudeGuardNative.ExitProbe].GetMethod('BindToInterface', $staticNonPublic)
$testSocket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,
    [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
try {
    foreach ($badAddress in @('0.0.0.0', '127.0.0.1', '::1')) {
        Assert-Throws { $bindToInterface.Invoke($null, [object[]]@($testSocket, [Net.IPAddress]::Parse($badAddress), 0, $null)) } 'specific VPN IPv4'
    }
    Assert-Case (-not $testSocket.IsBound) 'Rejected interface bindings leave the socket unbound without sending traffic.'
} finally { $testSocket.Dispose() }

if ($Isolated) {
    Write-Output 'SKIP: Isolated mode does not bind to a host network interface.'
} else {
    # Exercise real Windows socket interface pinning without connecting or sending a packet.
    $sourceInterface = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
        $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' -and
        @($_.GetIPProperties().UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' }).Count
    }) | Select-Object -First 1
    if ($sourceInterface) {
        $sourceIp = @($sourceInterface.GetIPProperties().UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' })[0].Address
        $sourceIndex = $sourceInterface.GetIPProperties().GetIPv4Properties().Index
        $socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,
            [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
        try {
            Assert-Throws { $bindToInterface.Invoke($null, [object[]]@($socket, $sourceIp, ($sourceIndex + 1), $sourceInterface.Id)) } 'identity changed'
            Assert-Throws { $bindToInterface.Invoke($null, [object[]]@($socket, $sourceIp, $sourceIndex, ([guid]::NewGuid().ToString()))) } 'identity changed'
            $null = $bindToInterface.Invoke($null, [object[]]@($socket, $sourceIp, $sourceIndex, $sourceInterface.Id))
            $pinnedIndex = $socket.GetSocketOption([Net.Sockets.SocketOptionLevel]::IP, [Net.Sockets.SocketOptionName]31)
            Assert-Case (
                $pinnedIndex -eq $sourceIndex -and $socket.IsBound -and
                $socket.LocalEndPoint.Address.Equals($sourceIp) -and -not $socket.Connected
            ) 'Windows reports the exact verified interface index and source bind without an external connection.'
        } finally { $socket.Dispose() }
    } else { Write-Output 'SKIP: No active non-loopback IPv4 interface for the socket binding check.' }
}

# --- 4c. DesktopHygiene scan, MCP-safe quarantine, restore, and shortcut creation ---
$hygieneRoot = Join-Path ([IO.Path]::GetTempPath()) ('desktop-hygiene-fixture-' + [guid]::NewGuid().ToString('N'))
$classicClaude = Join-Path $hygieneRoot 'Roaming\Claude'
$storeClaude = Join-Path $hygieneRoot 'Store\LocalCache\Roaming\Claude'
$qRoot = Join-Path $hygieneRoot 'quarantine'
$shortcutOut = Join-Path $hygieneRoot 'Claude (Native Guard).lnk'
try {
    $null = [IO.Directory]::CreateDirectory((Join-Path $classicClaude 'Cache'))
    $null = [IO.Directory]::CreateDirectory((Join-Path $classicClaude 'logs'))
    $null = [IO.Directory]::CreateDirectory((Join-Path $storeClaude 'Network'))
    [IO.File]::WriteAllText((Join-Path $classicClaude 'Cache\blob.bin'), 'cached-bytes')
    [IO.File]::WriteAllText((Join-Path $classicClaude 'Cookies'), 'cookie-data')
    [IO.File]::WriteAllText((Join-Path $classicClaude 'logs\main.log'), 'log-line')
    [IO.File]::WriteAllText((Join-Path $classicClaude 'claude_desktop_config.json'), '{"mcpServers":{"demo":{}}}')
    [IO.File]::WriteAllText((Join-Path $storeClaude 'Network\Cookies'), 'store-cookie')
    [IO.File]::WriteAllText((Join-Path $storeClaude 'claude_desktop_config.json'), '{"mcpServers":{"store":{}}}')

    $startupType = [ClaudeGuardNative.DesktopHygiene]
    $createRunEntry = $startupType.GetMethod('CreateRunStartupEntry', $staticNonPublic)
    $storeEnabled = $startupType.GetMethod('IsStoreStartupEnabled', $staticNonPublic)
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $localApps = [Environment]::GetFolderPath('LocalApplicationData')
    $tray = '"' + (Join-Path $programFiles 'Claude Guard Native\2.1.2.16\ClaudeGuardNative.exe') + '"'
    $prewarm = $tray + ' --prewarm'
    $migrate = [ClaudeGuardNative.DesktopHygiene].Assembly.GetType('ClaudeGuardNative.GuardEngine').GetMethod('ShouldMigrateTray', $staticNonPublic)
    $installRoot = [IO.Path]::Combine($programFiles, 'Claude Guard Native')
    $nextVersion = [Version]'9.8.7'
    $priorTray = '"' + (Join-Path $installRoot '9.8.6\ClaudeGuardNative.exe') + '"'
    Assert-Case ($migrate.Invoke($null, @($priorTray, $installRoot, $nextVersion, $null))) 'A prior opted-in tray entry without a StartupApproved override migrates.'
    foreach ($state in 2, 3, 6, 7, 255) {
        $approval = [byte[]]::new(12)
        $approval[0] = $state
        Assert-Case ($migrate.Invoke($null, @($priorTray, $installRoot, $nextVersion, $approval)) -eq ($state -in 2, 6)) "Tray migration preserves sign-in approval state $state."
    }
    foreach ($command in @('', ($priorTray + ' --prewarm'), $priorTray.Replace('9.8.6', '9.8.7'), $priorTray.Replace('Claude Guard Native', 'Claude Guard Native Other'))) {
        Assert-Case (!$migrate.Invoke($null, @($command, $installRoot, $nextVersion, $null))) "Tray migration rejects a missing or unrelated prior command: $command"
    }
    $storeActivation = 'shell:AppsFolder\AnthropicPBC.Claude_fnn82j28hfe8t!Claude'
    $classic = Join-Path $localApps 'AnthropicClaude'
    $direct = '"' + (Join-Path $programFiles 'Claude\Claude.exe') + '" --start-in-tray'
    $versioned = '"' + (Join-Path $classic 'app-1.2.3\Claude.exe') + '"'
    $updater = '"' + (Join-Path $classic 'Update.exe') + '"'
    $entry = $createRunEntry.Invoke($null, @('Claude Guard Prewarm', $prewarm, $null))
    Assert-Case ($null -eq $entry) 'The installed Guard prewarm registration is excluded from Desktop startup entries.'
    $entry = $createRunEntry.Invoke($null, @('Claude Guard Tray', $tray, $null))
    Assert-Case ($null -eq $entry) 'The Guard dashboard can start at sign-in without a Claude Desktop startup warning.'
    $ignored = @(
        ('"' + (Join-Path $env:USERPROFILE '.local\bin\claude.exe') + '"')
        ('notepad.exe "' + (Join-Path $classic 'Claude.exe') + '"')
        ($updater + ' --processStart Other.exe')
        ($updater + ' --checkForUpdate Claude.exe')
        ('explorer.exe "' + $storeActivation + 'Helper"')
    )
    foreach ($command in $ignored) {
        $entry = $createRunEntry.Invoke($null, @('Claude', $command, $null))
        Assert-Case ($null -eq $entry) "A Claude-related registry label does not turn this command into a Desktop launch: $command"
    }
    foreach ($command in @($direct, $versioned, ($updater + ' --processStart "Claude.exe"'), ($updater + ' --processStartAndWait Claude.exe'), ('explorer.exe "' + $storeActivation + '"'))) {
        $entry = $createRunEntry.Invoke($null, @('At logon', $command, $null))
        Assert-Case ($entry.Enabled -and $entry.Source -eq 'RegistryRun' -and $entry.Name -ceq 'At logon' -and $entry.Detail -ceq $command) "The Desktop launch command is recognized under an unrelated registry label: $command"
    }
    $entry = $createRunEntry.Invoke($null, @('Claude Guard Prewarm', $direct, $null))
    Assert-Case $entry.Enabled 'A real Desktop launch still warns when its registry label matches the Guard label.'
    $entry = $createRunEntry.Invoke($null, @('At logon', $direct, 'unknown'))
    Assert-Case $entry.Enabled 'An unreadable approval state preserves the warning for an actual Desktop launch.'
    foreach ($state in 2, 3, 6, 7) {
        $approval = [byte[]]::new(12)
        $approval[0] = $state
        $entry = $createRunEntry.Invoke($null, @('At logon', $direct, $approval))
        Assert-Case ($null -ne $entry -and $entry.Enabled -eq ($state -in 2, 6)) "Classic StartupApproved state $state is reported correctly."
    }
    foreach ($state in 0, 1, 2, 3, 4, 5) {
        Assert-Case ($storeEnabled.Invoke($null, @($state)) -eq ($state -in 2, 4)) "Packaged StartupTask state $state is reported correctly."
    }
    $disabledEntry = $createRunEntry.Invoke($null, @('Claude', $direct, [byte[]]@(3,0,0,0,0,0,0,0,0,0,0,0)))
    $disabledOnly = [ClaudeGuardNative.DesktopHygiene]::Scan($classicClaude, [string[]]@($storeClaude), [ClaudeGuardNative.DesktopStartupEntry[]]@($disabledEntry), $qRoot)
    Assert-Case (!$disabledOnly.HasAutoStartEnabled) 'A disabled Desktop registration does not trigger the auto-start warning.'

    $fakeStartup = @($createRunEntry.Invoke($null, @('Claude', $direct, $null)))
    $scan1 = [ClaudeGuardNative.DesktopHygiene]::Scan($classicClaude, [string[]]@($storeClaude), $fakeStartup, $qRoot)
    Assert-Case (
        $scan1.HasAutoStartEnabled -and $scan1.Locations.Count -eq 2 -and
        $scan1.Locations[0].HasMcpConfig -and $scan1.Locations[1].HasMcpConfig -and
        $scan1.Locations[0].CleanableItems.Count -eq 3 -and $scan1.Locations[1].CleanableItems.Count -eq 1
    ) 'DesktopHygiene discovers Classic + Store data dirs, auto-start warning, and marks MCP configs protected.'

    $qRes = [ClaudeGuardNative.DesktopHygiene]::Quarantine($scan1, $qRoot)
    Assert-Case (
        $qRes.MovedCount -eq 4 -and $qRes.PreservedMcpCount -eq 2 -and
        [IO.File]::Exists((Join-Path $classicClaude 'claude_desktop_config.json')) -and
        [IO.File]::Exists((Join-Path $storeClaude 'claude_desktop_config.json')) -and
        -not [IO.File]::Exists((Join-Path $classicClaude 'Cookies')) -and
        -not [IO.Directory]::Exists((Join-Path $classicClaude 'Cache')) -and
        [IO.File]::Exists((Join-Path $qRes.BackupDirectory 'manifest.json'))
    ) 'DesktopHygiene quarantines cache/cookies/logs while leaving claude_desktop_config.json completely untouched.'

    $manifestPath = Join-Path $qRes.BackupDirectory 'manifest.json'
    $manifestJson = [IO.File]::ReadAllText($manifestPath)
    $manifest = ConvertFrom-Json $manifestJson
    $liveCache = Join-Path $classicClaude 'Cache'
    $liveCookies = Join-Path $classicClaude 'Cookies'
    $backupCache = Join-Path $qRes.BackupDirectory (($manifest.Items | Where-Object OriginalPath -eq $liveCache).BackupRelativePath)
    $backupCookies = Join-Path $qRes.BackupDirectory (($manifest.Items | Where-Object OriginalPath -eq $liveCookies).BackupRelativePath)

    [IO.File]::WriteAllText($liveCookies, 'new-cookie-data')
    Assert-Throws { [ClaudeGuardNative.DesktopHygiene]::Restore($qRes.BackupDirectory) } 'destination already exists'
    Assert-Case (
        [IO.File]::ReadAllText($liveCookies) -ceq 'new-cookie-data' -and
        [IO.File]::ReadAllText($backupCookies) -ceq 'cookie-data' -and
        [IO.File]::ReadAllText($manifestPath) -ceq $manifestJson -and
        [IO.File]::ReadAllText((Join-Path $backupCache 'blob.bin')) -ceq 'cached-bytes' -and
        -not [IO.Directory]::Exists($liveCache)
    ) 'A file conflict preserves current data, all backup items, and the manifest before any item is restored.'
    [IO.File]::Move($liveCookies, (Join-Path $hygieneRoot 'new-cookies'))

    $null = [IO.Directory]::CreateDirectory($liveCache)
    $newCacheFile = Join-Path $liveCache 'blob.bin'
    [IO.File]::WriteAllText($newCacheFile, 'new-cache-data')
    Assert-Throws { [ClaudeGuardNative.DesktopHygiene]::Restore($qRes.BackupDirectory) } 'destination already exists'
    Assert-Case (
        [IO.File]::ReadAllText($newCacheFile) -ceq 'new-cache-data' -and
        [IO.File]::ReadAllText((Join-Path $backupCache 'blob.bin')) -ceq 'cached-bytes'
    ) 'A directory conflict preserves the current and backed-up directory contents.'
    [IO.Directory]::Move($liveCache, (Join-Path $hygieneRoot 'new-cache'))

    [IO.File]::WriteAllText($liveCache, 'file-at-cache-path')
    Assert-Throws { [ClaudeGuardNative.DesktopHygiene]::Restore($qRes.BackupDirectory) } 'destination already exists'
    Assert-Case ([IO.File]::ReadAllText($liveCache) -ceq 'file-at-cache-path') 'A file also blocks a restored directory at the same path.'
    [IO.File]::Move($liveCache, (Join-Path $hygieneRoot 'new-cache-file'))

    $null = [IO.Directory]::CreateDirectory($liveCookies)
    Assert-Throws { [ClaudeGuardNative.DesktopHygiene]::Restore($qRes.BackupDirectory) } 'destination already exists'
    Assert-Case ([IO.Directory]::Exists($liveCookies)) 'A directory also blocks a restored file at the same path.'
    [IO.Directory]::Move($liveCookies, (Join-Path $hygieneRoot 'new-cookie-directory'))

    $missingCookies = Join-Path $hygieneRoot 'missing-backup-cookies'
    [IO.File]::Move($backupCookies, $missingCookies)
    Assert-Throws { [ClaudeGuardNative.DesktopHygiene]::Restore($qRes.BackupDirectory) } 'missing from both the backup and its expected destination'
    Assert-Case (
        [IO.File]::ReadAllText($manifestPath) -ceq $manifestJson -and
        [IO.File]::ReadAllText((Join-Path $backupCache 'blob.bin')) -ceq 'cached-bytes' -and
        -not [IO.Directory]::Exists($liveCache)
    ) 'A missing backup item stops restoration and retains the remaining backup.'
    [IO.File]::Move($missingCookies, $backupCookies)

    $restoredCount = [ClaudeGuardNative.DesktopHygiene]::Restore($qRes.BackupDirectory)
    Assert-Case (
        $restoredCount -eq 4 -and
        [IO.File]::Exists((Join-Path $classicClaude 'Cookies')) -and
        [IO.File]::Exists((Join-Path $classicClaude 'Cache\blob.bin')) -and
        [IO.File]::Exists((Join-Path $storeClaude 'Network\Cookies')) -and
        -not [IO.Directory]::Exists($qRes.BackupDirectory)
    ) 'DesktopHygiene restores all quarantined items cleanly and removes the consumed backup directory.'

    $qRes = [ClaudeGuardNative.DesktopHygiene]::Quarantine($scan1, $qRoot)
    $backupCookies = Join-Path $qRes.BackupDirectory (($manifest.Items | Where-Object OriginalPath -eq $liveCookies).BackupRelativePath)
    $lockedFile = [IO.File]::Open($backupCookies, 'Open', 'Read', 'None')
    try {
        Assert-Throws { [ClaudeGuardNative.DesktopHygiene]::Restore($qRes.BackupDirectory) } 'after restoring 1 item'
    } finally {
        $lockedFile.Dispose()
    }
    Assert-Case (
        [IO.File]::ReadAllText((Join-Path $liveCache 'blob.bin')) -ceq 'cached-bytes' -and
        [IO.File]::ReadAllText($backupCookies) -ceq 'cookie-data' -and
        [IO.File]::Exists((Join-Path $qRes.BackupDirectory 'manifest.json'))
    ) 'A restore failure leaves completed items in place and retains the remaining backup.'
    Assert-Case (
        [ClaudeGuardNative.DesktopHygiene]::Restore($qRes.BackupDirectory) -eq 3 -and
        [IO.File]::ReadAllText($liveCookies) -ceq 'cookie-data' -and
        -not [IO.Directory]::Exists($qRes.BackupDirectory)
    ) 'Retry restores only the remaining items and consumes the completed backup.'

    $partialClaude = Join-Path $hygieneRoot 'PartialQuarantine\Claude'
    $partialQuarantineRoot = Join-Path $hygieneRoot 'PartialQuarantine\Backups'
    $partialCache = Join-Path $partialClaude 'Cache'
    $partialCacheFile = Join-Path $partialCache 'blob.bin'
    $partialCookies = Join-Path $partialClaude 'Cookies'
    $partialMcpConfig = Join-Path $partialClaude 'claude_desktop_config.json'
    $partialMcpJson = '{"mcpServers":{"partial":{}}}'
    $null = [IO.Directory]::CreateDirectory($partialClaude)
    [IO.File]::WriteAllText($partialCookies, 'locked-cookie-data')
    [IO.File]::WriteAllText($partialMcpConfig, $partialMcpJson)

    $partialScan = [ClaudeGuardNative.DesktopHygiene]::Scan($partialClaude, [string[]]@(), $fakeStartup, $partialQuarantineRoot)
    $lockedFile = [IO.File]::Open($partialCookies, 'Open', 'Read', 'None')
    try {
        Assert-Throws { [ClaudeGuardNative.DesktopHygiene]::Quarantine($partialScan, $partialQuarantineRoot) } 'Quarantine stopped'
    } finally {
        $lockedFile.Dispose()
    }
    $partialScan = [ClaudeGuardNative.DesktopHygiene]::Scan($partialClaude, [string[]]@(), $fakeStartup, $partialQuarantineRoot)
    Assert-Case ($partialScan.Backups.Count -eq 0) 'A failure on the first quarantine item leaves no listed backup.'

    $null = [IO.Directory]::CreateDirectory($partialCache)
    [IO.File]::WriteAllText($partialCacheFile, 'partial-cache-data')
    $partialScan = [ClaudeGuardNative.DesktopHygiene]::Scan($partialClaude, [string[]]@(), $fakeStartup, $partialQuarantineRoot)
    $lockedFile = [IO.File]::Open($partialCookies, 'Open', 'Read', 'None')
    try {
        Assert-Throws { [ClaudeGuardNative.DesktopHygiene]::Quarantine($partialScan, $partialQuarantineRoot) } 'Quarantine stopped'
    } finally {
        $lockedFile.Dispose()
    }
    Assert-Case (-not [IO.Directory]::Exists($partialCache)) 'Quarantine moves Cache before failing on the locked Cookies file.'

    $partialScan = [ClaudeGuardNative.DesktopHygiene]::Scan($partialClaude, [string[]]@(), $fakeStartup, $partialQuarantineRoot)
    Assert-Case ($partialScan.Backups.Count -eq 1) 'A fresh scan lists the backup from the interrupted quarantine.'
    Assert-Case (
        [ClaudeGuardNative.DesktopHygiene]::Restore($partialScan.Backups[0]) -eq 1 -and
        [IO.File]::ReadAllText($partialCacheFile) -ceq 'partial-cache-data' -and
        [IO.File]::ReadAllText($partialCookies) -ceq 'locked-cookie-data' -and
        [IO.File]::ReadAllText($partialMcpConfig) -ceq $partialMcpJson
    ) 'Restoring the listed backup recovers Cache and preserves Cookies and MCP configuration.'

    # Model an interruption after a payload was published but before the manifest was finalized.
    $interruptedBackup = Join-Path $partialQuarantineRoot 'desktop-interrupted-fixture'
    $interruptedCache = Join-Path $hygieneRoot 'Interrupted\Claude\Cache'
    $publishedCache = Join-Path $interruptedBackup 'Classic-1\Cache'
    $null = [IO.Directory]::CreateDirectory($publishedCache)
    [IO.File]::WriteAllText((Join-Path $publishedCache 'blob.bin'), 'published-cache-data')
    $interruptedManifest = @{
        Version = 2
        Items = @()
        PendingItem = @{ OriginalPath = $interruptedCache; BackupRelativePath = 'Classic-1\Cache'; IsDirectory = $true }
    } | ConvertTo-Json -Depth 4 -Compress
    [IO.File]::WriteAllText((Join-Path $interruptedBackup 'manifest.json'), $interruptedManifest)
    $marker = [IO.FileStream]::new((Join-Path $interruptedBackup '.quarantine-in-progress'),
        [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    try {
        $activeScan = [ClaudeGuardNative.DesktopHygiene]::Scan($partialClaude, [string[]]@(), $fakeStartup, $partialQuarantineRoot)
        Assert-Case ($activeScan.Backups.Count -eq 0) 'An active quarantine is excluded from the restore list.'
        Assert-Throws { [ClaudeGuardNative.DesktopHygiene]::Restore($interruptedBackup) } 'Quarantine is still running'
    } finally {
        $marker.Dispose()
    }
    $interruptedScan = [ClaudeGuardNative.DesktopHygiene]::Scan($partialClaude, [string[]]@(), $fakeStartup, $partialQuarantineRoot)
    Assert-Case (
        $interruptedScan.Backups.Count -eq 1 -and
        [ClaudeGuardNative.DesktopHygiene]::Restore($interruptedScan.Backups[0]) -eq 1 -and
        [IO.File]::ReadAllText((Join-Path $interruptedCache 'blob.bin')) -ceq 'published-cache-data'
    ) 'An interrupted manifest recovers a published payload even before finalization.'

    if ($Isolated) {
        Write-Output 'SKIP: Isolated mode does not create Windows shortcuts.'
    } else {
        $createdLnk = [ClaudeGuardNative.DesktopHygiene]::CreateGuardedShortcut($consoleExe, $shortcutOut)
        Assert-Case ([IO.File]::Exists($createdLnk) -and (Get-Item -LiteralPath $createdLnk).Length -gt 0) 'CreateGuardedShortcut creates a valid Windows .lnk shortcut.'
    }
} finally {
    if ([IO.Directory]::Exists($hygieneRoot)) { [IO.Directory]::Delete($hygieneRoot, $true) }
}

# --- 5. Event-driven NetworkChangeWatcher ---
$watcher = [ClaudeGuardNative.NetworkChangeWatcher]::new($true)
try {
    Assert-Case ($watcher.IsActive) 'NetworkChangeWatcher registers native Windows IP Helper notifications.'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $watcher.ScheduleTriggerForTest(60)
    $woke = $watcher.Wait(4000)
    $timer.Stop()
    Assert-Case ($woke -and $timer.ElapsedMilliseconds -lt 1500 -and $watcher.EventCount -ge 1) 'NetworkChangeWatcher wakes wait loop immediately when a change event fires.'
} finally {
    $watcher.Dispose()
}
$watcher.TriggerForTest()
Assert-Case (-not $watcher.Wait(10)) 'Disposed NetworkChangeWatcher ignores late triggers safely.'

# --- 6. Packaged console CLI smoke checks ---
$verifyOut = & $consoleExe --verify-package
Assert-Case ($LASTEXITCODE -eq 0 -and ($verifyOut | Out-String) -like '*checksums verified*') 'Built console --verify-package validates SHA256SUMS.txt.'

$helpOut = & $consoleExe --help
Assert-Case ($LASTEXITCODE -eq 0 -and ($helpOut | Out-String) -like '*--check-exit*' -and ($helpOut | Out-String) -like '*--stop-claude*') 'Built console --help documents --check-exit and --stop-claude.'

$psi = [Diagnostics.ProcessStartInfo]::new($consoleExe, '--unknown-flag')
$psi.UseShellExecute = $false
$psi.RedirectStandardError = $true
$psi.RedirectStandardOutput = $true
$psi.CreateNoWindow = $true
$proc = [Diagnostics.Process]::Start($psi)
try {
    $null = $proc.StandardOutput.ReadToEnd()
    $errText = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    Assert-Case ($proc.ExitCode -eq 2 -and $errText -like '*Claude Guard Native*') 'Built console returns exit code 2 for unknown arguments.'
} finally {
    $proc.Dispose()
}

# --- 7. Overview status check timestamps ---
Add-Type -AssemblyName PresentationFramework
$instanceNonPublic = [Reflection.BindingFlags]::Instance -bor [Reflection.BindingFlags]::NonPublic
$windowType = $guardAssembly.GetType('ClaudeGuardNative.GuardMainWindow', $true)
. (Join-Path $PSScriptRoot 'SwissUiFixture.ps1')
$recordCheck = $windowType.GetMethod('RecordCheckCompletion', $instanceNonPublic)
$redraw = $windowType.GetMethod('SyncVisualState', $instanceNonPublic)
$localize = $windowType.GetMethod('ApplyLocalization', $instanceNonPublic)
$lastResult = $windowType.GetField('lastResult', $instanceNonPublic)
$activeMode = $windowType.GetField('activeMode', $instanceNonPublic)
$sessionZone = $windowType.GetField('sessionZone', $instanceNonPublic)
$uiStringsType = $guardAssembly.GetType('ClaudeGuardNative.UiStrings', $true)
$prefs = $uiStringsType.GetField('cachedPrefs', $staticNonPublic).GetValue($null)
$oldLanguage = $prefs.Language
$prefs.Language = 'en'
$window = $null
try {
    # Keep the window unloaded, so no session polling or host checks run.
    $ui = New-SwissFixture -Assembly $guardAssembly -ConsoleExe $consoleExe
    $window = $ui.Window
    $overview = $windowType.GetField('overviewPage', $instanceNonPublic).GetValue($window)
    $timestamp = $overview.GetType().GetField('lastCheckedText', $instanceNonPublic).GetValue($overview)
    $makeResult = $guardAssembly.GetType('ClaudeGuardNative.GuardResult').GetMethod('Failure', $staticNonPublic)
    $ready = $makeResult.Invoke($null, [object[]]@('Fixture ready'))
    $ready.Ok = $true
    $ready.Ready = $true
    $blocked = $makeResult.Invoke($null, [object[]]@('Fixture blocked'))
    $blocked.Ok = $true
    $monitor = $makeResult.Invoke($null, [object[]]@('Fixture monitored'))
    $monitor.SessionMonitored = $true
    $monitor.Ok = $true
    $monitor.Route = 'VPN route verified'
    $monitor.Firewall = 'Effective blocks verified'
    $monitor.ExitStatus = 'Verified'
    $first = [DateTime]::new(2026, 1, 1, 4, 5, 6, [DateTimeKind]::Utc)
    $second = $first.AddMinutes(3)
    $third = $second.AddMinutes(3)
    $firstLocal = $first.ToLocalTime().ToString('HH:mm:ss')
    $secondLocal = $second.ToLocalTime().ToString('HH:mm:ss')

    Assert-Case ($timestamp.Text -ceq 'Not checked yet') 'Overview starts without a completed check time.'
    $activeMode.SetValue($window, 'Status')
    $null = $redraw.Invoke($window, $null)
    Assert-Case ($timestamp.Text -ceq 'Checking...') 'Overview indicates a status check in progress.'

    $null = $recordCheck.Invoke($window, [object[]]@('Status', $ready, $first))
    $lastResult.SetValue($window, $ready)
    $activeMode.SetValue($window, $null)
    $null = $redraw.Invoke($window, $null)
    Assert-Case ($timestamp.Text -ceq "Last check: $firstLocal") 'Overview shows the completed worker time in local time.'

    $sessionZone.SetValue($window, 'Auto')
    $null = $redraw.Invoke($window, $null)
    Assert-Case ($timestamp.Text -ceq "Last check: $firstLocal") 'A session setting redraw preserves the completed time.'
    $prefs.Language = 'zh'
    $null = $localize.Invoke($window, $null)
    Assert-Case ($timestamp.Text.EndsWith($firstLocal) -and $timestamp.Text -cne "Last check: $firstLocal") 'Relocalizing Overview preserves the completed time.'
    $prefs.Language = 'en'
    $null = $localize.Invoke($window, $null)

    $activeMode.SetValue($window, 'Adopt')
    $lastResult.SetValue($window, $monitor)
    $null = $redraw.Invoke($window, $null)
    Assert-Case ($timestamp.Text -ceq 'Active monitoring') 'Overview shows active monitoring while a session is monitored.'
    $null = $recordCheck.Invoke($window, [object[]]@('Adopt', $monitor, $second))
    $null = $recordCheck.Invoke($window, [object[]]@('Configure', $ready, $second))
    $lastResult.SetValue($window, $ready)
    $activeMode.SetValue($window, $null)
    $null = $redraw.Invoke($window, $null)
    Assert-Case ($timestamp.Text -ceq "Last check: $firstLocal") 'Session and firewall operation completions preserve the check time.'

    $null = $recordCheck.Invoke($window, [object[]]@('Status', $blocked, $second))
    $lastResult.SetValue($window, $blocked)
    $null = $redraw.Invoke($window, $null)
    Assert-Case (
        $timestamp.Text.StartsWith("Last check: $secondLocal") -and $timestamp.Text.EndsWith("Last ready: $firstLocal")
    ) 'A blocked status records its completion and preserves the previous ready time.'

    $failed = $makeResult.Invoke($null, [object[]]@('Fixture status error'))
    $null = $recordCheck.Invoke($window, [object[]]@('Status', $failed, $third))
    $lastResult.SetValue($window, $failed)
    $null = $redraw.Invoke($window, $null)
    $thirdLocal = $third.ToLocalTime().ToString('HH:mm:ss')
    Assert-Case (
        $timestamp.Text.StartsWith("Last check: $thirdLocal") -and $timestamp.Text.EndsWith("Last ready: $firstLocal")
    ) 'A status error still records that its check attempt completed.'

    # Drive the compiled result adapter and actual button guards without launching either client.
    $pageType = $overview.GetType()
    $update = $pageType.GetMethod('UpdateState', $instanceNonPublic)
    $pageLocalize = $pageType.GetMethod('ApplyLocalization', $instanceNonPublic)
    $headline = $pageType.GetField('headline', $instanceNonPublic).GetValue($overview)
    $subtitle = $pageType.GetField('subtitle', $instanceNonPublic).GetValue($overview)
    $cliHint = $pageType.GetField('cliHint', $instanceNonPublic).GetValue($overview)
    $details = $pageType.GetField('diagnosticText', $instanceNonPublic).GetValue($overview)
    $regionalSummary = $pageType.GetField('regionalSummary', $instanceNonPublic).GetValue($overview)
    $checkButton = $pageType.GetField('checkBtn', $instanceNonPublic).GetValue($overview)
    $desktopButton = $pageType.GetField('openDesktopBtn', $instanceNonPublic).GetValue($overview)
    $cliButton = $pageType.GetField('openCliBtn', $instanceNonPublic).GetValue($overview)
    $configureButton = $pageType.GetField('configureBtn', $instanceNonPublic).GetValue($overview)
    $clientCases = @(
        @{ Name = 'CLI only'; Desktop = $false; Cli = $true; Discovery = 'Verified'; Console = $true; Headline = 'Ready to launch Claude Code'; Hint = '' }
        @{ Name = 'CLI only without Guard console'; Desktop = $false; Cli = $true; Discovery = 'Verified'; Console = $false; Headline = 'Guard console required'; Hint = '*console executable beside this app*' }
        @{ Name = 'Desktop and CLI'; Desktop = $true; Cli = $true; Discovery = 'Verified'; Console = $true; Headline = 'Ready to launch Desktop or CLI'; Hint = '' }
        @{ Name = 'Desktop without CLI on PATH'; Desktop = $true; Cli = $false; Discovery = 'Missing'; Console = $true; Headline = 'Ready to launch Claude Desktop'; Hint = '*not found on PATH*' }
        @{ Name = 'Neither client verified'; Desktop = $false; Cli = $false; Discovery = 'Rejected'; Console = $true; Headline = 'No verified Claude app found'; Hint = '*first claude.exe on PATH could not be verified*' }
    )
    foreach ($clientCase in $clientCases) {
        $fixtureStatus = [pscustomobject]@{
            Ok = $true; Ready = $clientCase.Desktop -or $clientCase.Cli; CanRepair = $false
            CanConfigure = $clientCase.Desktop -or $clientCase.Cli; ExitCode = 0
            Route = 'VPN route verified'; Firewall = 'Effective blocks verified'; Claude = 'Not checked'
            ExitStatus = 'Verified'; TimeZoneStatus = 'Matched'; Message = 'Fixture Overview status'
            DesktopReady = $clientCase.Desktop; CliReady = $clientCase.Cli; CliDiscovery = $clientCase.Discovery
        }
        $clientResult = $readResult.Invoke($null, [System.Management.Automation.PSObject[]]@($fixtureStatus))
        $null = $update.Invoke($overview, [object[]]@($clientResult, $null, $null, $clientCase.Console, $null, $null, $false))
        Assert-Case (
            $desktopButton.IsEnabled -eq $clientCase.Desktop -and
            $cliButton.IsEnabled -eq ($clientCase.Cli -and $clientCase.Console) -and
            $headline.Text -ceq $clientCase.Headline -and $cliHint.Text -like $clientCase.Hint
        ) "Overview shows the correct launch choices and guidance for $($clientCase.Name)."
        if ($clientCase.Name -ceq 'CLI only') {
            Assert-Case ($subtitle.Text.StartsWith('For verified Claude apps,')) 'The Overview ready message scopes coverage to verified Claude apps.'
            $clientResult.Message = 'No running Claude Desktop or CLI sessions were found.'
            $lastResult.SetValue($window, $clientResult)
            $null = $redraw.Invoke($window, $null)
            $hasConsole = [IO.File]::Exists($ui.Data.ConsolePath)
            $cachedHeadline = if ($hasConsole) { 'Ready to launch Claude Code' } else { 'Guard console required' }
            Assert-Case ($cliButton.IsEnabled -eq $hasConsole -and -not $desktopButton.IsEnabled -and $headline.Text -ceq $cachedHeadline) 'A cached stop result preserves CLI-only readiness subject to the Guard console being present.'
        }
    }
    $prefs.Language = 'zh'
    $null = $pageLocalize.Invoke($overview, $null)
    Assert-Case ($cliHint.Text -like '*claude.exe*' -and $cliHint.Text -notlike '*could not be verified*') 'Overview renders PATH rejection guidance in Chinese.'
    $prefs.Language = 'en'
    $null = $pageLocalize.Invoke($overview, $null)

    $compatibleStatus = [pscustomobject]@{
        Ok = $true; Ready = $true; CanRepair = $false; CanConfigure = $true; ExitCode = 0
        Route = 'VPN route verified'; Firewall = 'Effective blocks verified'; Claude = 'Not checked'
        ExitStatus = 'Verified'; TimeZoneStatus = 'Matched'; Message = 'Fixture Overview status'
        DesktopReady = $true; CliReady = $true; CliDiscovery = 'Verified'; RegionalStatus = 'Allowed'
        WindowsDisplayLanguage = 'zh-SG'; WindowsUiResourceLanguage = 'zh-SG'
        RegionalMessage = 'Windows uses the Singapore Chinese display language.'
    }
    $compatibleResult = $readResult.Invoke($null, [System.Management.Automation.PSObject[]]@($compatibleStatus))
    $null = $update.Invoke($overview, [object[]]@($compatibleResult, $null, $null, $true, $null, $null, $false))
    Assert-Case (
        $desktopButton.IsEnabled -and $cliButton.IsEnabled -and
        $regionalSummary.Text -like '*Singapore Chinese*zh-SG*' -and
        $details.Text -like '*Windows uses the Singapore Chinese display language.*'
    ) 'Overview shows the actual display language when Singapore compatibility allows a verified launch.'

    $ready.DesktopReady = $false
    $ready.CliReady = $true
    $ready.Ready = $false
    $ready.CanConfigure = $true
    $ready.Route = 'VPN route verified'
    $ready.Firewall = 'Setup required'
    $null = $update.Invoke($overview, [object[]]@($ready, $null, $null, $true, $null, $null, $false))
    Assert-Case ($configureButton.IsEnabled -and -not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled) 'CLI-only Overview offers firewall setup before allowing a launch.'
    $ready.Firewall = 'Repair required'
    $ready.CanRepair = $true
    $null = $update.Invoke($overview, [object[]]@($ready, $null, $null, $true, $null, $null, $false))
    Assert-Case (-not $desktopButton.IsEnabled -and $cliButton.IsEnabled) 'CLI-only repair is available through the guarded CLI entry point without enabling Desktop.'
    $ready.Firewall = 'Effective blocks verified'
    $ready.CanRepair = $false
    $ready.ExitStatus = 'Policy mismatch'
    $null = $update.Invoke($overview, [object[]]@($ready, $null, $null, $true, $null, $null, $false))
    Assert-Case (-not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled -and $headline.Text -like '*exit policy mismatch*') 'Overview exit rejection disables launching the verified CLI.'
    $alertButton = $pageType.GetField('alertButton', $instanceNonPublic).GetValue($overview)
    Assert-Case ($alertButton.Content -ceq 'Open exit policy') 'A policy mismatch offers the configured policy.'
    $ready.ExitStatus = 'Probe failed'
    $null = $update.Invoke($overview, [object[]]@($ready, $null, $null, $true, $null, $null, $false))
    Assert-Case ($headline.Text -like '*public exit probe failed*' -and $checkButton.IsEnabled -and $checkButton.Content -ceq 'Re-check') 'A probe failure offers a retry in the same Overview.'

    $launchFailure = $makeResult.Invoke($null, [object[]]@('Windows could not create process in job: Access is denied.'))
    $launchFailure.GuardReason = 'unavailable'
    $null = $update.Invoke($overview,[object[]]@($launchFailure,$null,$null,$true,$null,$null, $false))
    Assert-Case ($headline.Text -ceq 'Windows could not start the guarded application' -and $details.Text -like '*Access is denied*' -and $subtitle.Text -like '*Windows error*' -and -not $desktopButton.IsEnabled) 'An OS launch rejection shows its real reason rather than claiming the VPN is down.'
    $launchFailure.GuardReason = 'capacity'
    $null = $update.Invoke($overview,[object[]]@($launchFailure,$null,$null,$true,$null,$null, $false))
    $adapterStatus = $pageType.GetField('valAdapterMain', $instanceNonPublic).GetValue($overview)
    Assert-Case ($headline.Text -ceq 'Guard could not start another session' -and $adapterStatus.Text -ceq 'Unchecked' -and
        -not $desktopButton.IsEnabled) 'A capacity rejection keeps the untested VPN route unchecked and prevents Desktop launch.'

    $observed = $makeResult.Invoke($null, [object[]]@('Desktop is owned by a verified Guard session.'))
    $observed.Ok = $true
    $observed.RunningClaudeCount = 13
    $observed.DesktopReady = $true
    $observed.CliReady = $true
    $observed.VerifiedDesktopSession = $true
    $observed.Route = 'VPN route verified'
    $observed.Firewall = 'Effective blocks verified'
    $observed.ExitStatus = 'Verified'
    $observed.TimeZoneStatus = 'Matched'
    $null = $update.Invoke($overview, [object[]]@($observed,$null,$null,$true,$null,$null, $false))
    Assert-Case ($headline.Text -ceq 'Claude Desktop is guarded by another Guard instance' -and $desktopButton.IsEnabled -and
        $desktopButton.Content -ceq 'Show Claude Desktop' -and $cliButton.IsEnabled -and
        $alertButton.Visibility.ToString() -ceq 'Collapsed') 'An authenticated peer Desktop can be focused and does not block new CLI terminals.'

    $observed.SessionMonitored = $true
    $lastResult.SetValue($window, $observed)
    $activeMode.SetValue($window, 'Launch')
    $null = $redraw.Invoke($window, $null)
    $trayDesktop = $windowType.GetField('trayOpenDesktopItem', $instanceNonPublic).GetValue($window)
    $trayCli = $windowType.GetField('trayOpenCliItem', $instanceNonPublic).GetValue($window)
    $hasConsole = [IO.File]::Exists($ui.Data.ConsolePath)
    Assert-Case ($desktopButton.IsEnabled -and $trayDesktop.Enabled -and $trayDesktop.Text -ceq 'Show Claude Desktop' -and
        $cliButton.IsEnabled -eq $hasConsole -and $trayCli.Enabled -eq $hasConsole) 'The active Desktop monitor and its tray allow the same verified actions.'

    $null = $update.Invoke($overview, [object[]]@($observed, 'Launch', $null, $true, $null, $null, $true))
    Assert-Case (-not $desktopButton.IsEnabled -and $cliButton.IsEnabled) 'A pending Desktop focus blocks a duplicate focus without blocking CLI.'
    $null = $update.Invoke($overview, [object[]]@($observed, 'Configure', $null, $true, $null, $null, $false))
    Assert-Case (-not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled) 'Firewall configuration blocks both launch actions even with a previously verified session.'

    $observed.VerifiedDesktopSession = $false
    $null = $update.Invoke($overview, [object[]]@($observed, 'Adopt', $null, $true, $null, $null, $false))
    Assert-Case (-not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled) 'An adopted external session without verified Desktop job ownership cannot admit concurrent launches.'
    $observed.SessionMonitored = $false
    $null = $update.Invoke($overview, [object[]]@($observed,$null,$null,$true,$null,$null, $false))
    Assert-Case ($headline.Text -like '*monitoring unverified*') 'An unowned running process never receives the verified Desktop status.'

    $observed.VerifiedStudioOnly = $true
    $observed.Ready = $true
    $null = $update.Invoke($overview, [object[]]@($observed, $null, $null, $true, $null, $null, $false))
    Assert-Case ($headline.Text -ceq 'Claude Code is guarded' -and $desktopButton.IsEnabled -and
        $desktopButton.Content -ceq 'Launch Claude Desktop' -and $cliButton.IsEnabled) 'Verified concurrent CLI sessions permit more CLI terminals and a first Desktop launch.'
    $observed.VerifiedStudioOnly = $false
    $observed.Ready = $false
    $observed.VerifiedDesktopSession = $true
    $observed.Ok = $false
    $observed.ExitStatus = 'Probe failed'
    $null = $update.Invoke($overview, [object[]]@($observed,$null,$null,$true,$null,$null, $false))
    Assert-Case ($headline.Text -like '*public exit probe failed*' -and -not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled) `
        'Verified ownership never hides or bypasses an independent exit verification failure.'
    $activeMode.SetValue($window, $null)

    $identityFailure = $makeResult.Invoke($null, [object[]]@('Windows could not verify the path of a running Claude process.'))
    $identityFailure.ProcessIdentityFailure = $true
    $identityFailure.ShutdownStatus = 'Unconfirmed'
    $routeLabel = $pageType.GetField('valAdapterMain', $instanceNonPublic).GetValue($overview)
    $cells = $pageType.GetField('cells', $instanceNonPublic).GetValue($overview)
    $tunnelReading = $cells[3].GetType().GetField('value', $instanceNonPublic).GetValue($cells[3])
    $null = $update.Invoke($overview, [object[]]@($identityFailure, $null, $null, $true, $null, $null, $false))
    Assert-Case ($headline.Text -ceq 'Claude process identity could not be verified' -and
        $subtitle.Text -like '*whether every Claude process stopped*' -and $routeLabel.Text -ceq 'Unchecked' -and
        $checkButton.IsEnabled -and $checkButton.Content -ceq 'Re-check' -and -not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled) `
        'Overview shows a process identity failure and unconfirmed shutdown without claiming the VPN disconnected.'

    $firewallMessage = 'The recorded Windows Firewall rules no longer cover every required application and interface.'
    $firewallFailure = $makeResult.Invoke($null, [object[]]@($firewallMessage))
    $firewallFailure.GuardReason = 'firewall-coverage'
    $firewallFailure.Route = 'VPN route verified'
    $firewallFailure.VpnName = 'Fixture Tunnel'
    $firewallFailure.ShutdownStatus = 'Confirmed'
    $firewallLabel = $cells[5].GetType().GetField('value', $instanceNonPublic).GetValue($cells[5])
    $null = $update.Invoke($overview, [object[]]@($firewallFailure, $null, $null, $true, $null, $null, $false))
    Assert-Case ($headline.Text -like '*firewall coverage incomplete*' -and $firewallLabel.Text -ceq 'Coverage incomplete' -and
        $tunnelReading.Text -ceq 'Full tunnel verified' -and $adapterStatus.Text -ceq 'Fixture Tunnel' -and
        $pageType.GetField('detailsButton', $instanceNonPublic).GetValue($overview).Visibility.ToString() -ceq 'Visible' -and
        $details.Text.Contains($firewallMessage) -and
        -not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled) `
        'Overview shows the firewall cutoff and the verified VPN while both launch controls stay blocked.'

    $firewallFailure.Route = 'Not checked'
    $firewallFailure.VpnName = ''
    $null = $update.Invoke($overview, [object[]]@($firewallFailure, $null, $null, $true, $null, $null, $false))
    Assert-Case ($headline.Text -like '*firewall coverage incomplete*' -and $tunnelReading.Text -ceq 'Unchecked' -and
        $adapterStatus.Text -ceq 'Unchecked' -and -not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled) `
        'An unchecked route stays neutral when firewall coverage failed.'

    $routeFailure = $makeResult.Invoke($null, [object[]]@('The Internet route no longer uses the saved VPN.'))
    $routeFailure.Route = 'Unverified'
    $null = $update.Invoke($overview, [object[]]@($routeFailure, $null, $null, $true, $null, $null, $false))
    Assert-Case ($headline.Text -like '*VPN / TUN route could not be verified*' -and $routeLabel.Text -ceq 'Route unverified' -and
        $details.Text.Contains($routeFailure.Message) -and $tunnelReading.Text -ceq 'Route unverified' -and -not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled) `
        'A failed VPN check keeps its own blocked status and exact route error.'

    $ready.DesktopReady = $true
    $ready.CanRepair = $true
    $ready.Firewall = 'Repair required'
    $faultCases = @(
        @{ Name = 'a known route fault'; Route = 'Unverified'; Proxy = 'None'; Exit = 'Not checked'; Title = 'VPN / TUN route could not be verified' }
        @{ Name = 'an explicit proxy conflict'; Route = 'VPN route verified'; Proxy = 'AutoDetect'; Exit = 'Not checked'; Title = 'Windows system proxy conflict' }
        @{ Name = 'a policy rejection'; Route = 'VPN route verified'; Proxy = 'None'; Exit = 'Policy mismatch'; Title = 'Public exit policy mismatch' }
        @{ Name = 'a failed exit probe'; Route = 'VPN route verified'; Proxy = 'None'; Exit = 'Probe failed'; Title = 'Public exit probe failed' }
    )
    foreach ($fault in $faultCases) {
        $ready.Route = $fault.Route
        $ready.ProxyIssue = $fault.Proxy
        $ready.ExitStatus = $fault.Exit
        $null = $update.Invoke($overview, [object[]]@($ready, $null, $null, $true, $null, $null, $false))
        $verdict = $pageType.GetField('statusChipText', $instanceNonPublic).GetValue($overview)
        Assert-Case (-not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled -and $verdict.Text -ceq 'Launch blocked' -and
            $headline.Text -ceq $fault.Title) "Overview names the fault and blocks both launch controls with CanRepair and $($fault.Name)."
    }
    $ready.ExitStatus = 'Not checked'
    $ready.Firewall = 'Unverified'
    $null = $update.Invoke($overview, [object[]]@($ready, $null, $null, $true, $null, $null, $false))
    Assert-Case (-not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled) 'A generic repair flag cannot enable launch without repairable firewall coverage.'

    $ready.CanRepair = $false
    $ready.Firewall = 'Effective blocks verified'
    $ready.ExitStatus = 'Verified'
    $ready.TimeZoneStatus = 'Mismatch'
    $ready.ExitTimeZone = 'Tokyo Standard Time'
    $null = $update.Invoke($overview, [object[]]@($ready, $null, $null, $true, $null, $null, $false))
    $blockedWithoutRecovery = -not $desktopButton.IsEnabled -and -not $cliButton.IsEnabled
    $null = $update.Invoke($overview, [object[]]@($ready, $null, 'Auto', $true, $null, $null, $false))
    Assert-Case ($blockedWithoutRecovery -and $desktopButton.IsEnabled -and $cliButton.IsEnabled) 'Both clients can use explicitly selected time-zone recovery after verified firewall and exit checks.'
} finally {
    if ($null -ne $window) {
        $activeMode.SetValue($window, $null)
        $window.Close()
    }
    $prefs.Language = $oldLanguage
}

Write-Output "$script:Checks offline exit-policy, event-watcher, CLI, and Overview checks passed."
