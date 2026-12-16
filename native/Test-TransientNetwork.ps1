# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
# Offline only. Run in a fresh Windows PowerShell process with TEMP on the test drive.
# The fixture never opens a socket, reads a policy file or launches a Guard executable.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
foreach ($folder in @([IO.Path]::GetTempPath(), $env:TEMP, $env:TMP)) {
    if ($folder -notmatch '^[A-Za-z]:\\' -or ![IO.Directory]::Exists($folder) -or
        ([IO.DirectoryInfo]::new($folder).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Use existing local temporary directories without redirection.'
    }
}
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'ExitProbe.cs') -Encoding UTF8 -Raw
Add-Type -TypeDefinition $source -ReferencedAssemblies 'System.dll','System.Core.dll','System.Web.Extensions.dll'
$probe = [ClaudeGuardNative.ExitProbe]
$privateStatic = [Reflection.BindingFlags]'NonPublic,Static'
$core = $probe.GetMethod('CheckWithPolicyCore', $privateStatic)
$failure = $probe.GetMethod('ProbeFailure', $privateStatic)
$wait = $probe.GetMethod('WaitForNetwork', $privateStatic)
$timeout = $probe.GetField('MonitorAttemptMs', $privateStatic).GetRawConstantValue()
$gap = $probe.GetField('MonitorRetryMs', $privateStatic).GetRawConstantValue()
$policy = [ClaudeGuardNative.ExitPolicy]::CreateDefault()
$policy.Enabled = $true
$policy.AllowedIpv4s = @('192.0.2.42')
$policy.AllowedCountries = @('JP')
$clock = [Diagnostics.Stopwatch]
$none = [Threading.CancellationToken]::None
$checks = 0
function Assert-Offline([bool]$Condition, [string]$Reason) {
    if (!$Condition) { throw $Reason }
    $script:checks++
}
function Get-Sample([string]$Kind) {
    $stage = 'TLS'
    $reset = [Net.Sockets.SocketException]::new([int][Net.Sockets.SocketError]::ConnectionReset)
    switch ($Kind) {
        'ok' {return $probe::ParseTrace('example.invalid', "ip=192.0.2.42`nloc=JP", 20)}
        'slow' {return $probe::ParseTrace('example.invalid', "ip=192.0.2.42`nloc=JP", ($timeout - 1))}
        'late' {return $probe::ParseTrace('example.invalid', "ip=192.0.2.42`nloc=JP", $timeout)}
        'wrong' {return $probe::ParseTrace('example.invalid', "ip=192.0.2.43`nloc=JP", 20)}
        'country' {return $probe::ParseTrace('example.invalid', "ip=192.0.2.42`nloc=US", 20)}
        'timeout' {$fault = [TimeoutException]::new(); $stage = 'TCP'}
        'dns' {$fault = [Net.Sockets.SocketException]::new([int][Net.Sockets.SocketError]::TryAgain); $stage = 'DNS'}
        'reset' {$fault = [IO.IOException]::new('interrupted', $reset)}
        'wrappedReset' {$fault = [Security.Authentication.AuthenticationException]::new('TLS', $reset)}
        'wrappedTimeout' {$fault = [Security.Authentication.AuthenticationException]::new('TLS', [TimeoutException]::new())}
        'certificate' {$fault = [Security.Authentication.AuthenticationException]::new('rejected', $reset)}
        'authentication' {$fault = [Security.Authentication.AuthenticationException]::new('handshake')}
        'binding' {$fault = [InvalidOperationException]::new('changed identity'); $stage = 'Bind'}
        'http503' {
            $stage = 'HTTP'
            try { $null = $probe::ExtractHttp200Body("HTTP/1.1 503 Unavailable`r`n`r`n") }
            catch { $fault = $_.Exception.GetBaseException() }
            Assert-Offline ($fault -is [IO.IOException]) 'HTTP 503 was not rejected.'
        }
        default {throw "Unknown sample $Kind"}
    }
    $failure.Invoke($null, [object[]]@($fault, ($Kind -eq 'certificate'), $stage, 'example.invalid', 20, 'fixture'))
}
function Invoke-Samples([string[]]$Series, [int]$Delay = 0, [Threading.CancellationToken]$Token = $none) {
    $script:calls = 0
    $attempt = [Func[int,ClaudeGuardNative.ExitProbeResult]]{
        param([int]$Number)
        $script:calls++
        $sample = Get-Sample $Series[[Math]::Min($Number - 1, $Series.Length - 1)]
        if ($Number -eq 1) { $script:firstFinished = $clock::GetTimestamp() }
        return $sample
    }
    $core.Invoke($null, [object[]]@($policy, $timeout, $true, $null, $Delay, $attempt, 0, $null, $true, $Token))
}
Assert-Offline ($timeout -eq 6000 -and $gap -eq 500 -and $policy.TransientFailureTolerance -eq 3) 'Unexpected retry budget.'
$elapsed = 3 * $timeout + 2 * $gap
Assert-Offline ($elapsed -eq 19000 -and 4000 + $elapsed -lt 30000) 'Unexpected retry window or no margin for the deadline.'
$third = Invoke-Samples @('late','late','slow')
Assert-Offline ($third.PolicyAllowed -and $calls -eq 3 -and $third.Attempts -eq 3 -and $third.LatencyMs -eq 5999) 'The third attempt lost part of its six-second allowance.'
Assert-Offline ($third.AttemptHistory -eq 'HTTP.Timeout,HTTP.Timeout,Policy.Verified') 'Expected two late replies followed by recovery.'
$expired = Invoke-Samples @('late')
Assert-Offline (!$expired.PolicyAllowed -and $calls -eq 3 -and $expired.AttemptHistory -eq 'HTTP.Timeout,HTTP.Timeout,HTTP.Timeout') 'A reply at the time limit was accepted.'
$ok = Invoke-Samples @('ok')
Assert-Offline ($ok.PolicyAllowed -and $calls -eq 1 -and $ok.AttemptStartedTicks -gt 0) 'Normal path repeated or missing timestamp.'
foreach ($name in 'timeout','dns','reset','wrappedReset','wrappedTimeout','http503','late') {
    $result = Invoke-Samples @($name,'ok')
    Assert-Offline ($result.PolicyAllowed -and $calls -eq 2 -and $result.Attempts -eq 2) "Recovery failed for $name."
    Assert-Offline ($result.AttemptStartedTicks -ge $firstFinished -and $result.AttemptHistory.EndsWith(',Policy.Verified')) "Lost retry timing for $name."
    $result = Invoke-Samples @($name)
    Assert-Offline (!$result.PolicyAllowed -and $calls -eq 3 -and $result.Attempts -eq 3) "Unbounded or premature stop for $name."
}
foreach ($name in 'wrong','country','certificate','authentication','binding') {
    $result = Invoke-Samples @($name,'ok')
    Assert-Offline (!$result.PolicyAllowed -and !$result.TransientFailure -and $calls -eq 1) "Retried fixed failure $name."
    $result = Invoke-Samples @('timeout',$name,'ok')
    Assert-Offline (!$result.PolicyAllowed -and $calls -eq 2) "Retried after definitive $name."
}
# A slow OS call can return an otherwise valid sample after its deadline.
# The elapsed monotonic time must take precedence over the sample's own latency.
$slow = [Func[int,ClaudeGuardNative.ExitProbeResult]]{
    param([int]$Number)
    if ($Number -eq 1) { [Threading.Thread]::Sleep(100) }
    return Get-Sample 'ok'
}
$recovered = $core.Invoke($null,[object[]]@($policy, 75, $true, $null, 0, $slow, 0, $null, $true, $none))
Assert-Offline ($recovered.Attempts -eq 2 -and $recovered.AttemptHistory -eq 'HTTP.Timeout,Policy.Verified') 'Late proof renewed the deadline.'
$manual = $probe::CheckWithProbe($policy, $false, 0, [Func[int,ClaudeGuardNative.ExitProbeResult]]{param([int]$Number) Get-Sample 'timeout'})
Assert-Offline ($manual.Attempts -eq 1 -and !$manual.PolicyAllowed) 'A single-shot diagnostic started retrying.'
$policy.TransientFailureTolerance = 5
$result = Invoke-Samples @('timeout')
Assert-Offline ($calls -eq 3 -and !$result.PolicyAllowed) 'Monitor cap exceeded.'
$policy.TransientFailureTolerance = 2
$result = Invoke-Samples @('timeout')
Assert-Offline ($calls -eq 2 -and !$result.PolicyAllowed) 'Lower saved limit ignored.'
$policy.TransientFailureTolerance = 3
$timer = $clock::StartNew()
$result = Invoke-Samples @('dns','ok') $gap
Assert-Offline ($result.PolicyAllowed -and $timer.ElapsedMilliseconds -ge ($gap - 20)) 'Retry gap skipped.'
$pending = [Threading.Tasks.TaskCompletionSource[int]]::new()
$expired = $false
try { $wait.Invoke($null,[object[]]@($pending.Task, 30, $none, 'synthetic DNS')) }
catch { $expired = $_.Exception.GetBaseException() -is [TimeoutException] }
Assert-Offline $expired 'A pending OS task escaped its timeout.'
foreach ($mode in 'lookup','delay') {
    $cancel = [Threading.CancellationTokenSource]::new()
    try {
        $timer.Restart()
        $cancel.CancelAfter(100)
        $cancelled = $false
        try {
            if ($mode -eq 'lookup') { $wait.Invoke($null,[object[]]@($pending.Task, $timeout, $cancel.Token, 'synthetic DNS')) }
            else { $null = Invoke-Samples @('dns','ok') $gap $cancel.Token }
        } catch { $cancelled = $_.Exception.GetBaseException() -is [OperationCanceledException] }
        Assert-Offline ($cancelled -and $timer.ElapsedMilliseconds -lt $gap) "Cancellation did not interrupt $mode."
    } finally { $cancel.Dispose() }
}
$pending.SetResult(0)
$invalid = $false
try { $null = $probe::CheckMonitorAsync($policy, '', 0, '', [Threading.CancellationToken]::new($true)) }
catch { $invalid = $_.Exception.GetBaseException() -is [InvalidOperationException] }
Assert-Offline $invalid 'Invalid source binding accepted.'
"PASS $checks offline assertions. No network, saved policy or account was used."
