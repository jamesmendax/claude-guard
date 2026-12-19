#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Add-Type -Path (Join-Path $PSScriptRoot 'CliProcessJob.cs')
$type = [ClaudeGuardNative.CliProcessJob]
$fields = [Reflection.BindingFlags]'Instance,NonPublic'
$arrivalCount = $type.GetField('admissions', $fields)
$exitIds = $type.GetField('exitedProcessIds', $fields)
$accounting = $type.GetMethod('ReadAccounting', $fields)
$complete = $type.GetMethod('HasCompleteExitReceipts', $fields)

# The fixture exits immediately on its own. StopAndConfirm is only called on the empty job.
$job = [ClaudeGuardNative.CliProcessJob]::new()
try {
    $job.StartSuspended((Join-Path ([Environment]::SystemDirectory) 'cmd.exe'), '/d /c exit 0', $env:TEMP, $false)
    $liveAccounting = $accounting.Invoke($job, $null)
    $job.Resume()
    if (-not $job.Root.WaitForExit(10000)) { throw 'The local fixture did not exit on its own.' }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $active = $job.GetActiveProcessCount()
        if ($active -eq 0 -and $exitIds.GetValue($job).Contains($job.Root.Id)) { break }
        Start-Sleep -Milliseconds 20
    } while ($clock.ElapsedMilliseconds -lt 5000)
    if ($active -ne 0 -or -not $exitIds.GetValue($job).Contains($job.Root.Id)) { throw 'Missing actual Windows job exit receipt.' }

    # Model the documented loss of a NEW_PROCESS notification while keeping the true exit packet.
    $arrivalCount.SetValue($job, [uint32]0)
    $job.StopAndConfirm(200)
    'PASS an exact kernel exit receipt and a signaled root confirm a lost arrival notification'

    # An unsignaled retained handle must win even when all exit receipts have arrived.
    $pending = $type.GetField('members', $fields).GetValue($job)
    $finishedAccounting = $accounting.Invoke($job, $null)
    $pending.Add($job.Root.Id, $null) # simulate a denied OpenProcess after polling the private port
    if (-not $complete.Invoke($job, [object[]]@($finishedAccounting))) {
        throw 'A missing handle with a matching positive exit receipt should be resolved.'
    }
    if ($complete.Invoke($job, [object[]]@($liveAccounting))) {
        throw 'Complete exit notices cannot override positive active process accounting.'
    }
    $null = $pending.Remove($job.Root.Id)
    $pending.Add($PID, $null) # this runner is outside the fixture job
    if ($complete.Invoke($job, [object[]]@($finishedAccounting))) {
        throw 'The receipt for the fixture must not cover an unrelated pending identity.'
    }
    $null = $pending.Remove($PID)
    'PASS a denied identity requires its own job exit and zero live members'

    $wait = [Threading.ManualResetEvent]::new($false)
    try {
        $pending.Add($job.Root.Id, $wait.SafeWaitHandle)
        $failure = $null
        try { $job.StopAndConfirm(80) } catch { $failure = $_.Exception.GetBaseException() }
        if ($failure -isnot [TimeoutException] -or $failure.Message -notmatch 'pending identities=1') {
            throw 'The fallback skipped a retained handle that was still unsignaled.'
        }
        'PASS incomplete handle evidence remains unconfirmed with complete exit notices'
    } finally {
        $null = $pending.Remove($job.Root.Id)
        $wait.Dispose()
    }

    $exitIds.GetValue($job).Clear()
    $failure = $null
    try { $job.StopAndConfirm(80) } catch { $failure = $_.Exception.GetBaseException() }
    if ($failure -isnot [TimeoutException] -or $failure.Message -notmatch 'active=0, total=1, arrival notices=0, distinct exit notices=0') {
        throw 'An empty job without either form of complete evidence must remain unconfirmed.'
    }
    'PASS missing arrival and exit evidence remains unconfirmed even after the root exited'
} finally { $job.Dispose() }
