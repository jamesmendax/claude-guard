#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$windowsPowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
if ($PSVersionTable.PSEdition -ne 'Desktop') {
    & $windowsPowerShell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $PSCommandPath
    if ($LASTEXITCODE -ne 0) { throw "The Windows PowerShell tests exited with code $LASTEXITCODE." }
    return
}

# Load the helper definitions. Only the process started below is eligible for this test.
. (Join-Path $PSScriptRoot 'ApplicationInventory.ps1')
Initialize-GuardApplicationInterop
$script:GuardShutdownConfirmSeconds = 2
$script:ProcessTableReads = 0
function Get-GuardProcessTable { $script:ProcessTableReads++ }

function Assert-ShutdownCase([bool]$Condition, [string]$Description) {
    if (-not $Condition) { throw "FAIL: $Description" }
    Write-Output "PASS: $Description"
}

function Test-ConcurrentExit($Control) {
    $info = [Diagnostics.ProcessStartInfo]::new($windowsPowerShell,
        '-NoProfile -NonInteractive -Command "[Console]::WriteLine(''ready''); [void][Console]::ReadLine(); [Threading.Thread]::Sleep(500)"')
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $child = [Diagnostics.Process]::Start($info)
    $handle = $null
    try {
        $ready = $child.StandardOutput.ReadLineAsync()
        if (-not $ready.Wait(15000) -or $ready.Result -cne 'ready') { throw 'The concurrent-exit fixture did not start.' }
        $created = [ClaudeGuardNative.ApplicationInterop]::ProcessCreation($child)
        # The exact process can be queried and waited on, but this handle cannot terminate it.
        $open = [ClaudeGuardNative.ApplicationInterop].GetMethod('OpenMatchingProcess',
            [Reflection.BindingFlags]'NonPublic,Static', $null, [type[]]@([int],[long],[uint32]), $null)
        $handle = $open.Invoke($null, [object[]]@([int]$child.Id, [long]$created, [uint32]0x101000))
        $failure = $null
        try { [ClaudeGuardNative.ApplicationInterop]::StopProcess($handle) }
        catch { $failure = $_.Exception.GetBaseException() }
        Assert-ShutdownCase ($failure -is [ComponentModel.Win32Exception] -and $failure.NativeErrorCode -eq 5 -and !$child.HasExited) 'Windows access denied remains an error while the exact process is still alive.'

        $child.StandardInput.WriteLine('exit')
        $child.StandardInput.Flush()
        $failure = $null
        try { [ClaudeGuardNative.ApplicationInterop]::StopProcess($handle) }
        catch { $failure = $_.Exception.GetBaseException() }
        Assert-ShutdownCase ($child.WaitForExit(3000) -and !$Control.HasExited) 'The exact child exited independently and its unrelated control survived.'
        if ($failure) { throw "The exact process signalled within the bounded wait but StopProcess reported $($failure.Message) (native error $($failure.NativeErrorCode))." }
        Assert-ShutdownCase $true 'Windows confirmed that the same process exited within the bounded wait.'
    } finally {
        if ($handle) { $handle.Dispose() }
        try {
            if (!$child.HasExited) { $child.Kill(); $null = $child.WaitForExit(2000) }
        } finally { $child.Dispose() }
    }
}

$startInfo = [Diagnostics.ProcessStartInfo]::new($windowsPowerShell,
    '-NoLogo -NoProfile -NonInteractive -Command "Start-Sleep -Seconds 60"')
$startInfo.UseShellExecute = $false
$startInfo.CreateNoWindow = $true
$fixture = [Diagnostics.Process]::Start($startInfo)
if (-not $fixture) { throw 'Windows did not start the idle process fixture.' }

$matchingHandle = $null
try {
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $actualOwner = [ClaudeGuardNative.ApplicationInterop]::ProcessOwner($fixture)
        $actualPath = [ClaudeGuardNative.ApplicationInterop]::ProcessPath($fixture)
        Assert-ShutdownCase ($actualOwner -ceq $owner.User.Value -and $actualPath -ieq $windowsPowerShell) 'The fixture is the exact idle process started by this Windows user.'
    } finally { $owner.Dispose() }

    $identity = [pscustomobject]@{
        Id = $fixture.Id
        SessionId = $fixture.SessionId
        Created = [ClaudeGuardNative.ApplicationInterop]::ProcessCreation($fixture)
    }
    $matchingHandle = [ClaudeGuardNative.ApplicationInterop]::OpenMatchingProcess($identity.Id, $identity.Created)
    Assert-ShutdownCase ($null -ne $matchingHandle -and
        [ClaudeGuardNative.ApplicationInterop]::IsMatchingProcessRunning($identity.Id, $identity.Created)) 'The exact process identity matches a running process.'

    $stale = [pscustomobject]@{
        Id = $identity.Id
        SessionId = $identity.SessionId
        Created = $identity.Created + [TimeSpan]::TicksPerSecond
    }
    $staleHandle = [ClaudeGuardNative.ApplicationInterop]::OpenMatchingProcess($stale.Id, $stale.Created)
    try {
        Assert-ShutdownCase ($null -eq $staleHandle -and
            -not [ClaudeGuardNative.ApplicationInterop]::IsMatchingProcessRunning($stale.Id, $stale.Created)) 'A matching process ID with the wrong creation time does not open a handle.'
    } finally { if ($staleHandle) { $staleHandle.Dispose() } }

    Stop-GuardRunningProcesses $null $fixture $stale
    Assert-ShutdownCase (-not $fixture.HasExited -and $script:ProcessTableReads -eq 0) 'The stale identity cannot stop the live fixture or trigger process enumeration.'
    Test-ConcurrentExit $fixture

    Stop-GuardRunningProcesses $null $fixture $identity
    Assert-ShutdownCase ($fixture.HasExited -and $script:ProcessTableReads -eq 1 -and
        -not [ClaudeGuardNative.ApplicationInterop]::IsMatchingProcessRunning($identity.Id, $identity.Created)) 'Stopping the exact identity returns after Windows confirms exit.'

    [ClaudeGuardNative.ApplicationInterop]::StopProcess($matchingHandle)
    Assert-ShutdownCase (-not [ClaudeGuardNative.ApplicationInterop]::IsMatchingProcessRunning($identity.Id, $identity.Created)) 'Rechecking and stopping an already exited process succeeds safely.'
} finally {
    if ($matchingHandle) { $matchingHandle.Dispose() }
    try {
        if (-not $fixture.HasExited) {
            $fixture.Kill()
            if (-not $fixture.WaitForExit(2000)) { throw 'The idle process fixture did not exit during cleanup.' }
        }
    } finally { $fixture.Dispose() }
}
