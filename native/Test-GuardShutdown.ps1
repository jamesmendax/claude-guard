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
