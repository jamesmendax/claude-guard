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

# Load the helper definitions. Only processes started by these fixtures are eligible for shutdown.
. (Join-Path $PSScriptRoot 'ApplicationInventory.ps1')
Initialize-GuardApplicationInterop
$script:GuardShutdownConfirmSeconds = 2
$script:ProcessTableReads = 0
function Get-GuardProcessTable { $script:ProcessTableReads++ }

function Assert-ShutdownCase([bool]$Condition, [string]$Description) {
    if (-not $Condition) { throw "FAIL: $Description" }
    Write-Output "PASS: $Description"
}

function Assert-SessionVerificationRejected([scriptblock]$Verification, [string]$ExpectedMessage, [string]$Description) {
    $failure = $null
    try { $null = & $Verification } catch { $failure = $_.Exception.GetBaseException() }
    Assert-ShutdownCase ($failure -is [InvalidOperationException] -and $failure.Message -like $ExpectedMessage) $Description
}

function Test-VerifiedSessionProcess($Identity, [string]$Path, [string]$OwnerSid) {
    $verified = [ClaudeGuardNative.ApplicationInterop]::OpenVerifiedSessionProcess(
        $Identity.Id, $Identity.Created, $Identity.SessionId, $Path, $OwnerSid)
    if (!$verified) { return $false }
    $verified.Dispose()
    $true
}

function Assert-PathlessSnapshot($Identity, [string]$ActualPath, [bool]$ExpectedMatch, [string]$Description) {
    $row = [pscustomobject]@{
        ProcessId = $Identity.Id; ParentProcessId = 0; Name = 'claude.exe'; SessionId = $Identity.SessionId
        CreationDate = [datetime]::FromFileTimeUtc($Identity.Created); ExecutablePath = $null
    }
    $inventory = [pscustomobject]@{ Programs = @($ActualPath, (Join-Path ([Environment]::SystemDirectory) 'claude.exe')) }
    function Get-GuardProcessTable { $row }
    $found = @(Get-GuardRunningProcesses $inventory)
    Assert-ShutdownCase ($found.Count -eq [int]$ExpectedMatch -and (!$ExpectedMatch -or $found[0].Path -ieq $ActualPath)) $Description
}

function Test-CoworkStartupCensus {
    $path = Join-Path ([Environment]::SystemDirectory) 'cowork-svc.exe'
    $row = [pscustomobject]@{
        ProcessId = 4123; ParentProcessId = 0; Name = 'cowork-svc.exe'; SessionId = 0
        CreationDate = $null; ExecutablePath = $null
    }
    $inventory = [pscustomobject]@{
        Programs = @($path, (Join-Path ([Environment]::SystemDirectory) 'claude.exe'))
        Services = @([pscustomobject]@{ Name = 'CoworkVMServiceStore'; Running = $false; Id = 0; Path = $path; ResolvedPath = $path })
    }
    $fresh = [pscustomobject]@{ Name = 'CoworkVMServiceStore'; Running = $true; Id = $row.ProcessId; Path = $path; ResolvedPath = $path }
    $starting = [pscustomobject]@{ Name = 'CoworkVMServiceStore'; Running = $false; Id = $row.ProcessId; Path = $path; ResolvedPath = $path }
    $state = [pscustomobject]@{ Queries = 0; RemainStarting = $false }
    function Get-GuardProcessTable { $row }
    # This fixture supplies records from the verified SCM reader, whose signature and path checks are exercised separately.
    function Get-GuardRegisteredCoworkServices {
        $state.Queries++
        if ($state.RemainStarting -or $state.Queries -eq 1) { $starting } else { $fresh }
    }

    $found = @(Get-GuardRunningProcesses $inventory)
    Assert-ShutdownCase ($found.Count -eq 1 -and $found[0].Id -eq $row.ProcessId -and $found[0].Path -ceq $path -and
        $state.Queries -eq 2) 'Inventory waits for fresh verified SCM to assign the pathless Cowork PID to a Running service.'

    $inventory.Services = @($fresh)
    $state.Queries = 0
    $found = @(Get-GuardRunningProcesses $inventory)
    Assert-ShutdownCase ($found.Count -eq 1 -and $found[0].Path -ceq $path -and $state.Queries -eq 0) 'A pathless Cowork PID already in the verified Running snapshot needs no startup retry.'

    $inventory.Services = @()
    $state.Queries = 0
    $state.RemainStarting = $true
    $failure = $null
    try { $null = @(Get-GuardRunningProcesses $inventory) } catch { $failure = $_.Exception.Message }
    Assert-ShutdownCase ($failure -like '*could not verify the path of a running Claude process*') 'A Cowork PID still in Starting state never receives a trusted path.'
    Assert-ShutdownCase ($state.Queries -gt 1) 'The startup read retries the unconfirmed service and then returns failure.'

    $state.Queries = 0
    $row.Name = 'claude.exe'
    $row.SessionId = 1
    $failure = $null
    try { $null = @(Get-GuardRunningProcesses $inventory) } catch { $failure = $_.Exception.Message }
    Assert-ShutdownCase ($failure -like '*could not verify the path of a running Claude process*') 'A pathless interactive Claude process still requires exact identity.'
    Assert-ShutdownCase ($state.Queries -eq 0) 'The Cowork startup retry never applies to an interactive Claude process.'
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

function Test-VerifiedRootExit($Control, [string]$OwnerSid) {
    $rootCommand = @'
$ProgressPreference = 'SilentlyContinue'
$exe = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$child = Start-Process -FilePath $exe -ArgumentList '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 60"' -WindowStyle Hidden -PassThru
[Console]::WriteLine($child.Id)
$child.Dispose()
[void][Console]::ReadLine()
'@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($rootCommand))
    $info = [Diagnostics.ProcessStartInfo]::new($windowsPowerShell, "-NoProfile -NonInteractive -EncodedCommand $encoded")
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $root = [Diagnostics.Process]::Start($info)
    $child = $verified = $null
    try {
        $ready = $root.StandardOutput.ReadLineAsync()
        $childId = 0
        if (-not $ready.Wait(15000) -or -not [int]::TryParse($ready.Result, [ref]$childId)) {
            throw 'The verified-root fixture did not start its child.'
        }
        $child = [Diagnostics.Process]::GetProcessById($childId)
        $identity = [pscustomobject]@{
            Id = $root.Id
            SessionId = $root.SessionId
            Created = [ClaudeGuardNative.ApplicationInterop]::ProcessCreation($root)
        }
        $verified = [ClaudeGuardNative.ApplicationInterop]::OpenVerifiedSessionProcess(
            $identity.Id, $identity.Created, $identity.SessionId, $windowsPowerShell, $OwnerSid)
        if (!$verified) { throw 'Windows did not verify the inert root before exit.' }
        $table = @(
            [pscustomobject]@{
                ProcessId = $child.Id; ParentProcessId = $identity.Id; SessionId = $child.SessionId
                CreationDate = [datetime]::FromFileTimeUtc([ClaudeGuardNative.ApplicationInterop]::ProcessCreation($child))
            }
            [pscustomobject]@{
                ProcessId = $Control.Id; ParentProcessId = $PID; SessionId = $Control.SessionId
                CreationDate = [datetime]::FromFileTimeUtc([ClaudeGuardNative.ApplicationInterop]::ProcessCreation($Control))
            }
        )
        function Get-GuardProcessTable { $table }

        $root.StandardInput.WriteLine('exit')
        $root.StandardInput.Flush()
        Assert-ShutdownCase ($root.WaitForExit(5000) -and $root.ExitCode -eq 0 -and !$child.HasExited) 'The verified root exits on its own while its process tree still has a live child.'
        $root.Dispose()
        $root = $null

        Stop-GuardRunningProcesses $null $null $identity $verified
        Assert-ShutdownCase ($child.HasExited -and !$Control.HasExited -and !$verified.IsClosed) 'The borrowed handle stops the exited root''s child, preserves the unrelated control, and stays open for its caller.'
    } finally {
        if ($verified) { $verified.Dispose() }
        foreach ($process in @($root, $child)) {
            if (!$process) { continue }
            try {
                if (!$process.HasExited) { $process.Kill(); $null = $process.WaitForExit(2000) }
            } finally { $process.Dispose() }
        }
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
        $ownerSid = $owner.User.Value
        $actualOwner = [ClaudeGuardNative.ApplicationInterop]::ProcessOwner($fixture)
        $actualPath = [ClaudeGuardNative.ApplicationInterop]::ProcessPath($fixture)
        Assert-ShutdownCase ($actualOwner -ceq $ownerSid -and $actualPath -ieq $windowsPowerShell) 'The fixture is the exact idle process started by this Windows user.'
    } finally { $owner.Dispose() }

    $identity = [pscustomobject]@{
        Id = $fixture.Id
        SessionId = $fixture.SessionId
        Created = [ClaudeGuardNative.ApplicationInterop]::ProcessCreation($fixture)
    }
    $matchingHandle = [ClaudeGuardNative.ApplicationInterop]::OpenMatchingProcess($identity.Id, $identity.Created)
    Assert-ShutdownCase ($null -ne $matchingHandle -and
        [ClaudeGuardNative.ApplicationInterop]::IsMatchingProcessRunning($identity.Id, $identity.Created)) 'The exact process identity matches a running process.'
    Assert-ShutdownCase (Test-VerifiedSessionProcess $identity $actualPath $ownerSid) 'Desktop accepts the live snapshot with the same creation time, session, path and owner.'

    Assert-SessionVerificationRejected {
        Test-VerifiedSessionProcess $identity $actualPath 'S-1-0-0'
    } '*another Windows user*' 'Desktop rejects a live exact process owned by a different Windows user.'
    Assert-SessionVerificationRejected {
        $unexpectedSession = [pscustomobject]@{
            Id = $identity.Id; Created = $identity.Created; SessionId = $identity.SessionId + 1
        }
        Test-VerifiedSessionProcess $unexpectedSession $actualPath $ownerSid
    } '*current interactive session*' 'Desktop rejects a live exact process in a different Windows session.'
    Assert-SessionVerificationRejected {
        Test-VerifiedSessionProcess $identity (Join-Path ([Environment]::SystemDirectory) 'cmd.exe') $ownerSid
    } '*verify the image*' 'Desktop rejects a live exact process with a different executable path.'
    Assert-PathlessSnapshot $identity $actualPath $true 'Inventory recovers an omitted executable path from the exact live process.'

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
    Assert-ShutdownCase (!(Test-VerifiedSessionProcess $stale $actualPath $ownerSid) -and !$fixture.HasExited) 'Desktop skips a recycled PID even when the live replacement has the same executable.'
    Assert-PathlessSnapshot $stale $actualPath $false 'Inventory skips a pathless snapshot if its PID now belongs to a different process.'

    Stop-GuardRunningProcesses $null $fixture $stale
    Assert-ShutdownCase (-not $fixture.HasExited -and $script:ProcessTableReads -eq 0) 'The stale identity cannot stop the live fixture or trigger process enumeration.'
    Test-CoworkStartupCensus
    Test-ConcurrentExit $fixture
    Test-VerifiedRootExit $fixture $ownerSid

    Stop-GuardRunningProcesses $null $fixture $identity
    Assert-ShutdownCase ($fixture.HasExited -and $script:ProcessTableReads -eq 1 -and
        -not [ClaudeGuardNative.ApplicationInterop]::IsMatchingProcessRunning($identity.Id, $identity.Created)) 'Stopping the exact identity returns after Windows confirms exit.'

    [ClaudeGuardNative.ApplicationInterop]::StopProcess($matchingHandle)
    Assert-ShutdownCase (-not [ClaudeGuardNative.ApplicationInterop]::IsMatchingProcessRunning($identity.Id, $identity.Created)) 'Rechecking and stopping an already exited process succeeds safely.'
    Assert-ShutdownCase (!(Test-VerifiedSessionProcess $identity $actualPath $ownerSid)) 'Desktop skips a snapshot whose original process has signaled exit.'
} finally {
    if ($matchingHandle) { $matchingHandle.Dispose() }
    try {
        if (-not $fixture.HasExited) {
            $fixture.Kill()
            if (-not $fixture.WaitForExit(2000)) { throw 'The idle process fixture did not exit during cleanup.' }
        }
    } finally { $fixture.Dispose() }
}
Assert-ShutdownCase (!(Test-VerifiedSessionProcess $identity $actualPath $ownerSid)) 'Desktop skips a snapshot after Windows releases the original PID.'
Assert-PathlessSnapshot $identity $actualPath $false 'Inventory skips an already exited pathless process without reporting an unverifiable live path.'
