#Requires -Version 5.1
param([ValidateSet('Driver','Disconnect','NaturalExit','QueryFailure')][string]$Scenario = 'Driver')
$ErrorActionPreference = 'Stop'
$systemDir = [Environment]::SystemDirectory
$windowsShell = Join-Path $systemDir 'WindowsPowerShell\v1.0\powershell.exe'
$fixture = Join-Path (Split-Path $PSScriptRoot) 'tests\cli-process-tree-fixture.ps1'

function Assert-Tree([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

if ($Scenario -ne 'Driver') {
    . (Join-Path $PSScriptRoot 'ApplicationInventory.ps1')
    . (Join-Path $PSScriptRoot 'NativeSession.ps1')
    . (Join-Path $PSScriptRoot 'NativeGuard.ps1')
    Initialize-GuardApplicationInterop
    Add-Type -Path (Join-Path $PSScriptRoot 'CliProcessJob.cs')
    Add-Type -Path (Join-Path (Split-Path $PSScriptRoot) 'tests\ConsoleHostWitness.cs')
    $directory = $env:GUARD_TREE_TEST_DIRECTORY
    $cmdPath = Join-Path $systemDir 'cmd.exe'
    $script:treeState = [pscustomobject]@{ OwnerSid = 'fixture'; VpnGuid = [guid]::NewGuid(); Rules = @() }
    $contextFixture = [pscustomobject]@{
        Desktop = [pscustomobject]@{ Path = $cmdPath }
        Inventory = [pscustomobject]@{ Programs = @($cmdPath); Packages = @() }
        Adapters = @()
    }
    $realStart = ${function:Start-GuardNativeCli}
    function Start-GuardNativeCli([string]$Path, [string[]]$Arguments) {
        $script:cliJob = & $realStart $Path $Arguments
        if ($Scenario -ne 'NaturalExit') {
            $wrapper = [pscustomobject]@{ Root = $script:cliJob.Root }
            $wrapper | Add-Member ScriptMethod GetActiveProcessCount { $script:cliJob.GetActiveProcessCount() }
            $wrapper | Add-Member ScriptMethod StopAndConfirm {
                param($timeout)
                try {
                    if ($Scenario -eq 'QueryFailure') { throw 'Fixture job accounting unavailable.' }
                    $script:cliJob.StopAndConfirm($timeout)
                } finally {
                    # Zero-time waits on handles captured before the trip, immediately upon return
                    # from the production stop method and before kill-on-close can affect the result.
                    $alive = foreach ($entry in $script:witnesses.GetEnumerator()) {
                        if (-not $entry.Value.WaitForExit(0)) { $entry.Key }
                    }
                    [IO.File]::WriteAllText((Join-Path $directory 'live-at-return'), ($alive -join ','))
                }
            }
            $wrapper | Add-Member ScriptMethod Dispose {
                try { $script:cliJob.Dispose() }
                finally { foreach ($witness in $script:witnesses.Values) { $witness.Dispose() } }
            }
            return $wrapper
        }
        $script:cliJob
    }
    function Enter-GuardNativeMutex { [Threading.Mutex]::new($true) }
    function Assert-GuardNoDailyPolicy {}
    function Read-GuardNativeState { $script:treeState }
    function Get-GuardNativeContext { $contextFixture }
    function Get-GuardNativeClientProcesses {
        if ($script:cliJob -and -not $script:cliJob.Root.HasExited) {
            [pscustomobject]@{ Id = $script:cliJob.Root.Id; Path = $cmdPath }
        }
    }
    function Assert-GuardProfiles {}
    function Assert-GuardNativeCoverage {}
    function New-GuardNetworkWatcher {}
    function Get-GuardExitPolicy {}
    function Confirm-GuardSessionExit {}
    function Get-GuardStartupTimeZone { [pscustomobject]@{ TimeZoneStatus = 'Matched' } }
    function Start-GuardSessionZone {}
    function Restore-GuardSessionZone {}
    function Get-GuardNativeFingerprint { 'fixture' }
    function Publish-GuardMonitoring {}
    function Wait-GuardMonitorTick {
        if ($script:cliJob.Root.HasExited -and $script:cliJob.GetActiveProcessCount() -gt 0) {
            [IO.File]::WriteAllText((Join-Path $directory 'monitor-after-root'), 'observed')
        }
        if ([IO.File]::Exists((Join-Path $directory 'disconnect'))) {
            $script:witnesses = [ordered]@{ Cmd = [Diagnostics.Process]::GetProcessById($script:cliJob.Root.Id) }
            $null = $script:witnesses.Cmd.Handle
            foreach ($name in @('Root','Leaf','Inner')) {
                $record = [IO.File]::ReadAllText((Join-Path $directory $name)).Split(' ')
                $witness = [Diagnostics.Process]::GetProcessById([int]$record[0])
                $null = $witness.Handle
                $script:witnesses[$name] = $witness
                Assert-Tree ($witness.StartTime.ToUniversalTime().ToFileTimeUtc() -eq [long]$record[1]) "The $name fixture identity changed."
            }
            $consoleHosts = [ConsoleHostWitness]::Capture([int[]]@($script:witnesses.Values | ForEach-Object Id))
            foreach ($consoleHost in $consoleHosts) { $script:witnesses["conhost-$($consoleHost.Id)"] = $consoleHost }
            [Console]::WriteLine("observed console hosts $($consoleHosts.Count)")
            throw (New-GuardExitFailure 'Fixture disconnect.' 'TCP' 1)
        }
        [Threading.Thread]::Sleep(25)
        $false
    }
    # Pass a space-free encoded command to cmd.exe so all descendant fixture paths can contain spaces.
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('& $env:GUARD_TREE_TEST_SCRIPT -Role Root; exit $LASTEXITCODE'))
    try {
        $result = Invoke-GuardNativeDesktop -Cli -Arguments @('/d','/c',$windowsShell,'-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-EncodedCommand',$encoded)
        Assert-Tree ($Scenario -eq 'NaturalExit' -and $result.Ok -and $result.ExitCode -eq 37) 'Guard lost the CLI exit code or ended monitoring early.'
        exit $result.ExitCode
    } catch {
        $status = $_.Exception.Data['ShutdownStatus']
        if ($Scenario -eq 'NaturalExit' -or $_.Exception.Message -notlike '*Fixture disconnect*' -or
            $_.Exception.Data['ExitFailureStage'] -cne 'TCP') { throw }
        $expected = if ($Scenario -eq 'Disconnect') { 'Confirmed' } else { 'Unconfirmed' }
        Assert-Tree ($status -ceq $expected) "Guard returned '$status', expected '$expected'."
        [Console]::WriteLine("shutdown $status")
        exit 0
    }
}

function Wait-TreeFile([string]$Path, $HostProcess) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($Path)) {
        if ($HostProcess.HasExited -or $clock.Elapsed.TotalSeconds -gt 30) { throw "Guard did not reach $([IO.Path]::GetFileName($Path))." }
        [Threading.Thread]::Sleep(25)
    }
}

Add-Type -Path (Join-Path $PSScriptRoot 'CliProcessJob.cs')
$emptyJob = [ClaudeGuardNative.CliProcessJob]::new()
try {
    Assert-Tree ($emptyJob.GetActiveProcessCount() -eq 0) 'A new, unused Windows job should contain no processes.'
    $failure = $null
    try { $emptyJob.StopAndConfirm(100) } catch { $failure = $_.Exception.GetBaseException() }
    Assert-Tree ($failure.Message -like '*did not verify CLI job membership*') 'An empty job with no verified root falsely confirmed shutdown.'
    Write-Output "PASS MissingMembership ($($PSVersionTable.PSVersion))"
} finally { $emptyJob.Dispose() }
$currentHost = [Diagnostics.Process]::GetCurrentProcess()
try { $hostExe = $currentHost.MainModule.FileName } finally { $currentHost.Dispose() }
$controlInfo = [Diagnostics.ProcessStartInfo]::new($windowsShell, '-NoProfile -NonInteractive -Command "[Threading.Thread]::Sleep(240000)"')
$controlInfo.UseShellExecute = $false
$controlInfo.CreateNoWindow = $true
$control = [Diagnostics.Process]::Start($controlInfo)
try {
    foreach ($test in @('Disconnect','NaturalExit','QueryFailure')) {
        $directory = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ("Guard CLI test " + [guid]::NewGuid().ToString('N')))).FullName
        $children = @{}
        $start = [Diagnostics.ProcessStartInfo]::new($hostExe, "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$PSCommandPath`" -Scenario $test")
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.EnvironmentVariables['GUARD_TREE_TEST_DIRECTORY'] = $directory
        $start.EnvironmentVariables['GUARD_TREE_TEST_SCRIPT'] = $fixture
        if ($start.PSObject.Properties['StandardInputEncoding']) {
            $start.StandardInputEncoding = [Text.Encoding]::ASCII
            $guardHost = [Diagnostics.Process]::Start($start)
        } else {
            # .NET Framework can write a BOM when Process.Start creates its stdin
            # writer, before a caller can write to BaseStream.
            $previousEncoding = [Console]::InputEncoding
            try {
                [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
                $guardHost = [Diagnostics.Process]::Start($start)
            } finally { [Console]::InputEncoding = $previousEncoding }
        }
        $stdout = $guardHost.StandardOutput.ReadToEndAsync()
        $stderr = $guardHost.StandardError.ReadToEndAsync()
        try {
            Wait-TreeFile (Join-Path $directory 'Root') $guardHost
            $inputBytes = [Text.Encoding]::ASCII.GetBytes("input-from-driver`r`n")
            $pipe = $guardHost.StandardInput.BaseStream
            $pipe.Write($inputBytes, 0, $inputBytes.Length)
            $pipe.Flush()
            $pipe.Close()
            foreach ($role in @('Root','Intermediate','Leaf','Inner')) {
                $path = Join-Path $directory $role
                Wait-TreeFile $path $guardHost
                $record = [IO.File]::ReadAllText($path).Split(' ')
                $child = [Diagnostics.Process]::GetProcessById([int]$record[0])
                $null = $child.Handle
                Assert-Tree ($child.StartTime.ToUniversalTime().ToFileTimeUtc() -eq [long]$record[1]) "Fixture identity changed for $role."
                $children[$role] = $child
            }
            [IO.File]::WriteAllText((Join-Path $directory 'release-Intermediate'), 'exit')
            Assert-Tree ($children.Intermediate.WaitForExit(5000) -and !$children.Leaf.HasExited -and !$children.Inner.HasExited) 'The intermediate parent must exit while both descendants stay alive.'
            if ($test -eq 'NaturalExit') {
                [IO.File]::WriteAllText((Join-Path $directory 'release-Root'), 'exit')
                Wait-TreeFile (Join-Path $directory 'monitor-after-root') $guardHost
                Assert-Tree (!$guardHost.HasExited -and !$children.Leaf.HasExited -and !$children.Inner.HasExited) 'Monitoring stopped before the remaining descendants exited.'
                foreach ($role in @('Leaf','Inner')) { [IO.File]::WriteAllText((Join-Path $directory "release-$role"), 'exit') }
            } else {
                [IO.File]::WriteAllText((Join-Path $directory 'disconnect'), 'trip')
            }
            Assert-Tree ($guardHost.WaitForExit(10000)) "Guard did not finish $test."
            $exitCode = if ($test -eq 'NaturalExit') { 37 } else { 0 }
            Assert-Tree ($guardHost.ExitCode -eq $exitCode) "Guard host returned $($guardHost.ExitCode) during $test."
            foreach ($child in $children.Values) { Assert-Tree ($child.HasExited) "A fixture process survived $test." }
            Assert-Tree (!$control.HasExited) "The unrelated shell was stopped by $test."
            Assert-Tree ($stdout.Wait(3000)) "The fixture stdout pipe did not close after $test."
            Assert-Tree ($stderr.Wait(3000)) "The fixture stderr pipe did not close after $test."
            $lines = @($stdout.Result -split '\r?\n')
            if ($lines -cnotcontains 'fixture-out input-from-driver') {
                $echo = @($lines | Where-Object { $_.StartsWith('fixture-out ', [StringComparison]::Ordinal) })
                $detail = 'no fixture echo'
                if ($echo.Count) {
                    $prefix = $echo[0].Substring(0, [Math]::Min(40, $echo[0].Length))
                    $detail = 'fixture echo UTF-16LE bytes ' + [BitConverter]::ToString([Text.Encoding]::Unicode.GetBytes($prefix))
                }
                throw "The CLI stdin/stdout round trip failed during $test ($detail)."
            }
            Assert-Tree (($stderr.Result -split '\r?\n') -ccontains 'fixture-err') "The fixture stderr marker was missing after $test."
            if ($test -ne 'NaturalExit') {
                $expected = if ($test -eq 'Disconnect') { 'Confirmed' } else { 'Unconfirmed' }
                Assert-Tree ($stdout.Result -like "*shutdown $expected*") "Missing $expected result."
                $observed = [IO.File]::ReadAllText((Join-Path $directory 'live-at-return'))
                if ($test -eq 'QueryFailure') {
                    Assert-Tree ($observed -match '^Cmd,Root,Leaf,Inner(,conhost-\d+)*$') "Missing expected live descendants: '$observed'."
                } else {
                    Assert-Tree ($observed -ceq '') "A process handle was still unsignalled when termination returned: '$observed'."
                }
                Assert-Tree ($stdout.Result -match 'observed console hosts (\d+)') 'Console host observation missing.'
                Write-Output "Observed $($Matches[1]) fixture console hosts during $test."
            }
            Write-Output "PASS $test ($($PSVersionTable.PSVersion))"
        } finally {
            foreach ($child in @($guardHost) + @($children.Values)) {
                if (!$child.HasExited) { $child.Kill(); $null = $child.WaitForExit(3000) }
            }
            if ($stderr.Wait(3000) -and $guardHost.ExitCode -notin @(0,37)) { Write-Warning $stderr.Result }
            foreach ($child in @($guardHost) + @($children.Values)) { $child.Dispose() }
            foreach ($file in [IO.Directory]::GetFiles($directory)) { [IO.File]::Delete($file) }
            [IO.Directory]::Delete($directory)
        }
    }
} finally {
    if (!$control.HasExited) { $control.Kill(); $null = $control.WaitForExit(3000) }
    $control.Dispose()
}
