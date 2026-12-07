#Requires -Version 5.1
param([ValidateSet('Driver','Disconnect','NaturalExit','QueryFailure','StudioCancel','StudioPrecancel','StudioNaturalExit')][string]$Scenario = 'Driver')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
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
    $natural = $Scenario -in @('NaturalExit','StudioNaturalExit')
    $studioRun = $studioStop = $null
    if ($Scenario -like 'Studio*') {
        $staticNonPublic = [Reflection.BindingFlags]'Static, NonPublic'
        $instanceNonPublic = [Reflection.BindingFlags]'Instance, NonPublic'
        $studioType = Add-Type -PassThru -WarningAction SilentlyContinue -Path (Join-Path $PSScriptRoot 'StudioCliRun.cs')
        $studioRun = $studioType.GetMethod('FromEnvironment', $staticNonPublic).Invoke($null, $null)
        $studioStop = [Delegate]::CreateDelegate([Func[bool]], $studioRun, $studioType.GetMethod('StopRequested', $instanceNonPublic))
        Assert-Tree (-not [Environment]::GetEnvironmentVariable('CLAUDE_GUARD_STUDIO_RUN_DIR')) 'The control directory could leak into the CLI environment.'
    }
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
        if ($Scenario -in @('Disconnect','QueryFailure')) {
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
    function Get-GuardStartupRegion { [pscustomobject]@{ Status = 'Allowed' } }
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
        $result = Invoke-GuardNativeDesktop -Cli -Arguments @('/d','/c',$windowsShell,'-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-EncodedCommand',$encoded) -StudioStopRequested $studioStop
        if ($natural) {
            Assert-Tree ($result.Ok -and $result.ExitCode -eq 37) 'Guard lost the CLI exit code or ended monitoring early.'
        } elseif ($Scenario -eq 'StudioCancel') {
            Assert-Tree ($result.Ok -and $result.ExitCode -eq 130 -and $result.ShutdownStatus -ceq 'Confirmed') 'The job was not confirmed stopped on a Studio request.'
        } elseif ($Scenario -eq 'StudioPrecancel') {
            Assert-Tree ($result.Ok -and $result.ExitCode -eq 130 -and $result.ShutdownStatus -ceq 'NotAttempted' -and !$script:cliJob) 'Guard did not honour the early Studio cancel before launching the CLI.'
        } else { throw 'Guard returned success after a scheduled fixture trip.' }
        if ($studioRun) {
            $publish = $studioType.GetMethod('TryPublish', $instanceNonPublic)
            Assert-Tree ($publish.Invoke($studioRun, @($result.Ok,$result.ShutdownStatus,$result.ExitCode))) 'The Studio run outcome could not be published.'
            Assert-Tree (!$publish.Invoke($studioRun, @($false,'Unconfirmed',1))) 'A second write overwrote the Studio run outcome.'
        }
        exit $result.ExitCode
    } catch {
        $status = $_.Exception.Data['ShutdownStatus']
        if ($studioRun -or $natural -or $_.Exception.Message -notlike '*Fixture disconnect*' -or
            $_.Exception.Data['ExitFailureStage'] -cne 'TCP') { throw }
        $expected = if ($Scenario -eq 'Disconnect') { 'Confirmed' } else { 'Unconfirmed' }
        Assert-Tree ($status -ceq $expected) "Guard returned '$status', expected '$expected'."
        [Console]::WriteLine("shutdown $status")
        exit 0
    } finally {
        if ($studioRun) { $studioRun.Dispose() }
    }
}

function Wait-TreeFile([string]$Path, $HostProcess) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($Path)) {
        if ($HostProcess.HasExited -or $clock.Elapsed.TotalSeconds -gt 30) { throw "Guard did not reach $([IO.Path]::GetFileName($Path))." }
        [Threading.Thread]::Sleep(25)
    }
}

function Assert-StudioOutcome([string]$Directory, [string]$Shutdown, [int]$ExitCode) {
    $outcome = Get-Content -LiteralPath (Join-Path $Directory 'outcome.json') -Raw | ConvertFrom-Json
    $fields = @($outcome.PSObject.Properties.Name | Sort-Object) -join ','
    Assert-Tree ($fields -ceq 'exitCode,ok,schema,shutdown' -and $outcome.schema -eq 1 -and
        $outcome.ok -is [bool] -and $outcome.ok -and $outcome.shutdown -ceq $Shutdown -and
        $outcome.exitCode -eq $ExitCode) 'Unexpected Studio run outcome.'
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
    foreach ($test in @('Disconnect','NaturalExit','QueryFailure','StudioCancel','StudioPrecancel','StudioNaturalExit')) {
        $studio = $test -like 'Studio*'
        $natural = $test -in @('NaturalExit','StudioNaturalExit')
        $temp = if ($studio -and $env:TEMP) { $env:TEMP } else { [IO.Path]::GetTempPath() }
        $prefix = if ($studio) { 'studio-claude-guard-' } else { 'Guard CLI test ' }
        $directory = [IO.Directory]::CreateDirectory((Join-Path $temp ($prefix + [guid]::NewGuid().ToString('N')))).FullName
        $children = @{}
        $start = [Diagnostics.ProcessStartInfo]::new($hostExe, "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$PSCommandPath`" -Scenario $test")
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.EnvironmentVariables['GUARD_TREE_TEST_DIRECTORY'] = $directory
        $start.EnvironmentVariables['GUARD_TREE_TEST_SCRIPT'] = $fixture
        if ($studio) { $start.EnvironmentVariables['CLAUDE_GUARD_STUDIO_RUN_DIR'] = $directory }
        if ($test -eq 'StudioPrecancel') { [IO.File]::WriteAllText((Join-Path $directory 'stop.request'), '') }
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
            if ($test -eq 'StudioPrecancel') {
                Assert-Tree ($guardHost.WaitForExit(30000)) 'The pre-cancelled Studio fixture did not exit within 30 seconds.'
                Assert-Tree ($guardHost.ExitCode -eq 130) "The pre-cancelled Studio run returned $($guardHost.ExitCode). Expected 130."
                Assert-Tree ($stdout.Wait(3000) -and $stdout.Result.Length -eq 0) 'Guard wrote to the Studio data stream for a pre-cancelled run.'
                Assert-StudioOutcome $directory 'NotAttempted' 130
                Write-Output "PASS $test ($($PSVersionTable.PSVersion))"
                continue
            }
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
            if ($natural) {
                [IO.File]::WriteAllText((Join-Path $directory 'release-Root'), 'exit')
                Wait-TreeFile (Join-Path $directory 'monitor-after-root') $guardHost
                Assert-Tree (!$guardHost.HasExited -and !$children.Leaf.HasExited -and !$children.Inner.HasExited) 'Monitoring stopped before the remaining descendants exited.'
                foreach ($role in @('Leaf','Inner')) { [IO.File]::WriteAllText((Join-Path $directory "release-$role"), 'exit') }
            } elseif ($test -eq 'StudioCancel') {
                Assert-Tree (![IO.File]::Exists((Join-Path $directory 'outcome.json'))) 'A Studio outcome was published while the CLI was active.'
                [IO.File]::WriteAllText((Join-Path $directory 'stop.request'), '')
            } else {
                [IO.File]::WriteAllText((Join-Path $directory 'disconnect'), 'trip')
            }
            Assert-Tree ($guardHost.WaitForExit(10000)) "Guard did not finish $test."
            $exitCode = if ($natural) { 37 } elseif ($studio) { 130 } else { 0 }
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
            if ($studio) {
                $shutdown = if ($natural) { 'NotAttempted' } else { 'Confirmed' }
                Assert-StudioOutcome $directory $shutdown $exitCode
                Assert-Tree ($stdout.Result -notmatch '"schema"') 'Guard wrote a Studio outcome to the CLI data stream.'
            } elseif (-not $natural) {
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
            if ($stderr.Wait(3000) -and $guardHost.ExitCode -notin @(0,37,130)) { Write-Warning $stderr.Result }
            foreach ($child in @($guardHost) + @($children.Values)) { $child.Dispose() }
            foreach ($file in [IO.Directory]::GetFiles($directory)) { [IO.File]::Delete($file) }
            [IO.Directory]::Delete($directory)
        }
    }
} finally {
    if (!$control.HasExited) { $control.Kill(); $null = $control.WaitForExit(3000) }
    $control.Dispose()
}
