#Requires -Version 5.1
<#
.SYNOPSIS
    Tests Windows shutdown of isolated Claude processes after a private connection closes.
.DESCRIPTION
    The production Guard launch loop and process identity/termination helpers run unchanged.
    Local policy, firewall coverage, adapter, mutex, time-zone and process discovery/launch are
    fixture inputs. A private TCP disconnect supplies the next exit-check failure. Only this
    test's own PIDs can appear in discovery. No authenticated session or physical VPN
    behavior is tested. Running with simulated input does not test a real socket disconnect.
    UseInertDesktop runs only the Desktop branch with a suspended Windows command binary.
    Its separate report is evidence for the Guard branch, not for the signed Desktop image.
    UseStagedDesktop uses a SHA-256-matched copy of the signed image without Store activation.
    UseExecutingCli runs a separate CLI process with an isolated profile and MCP initialization.
    Its independently started root has no Guard job. This case requires Unconfirmed for the tree
    and verifies the exact root's exit separately.
#>
[CmdletBinding()]
param(
    [string]$DesktopPath,
    [string]$CliPath,
    [switch]$UseSimulatedNetworkInput,
    [switch]$UseInertDesktop,
    [switch]$UseStagedDesktop,
    [switch]$UseExecutingCli,
    [string]$ExpectedOfflineOwnerSid
)

$ErrorActionPreference = 'Stop'
if (@($UseInertDesktop, $UseStagedDesktop, $UseExecutingCli).Where({ $_ }).Count -gt 1) {
    throw 'Select one fixture mode.'
}
if ($UseExecutingCli -and $UseSimulatedNetworkInput) { throw 'The executing CLI case requires loopback.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this test without elevation.'
    }
    if ($UseExecutingCli -and ($identity.User.Value -cne $ExpectedOfflineOwnerSid)) {
        throw 'Run the executing CLI fixture as the explicitly selected offline Windows account.'
    }
} finally { $identity.Dispose() }

Add-Type -Path (Join-Path $PSScriptRoot 'AccountFreeProcessFixture.cs')
Add-Type -Path (Join-Path $PSScriptRoot 'CliProcessJob.cs')
. (Join-Path $PSScriptRoot 'ApplicationInventory.ps1')
. (Join-Path $PSScriptRoot 'NativeSession.ps1')
. (Join-Path $PSScriptRoot 'NativeGuard.ps1')
if ($UseExecutingCli) { . (Join-Path $PSScriptRoot 'AccountFreeCliFixture.ps1') }
Initialize-GuardApplicationInterop

if (-not $DesktopPath -and -not ($UseExecutingCli -or $UseInertDesktop)) {
    $package = Get-ChildItem -LiteralPath (Join-Path $env:ProgramFiles 'WindowsApps') -Directory `
        -Filter 'AnthropicPBC.Claude_*_x64__fnn82j28hfe8t' |
        Sort-Object { [version]($_.Name -split '_')[1] } -Descending |
        Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'app\Claude.exe') } |
        Select-Object -First 1
    if (-not $package) { throw 'Provide -DesktopPath to a signed Claude Desktop image.' }
    $DesktopPath = Join-Path $package.FullName 'app\Claude.exe'
}
if (-not $CliPath -and -not ($UseStagedDesktop -or $UseInertDesktop)) {
    $CliPath = (Get-Command -Name 'claude.exe' -CommandType Application | Select-Object -First 1).Source
}
if ($DesktopPath) { $DesktopPath = (Get-Item -LiteralPath $DesktopPath).FullName }
if ($CliPath) { $CliPath = (Get-Item -LiteralPath $CliPath).FullName }

function Assert-Case([bool]$Condition, [string]$Description) {
    if (-not $Condition) { throw $Description }
}

function Enter-GuardNativeMutex {
    $lock = [pscustomobject]@{}
    $lock | Add-Member -MemberType ScriptMethod -Name ReleaseMutex -Value {}
    $lock | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
    $lock
}

function Read-GuardNativeState { $script:TestState }
function Assert-GuardNoDailyPolicy {}
function Assert-GuardProfiles {}
function Assert-GuardNativeCoverage {}
function Get-GuardNativeContext { $script:TestContext }
function Get-GuardProcessTable {}
function Get-GuardSessionZone { 'Tokyo Standard Time' }
function Start-GuardSessionZone {}
function Restore-GuardSessionZone {}
function New-GuardNetworkWatcher { $null }
function Get-GuardExitPolicy { [pscustomobject]@{ Enabled = $true } }
function Get-GuardStartupRegion { [pscustomobject]@{ Status = 'Allowed' } }
function Get-GuardAdapterIpv4 { '127.0.0.1' }

function Invoke-GuardExitCheck {
    if ($script:Disconnected) {
        return [pscustomobject]@{
            Ok = $false; PolicyAllowed = $false; FailureStage = 'TCP'; Attempts = 1
            Message = 'The fixture connection closed.'
        }
    }
    [pscustomobject]@{ Ok = $true; PolicyAllowed = $true; Country = 'JP'; Attempts = 1 }
}

function New-TestTarget([string]$Path) {
    Assert-Case ($Path -ceq $script:TestContext.Desktop.Path) 'Guard selected an unexpected executable.'
    Assert-Case ($null -eq $script:Target) 'Guard tried to launch multiple processes.'
    if ($UseExecutingCli) {
        $script:ExecutingTarget = Start-GuardAccountFreeCli -Path $Path -ExpectedOwnerSid $ExpectedOfflineOwnerSid
        $script:Target = [pscustomobject]@{ Id = $script:ExecutingTarget.Process.Id; Fixture = $script:ExecutingTarget }
        $script:Target | Add-Member -MemberType ScriptMethod -Name IsAlive -Value { -not $this.Fixture.Process.HasExited }
    } else {
        $script:Target = [AccountFreeProcessFixture]::new($Path)
    }
    $process = Get-Process -Id $script:Target.Id -ErrorAction Stop
    try {
        Assert-Case ([ClaudeGuardNative.ApplicationInterop]::ProcessOwner($process) -ceq $script:TestState.OwnerSid) `
            'Windows did not report ownership by the test account.'
        $script:TargetCreated = [ClaudeGuardNative.ApplicationInterop]::ProcessCreation($process)
        $script:TargetSession = $process.SessionId
        $process
    } catch {
        $process.Dispose()
        throw
    }
}

function Start-GuardNativeCli([string]$Path, [string[]]$Arguments) {
    if ($UseExecutingCli) {
        # This isolated handshake fixture owns redirected pipes and starts its root independently.
        $root = New-TestTarget $Path
        $scope = [pscustomobject]@{ Root = $root; Identity = $script:ExecutingTarget.Identity }
        $scope | Add-Member ScriptMethod GetActiveProcessCount {
            if (!$this.Root.HasExited) { return 1 }
            throw 'No Windows job accounting is available for the independently started MCP fixture.'
        }
        $scope | Add-Member ScriptMethod StopAndConfirm {
            param($milliseconds)
            Stop-GuardRunningProcesses $script:TestContext.Inventory $this.Root $this.Identity
            throw 'The exact MCP root stopped. Its descendants cannot be confirmed by this fixture.'
        }
        $scope | Add-Member ScriptMethod Dispose { $this.Root.Dispose() }
        return $scope
    }
    # Keep the signed image suspended throughout the test, with the actual production Windows job.
    $job = [ClaudeGuardNative.CliProcessJob]::new()
    try {
        Assert-Case ($Path -ceq $script:TestContext.Desktop.Path) 'Unexpected CLI fixture path.'
        $job.StartSuspended($Path, '', (Split-Path $Path))
        $observer = [Diagnostics.Process]::GetProcessById($job.Root.Id)
        $script:Target = [pscustomobject]@{ Id = $observer.Id; Observer = $observer }
        $script:Target | Add-Member ScriptMethod IsAlive { !$this.Observer.HasExited }
        $script:Target | Add-Member ScriptMethod Dispose { $this.Observer.Dispose() }
        Assert-Case ([ClaudeGuardNative.ApplicationInterop]::ProcessOwner($observer) -ceq $script:TestState.OwnerSid) 'Unexpected CLI fixture owner.'
        $script:TargetCreated = [ClaudeGuardNative.ApplicationInterop]::ProcessCreation($observer)
        $script:TargetSession = $observer.SessionId
        $job
    } catch { $job.Dispose(); throw }
}

# This original synthetic launch harness supplies its own fixture image, not a Store package.
function Start-Process([string]$FilePath,[switch]$PassThru,[string]$ErrorAction){
    Assert-Case ($PassThru -and $FilePath -ceq $script:TestContext.Desktop.Path) 'Unexpected fixture launch.'
    return (New-TestTarget $FilePath)
}

function Get-GuardNativeClientProcesses {
    if ($script:Target -and $script:Target.IsAlive()) {
        [pscustomobject]@{
            Id = $script:Target.Id; Created = $script:TargetCreated; ParentId = $PID
            SessionId = $script:TargetSession; Path = $script:TestContext.Desktop.Path
        }
    }
}

function Wait-GuardMonitorTick {
    Assert-Case (-not $script:Disconnected) 'Guard did not exit after the first failed network verification.'
    Assert-Case ($script:MonitorUpdates -eq 1) 'Guard did not first establish monitoring.'
    $script:AliveBefore = $script:Target.IsAlive() -and
        [ClaudeGuardNative.ApplicationInterop]::IsMatchingProcessRunning($script:Target.Id, $script:TargetCreated)
    Assert-Case $script:AliveBefore 'The exact test process was not alive before the disconnect.'
    if (-not $UseSimulatedNetworkInput) {
        $script:Peer.Dispose()
        $stream = $script:Client.GetStream()
        $stream.ReadTimeout = 2000
        Assert-Case ($stream.ReadByte() -eq -1) 'The loopback socket did not report end of stream.'
    }
    $script:Disconnected = $true
    $true
}

function Invoke-AccountFreeCase([string]$Name, [string]$Path, [bool]$Cli, [bool]$PrelaunchFailure) {
    $script:TestState = [pscustomobject]@{ OwnerSid = Get-GuardNativeOwner; VpnGuid = [guid]::NewGuid(); Rules = @() }
    $script:TestContext = [pscustomobject]@{
        Desktop = [pscustomobject]@{ Path = $Path; AppId = $null }
        Vpn = [pscustomobject]@{ InterfaceGuid = $script:TestState.VpnGuid; Name = 'Fixture adapter' }
        Inventory = [pscustomobject]@{ Programs = @($Path); Packages = @() }
        Adapters = @()
    }
    $script:Target = $null
    $script:ExecutingTarget = $null
    $script:TargetCreated = $null
    $script:MonitorUpdates = 0
    $script:AliveBefore = $false
    $script:Disconnected = $PrelaunchFailure
    $script:Client = $null
    $script:Peer = $null
    $listener = $null
    $control = $null
    $result = [ordered]@{ Case = $Name; ImageVersion = ''; Signature = ''; Passed = $false }

    try {
        $result.ImageVersion = (Get-Item -LiteralPath $Path).VersionInfo.FileVersion
        if ($UseInertDesktop) {
            $signature = Get-AuthenticodeSignature -LiteralPath $Path
            Assert-Case ($signature.Status -eq 'Valid') 'The Windows fixture signature is invalid.'
            $result.Signature = 'Windows system binary (Valid)'
        } else {
            Assert-Case (Test-GuardAnthropicSignature $Path) 'The image did not validate as Anthropic-signed.'
            $result.Signature = 'Anthropic, PBC (Valid)'
        }

        if (-not $PrelaunchFailure) {
            $control = [AccountFreeProcessFixture]::new((Join-Path ([Environment]::SystemDirectory) 'cmd.exe'))
            if (-not $UseSimulatedNetworkInput) {
                $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
                $listener.Start(1)
                $script:Client = [Net.Sockets.TcpClient]::new()
                $connect = $script:Client.ConnectAsync([Net.IPAddress]::Loopback, $listener.LocalEndpoint.Port)
                Assert-Case ($connect.Wait(2000)) 'The private loopback connection timed out.'
                Assert-Case ($listener.Pending()) 'The fixture had no loopback connection to accept.'
                $script:Peer = $listener.AcceptTcpClient()
                $script:Peer.GetStream().WriteByte(42)
                $stream = $script:Client.GetStream()
                $stream.ReadTimeout = 2000
                Assert-Case ($stream.ReadByte() -eq 42) 'The private connection was not healthy before launch.'
            }
        }

        $OnMonitoringStarted = [Action[System.Management.Automation.PSObject]]{
            param($update)
            Assert-Case ($update.SessionMonitored -and $update.RunningClaudeCount -eq 1 -and
                $update.ExitStatus -eq 'Verified') 'The guard did not report one healthy monitored client.'
            $script:MonitorUpdates++
        }
        $failure = $null
        try { $null = Invoke-GuardNativeDesktop -Cli:$Cli } catch { $failure = $_.Exception }
        Assert-Case ($null -ne $failure) 'The Guard returned without a failure.'
        $result.Shutdown = [string]$failure.Data['ShutdownStatus']
        $result.ExitStage = [string]$failure.Data['ExitFailureStage']
        $result.ExitAttempts = $failure.Data['ExitProbeAttempts']
        $result.MonitorUpdates = $script:MonitorUpdates
        if ($result.ExitStage -ne 'TCP') { throw $failure }
        Assert-Case ($result.ExitAttempts -eq 1) 'Guard did not preserve the injected exit attempt count.'
        if ($PrelaunchFailure) {
            Assert-Case ($result.Shutdown -eq 'NotAttempted' -and -not $script:Target -and
                $script:MonitorUpdates -eq 0) 'Guard did not refuse the startup before creating the process.'
        } else {
            $result.TargetPid = $script:Target.Id
            if ($UseExecutingCli) {
                $result.McpInitialized = $true
                $result.McpServerVersion = $script:ExecutingTarget.ServerVersion
                $result.McpProtocol = $script:ExecutingTarget.Protocol
            }
            $result.CreationFileTime = $script:TargetCreated.ToString([Globalization.CultureInfo]::InvariantCulture)
            $result.AliveWithMatchingIdentityBefore = $script:AliveBefore
            $result.DeadWithMatchingIdentityAfter = -not $script:Target.IsAlive() -and
                -not [ClaudeGuardNative.ApplicationInterop]::IsMatchingProcessRunning($script:Target.Id, $script:TargetCreated)
            $result.UnrelatedControlAliveAfter = $control.IsAlive()
            $expectedShutdown = if ($UseExecutingCli) { 'Unconfirmed' } else { 'Confirmed' }
            Assert-Case ($result.Shutdown -eq $expectedShutdown -and $result.AliveWithMatchingIdentityBefore -and
                $result.DeadWithMatchingIdentityAfter -and $result.UnrelatedControlAliveAfter) `
                'The exact target, unrelated control, or reported shutdown evidence did not match.'
        }
        $result.Passed = $true
    } catch {
        $message = $_.Exception.GetBaseException().Message
        $result.Error = $message.Replace($Path, '[fixture image]').Replace($PSScriptRoot, '[test path]')
    } finally {
        if ($script:ExecutingTarget) {
            try { Stop-GuardAccountFreeCli -Fixture $script:ExecutingTarget } catch {
                $result.Passed = $false
                $result.CleanupError = $_.Exception.GetBaseException().Message
            }
        }
        $suspendedTarget = if (-not $UseExecutingCli) { $script:Target }
        foreach ($resource in @($suspendedTarget, $control, $script:Peer, $script:Client)) {
            if ($resource) {
                try { $resource.Dispose() } catch {
                    $result.Passed = $false
                    $result.CleanupError = $_.Exception.GetBaseException().Message
                }
            }
        }
        if ($listener) { $listener.Stop() }
    }
    [pscustomobject]$result
}

$build = [IO.Directory]::CreateDirectory((Join-Path $PSScriptRoot '.build'))
$report = [ordered]@{
    TimestampUtc = [DateTime]::UtcNow.ToString('o')
    ProcessCreation = $(if ($UseExecutingCli) { 'Unelevated, newly started isolated CLI with MCP initialization' }
        else { 'Unelevated CREATE_SUSPENDED, no resume, fixture-owned handles and jobs' })
    NetworkInput = $(if ($UseSimulatedNetworkInput) { 'Simulated exit failure' } else { 'Private loopback TCP EOF translated at exit-check input' })
    Scope = 'Production guard launch, monitor and shutdown logic. Policy, adapter, firewall, zone, mutex and process discovery/start are test fixtures. No authenticated account, physical VPN or host firewall tested.'
    Cases = @()
}
$report.Cases = @(
    if ($UseExecutingCli) {
        Invoke-AccountFreeCase 'Executing signed CLI with isolated MCP initialization' $CliPath $true $false
    } elseif ($UseStagedDesktop) {
        $staging = Join-Path $build.FullName ('account-free-desktop-' + [guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($staging)
        $stagedImage = Join-Path $staging 'Claude.exe'
        $report.Staging = [ordered]@{ RelativePath = (Split-Path -Leaf $staging) + '/Claude.exe'; Removed = $false }
        try {
            Assert-Case (Test-GuardAnthropicSignature $DesktopPath) 'The source Desktop image signature is invalid.'
            $sourceHash = (Get-FileHash -LiteralPath $DesktopPath -Algorithm SHA256).Hash
            $report.Staging.SourceSHA256 = $sourceHash
            [IO.File]::Copy($DesktopPath, $stagedImage)
            $stagedHash = (Get-FileHash -LiteralPath $stagedImage -Algorithm SHA256).Hash
            $report.Staging.StagedSHA256 = $stagedHash
            Assert-Case ($sourceHash -ceq $stagedHash) 'The staged file differs from the installed image.'
            Invoke-AccountFreeCase 'Signed staged Desktop PE without Store activation' $stagedImage $false $false
        } catch {
            $errorDetail = $_.Exception.GetBaseException()
            [pscustomobject]@{
                Case = 'Signed staged Desktop PE without Store activation'; Passed = $false
                Stage = 'Prepare executable'; WindowsHResult = '0x{0:X8}' -f $errorDetail.HResult
                Error = $errorDetail.Message.Replace($DesktopPath, '[source image]').Replace($stagedImage, '[staged image]')
            }
        } finally {
            [IO.File]::Delete($stagedImage)
            [IO.Directory]::Delete($staging)
            if ($report.Staging) { $report.Staging.Removed = $true }
        }
    } else {
        if ($UseInertDesktop) {
            Invoke-AccountFreeCase 'Desktop branch with inert Windows image' `
                (Join-Path ([Environment]::SystemDirectory) 'cmd.exe') $false $false
        } else {
            Invoke-AccountFreeCase 'Signed Desktop shutdown' $DesktopPath $false $false
            Invoke-AccountFreeCase 'Signed CLI shutdown' $CliPath $true $false
            Invoke-AccountFreeCase 'Signed CLI prelaunch refusal' $CliPath $true $true
        }
    }
)
$reportName = 'account-free-disconnect'
if ($UseInertDesktop) { $reportName += '-inert-desktop' }
if ($UseStagedDesktop) { $reportName += '-staged-desktop' }
if ($UseExecutingCli) { $reportName += '-executing-cli' }
if ($UseSimulatedNetworkInput) { $reportName += '-simulated' }
$json = $report | ConvertTo-Json -Depth 5
$json | Set-Content -LiteralPath (Join-Path $build.FullName "$reportName.json") -Encoding UTF8
$json
if (@($report.Cases | Where-Object { -not $_.Passed }).Count) { exit 1 }
