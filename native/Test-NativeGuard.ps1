# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
[CmdletBinding()]
param([string]$BuildDirectory = (Join-Path $PSScriptRoot '.build'))

$ErrorActionPreference = 'Stop'
if (-not ('ClaudeGuardNative.GuardMutex' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'GuardMutex.cs') }
$tokens = $null
$parseErrors = $null
$source = Join-Path $PSScriptRoot 'NativeGuard.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($definition in $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
. (Join-Path $PSScriptRoot 'NativeSession.ps1')

$script:GuardRulePrefix = 'ClaudeGuardNative-Block'
$readRefreshTaskState = ${function:Get-GuardRefreshTaskState}
$script:GuardFirewallMutexName = 'Local\ClaudeGuardNativeFixture-' + [guid]::NewGuid().ToString('N')
$script:GuardSessionMutexName = $script:GuardFirewallMutexName + '-Session'
$script:ProgramDataRoot = 'C:\NativeGuardFixture'
$script:GuardFolder = Join-Path $script:ProgramDataRoot 'ClaudeGuardNative'
$script:GuardState = Join-Path $script:GuardFolder 'firewall.json'
$script:DailyState = Join-Path $script:ProgramDataRoot 'ClaudeVPNGuard\daily-mode.json'
$script:Pin = '019e0648-36ea-4cc5-8798-81934eb2be65'
$script:AdapterId = '40ebca6a-6a6c-4d4a-88ed-e14653444da6'
$script:OldRule = 'ClaudeGuardNative-Block-078fdcfdbecb4a8fb046212ccb9cd232-0'
$script:FixtureExe = 'C:\NativeGuardFixture\Claude.exe'
$script:Passed = 0

function Reset-Fixture {
    $script:FixtureState = [pscustomobject]@{
        Version = 1
        OwnerSid = Get-GuardNativeOwner
        VpnGuid = $script:Pin
        Rules = @($script:OldRule)
        Adapters = @([pscustomobject]@{ Guid = $script:AdapterId; Alias = 'Fixture Ethernet' })
    }
    $script:Rules = @{}
    $script:Rules[$script:OldRule] = 'Outbound Block'
    $script:RulePrograms = @{ $script:OldRule = $script:FixtureExe }
    $script:ExistingProgram = $null
    $script:HiddenInstalledProgram = $null
    $script:FailStagedVerification = $false
    $script:DailyPresent = $false
    $script:Started = $false
    $script:StopRequested = $false
    $script:LeaveProcessRunning = $false
    $script:SleepCount = 0
    $script:WriteCount = 0
    $script:CreateCount = 0
    $script:InventoryCalls = 0
    $script:ExitChecks = 0
    $script:FailSecondCreate = $false
    $script:FailDuringSession = $false
    $script:ChangeAdapterMetadataDuringSession = $false
    $script:FixtureAdapterStatus = 'Up'
    $script:FailExitDuringSession = $false
    $script:ProxyPresent = $false
    $script:ProxyIssueKind = 'AutoDetect'
    $script:ProfilesBlocked = $false
    $script:VpnChanged = $false
    $script:DesktopPresent = $true
    $script:CliPresent = $true
    $script:NoActiveRoute = $false
    $script:RefreshChecked = $false
    $script:NewProgram = $null
    $script:ObservedArgs = $null
    $script:CurrentZone = 'Tokyo Standard Time'
    $script:MockExitPolicy = [pscustomobject]@{ Enabled = $true; MonitorIntervalSeconds = 300 }
    $script:MockExitResult = [pscustomobject]@{
        Ok = $true; PolicyAllowed = $true; Country = 'JP'; Ip = '203.0.113.42'; MaskedIp = '203.0.*.*'
        FailureStage = ''; Attempts = 1; Message = 'Fixture exit verified.'
    }
    $script:SimulateEventWake = $false
    $script:RemovedRules = [Collections.Generic.List[string]]::new()
}

function Test-Path {
    param([string]$LiteralPath, [string]$PathType)
    switch ($LiteralPath) {
        $script:GuardState { return $null -ne $script:FixtureState }
        $script:DailyState { return $script:DailyPresent }
        default { throw "Unexpected fixture path check: $LiteralPath" }
    }
}

function Get-Item {
    [CmdletBinding()]
    param([string]$LiteralPath, [switch]$Force)
    switch ($LiteralPath) {
        $script:GuardFolder { return [pscustomobject]@{ PSIsContainer = $true; Attributes = 0 } }
        $script:GuardState { return [pscustomobject]@{ FullName = $LiteralPath; Attributes = 0; Length = 512 } }
        $script:SessionJournal { return Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath -Force }
        default { throw "Unexpected fixture file read: $LiteralPath" }
    }
}

function Read-GuardStateJson([string]$Path) {
    if ($Path -ne $script:GuardState) { throw 'Unexpected fixture state read.' }
    $script:FixtureState
}

function Assert-GuardNoProxy {
    if ($script:ProxyPresent) {
        $err = [InvalidOperationException]::new('Fixture proxy configured.')
        $err.Data['ProxyIssue'] = $script:ProxyIssueKind
        throw $err
    }
}
function Assert-GuardAdministratorDirectory([string]$Path) {}
function Assert-GuardProfiles {
    if ($script:ProfilesBlocked) { throw 'Windows Firewall profiles are unavailable.' }
}
function Get-GuardRefreshTaskState { 'Not installed' }
function Test-GuardDesktopAutoStart { $false }
function Get-GuardExitPolicy { $script:MockExitPolicy }
function Get-GuardStartupRegion { [pscustomobject]@{ Status = 'Allowed' } }
function Get-GuardAdapterIpv4($Vpn) { $null }
function Invoke-GuardExitCheck($Policy, [bool]$AllowRetry, [string]$LocalIpv4) {
    if (-not $Policy -or -not $Policy.Enabled) { return $null }
    $script:ExitChecks++
    if ($script:FailExitDuringSession -and $script:ExitChecks -ge 2) {
        return [pscustomobject]@{
            Ok = $true; PolicyAllowed = $false; Ip = '203.0.113.99'; MaskedIp = '203.0.*.*'
            Country = 'SG'; Colo = 'SIN'; Message = 'Blocked: observed country drifted.'
            FailureStage = 'Policy'; Attempts = 1
        }
    }
    $script:MockExitResult
}
function New-GuardNetworkWatcher { $null }
function Wait-GuardMonitorTick($Watcher, [int]$Milliseconds) {
    Start-Sleep -Milliseconds $Milliseconds
    return $script:SimulateEventWake
}

function Get-GuardVpnAdapter([string]$Pin) {
    if ($script:NoActiveRoute) { throw 'Fixture VPN route unavailable.' }
    if ($Pin -and $Pin -ne $script:Pin) { throw 'Unexpected fixture VPN pin.' }
    if ($Pin -and $script:VpnChanged) { throw 'The saved VPN is no longer active.' }
    [pscustomobject]@{ InterfaceGuid = $script:Pin; Name = 'Fixture Wintun VPN'; ifIndex = 9 }
}

function Get-GuardPinnedVpnAdapter([string]$Pin) {
    if ($Pin -ne $script:Pin) { throw 'Unexpected fixture VPN pin during refresh.' }
    $script:RefreshChecked = $true
    [pscustomobject]@{ InterfaceGuid = $script:Pin; Name = 'Fixture Wintun VPN'; ifIndex = 9 }
}

function Get-GuardBlockedAdapters($Vpn, [switch]$AllowVpnDown) {
    [pscustomobject]@{
        InterfaceGuid = $script:AdapterId
        Name = 'Fixture Ethernet'
        Status = $script:FixtureAdapterStatus
        Ipv4Present = $true
    }
    if ($script:FixtureAdapterStatus -eq 'Disconnected') {
        [pscustomobject]@{
            InterfaceGuid = 'e7385631-d368-4eab-a932-d9cf25cc5696'
            Name = 'Fixture IPv6 Adapter'
            Status = 'Up'
            Ipv4Present = $false
        }
    }
}

function Get-GuardInventory {
    $script:InventoryCalls++
    [pscustomobject]@{
        DesktopPaths = if ($script:DesktopPresent) { @($script:FixtureExe) } else { @() }
        Packages = @()
        Programs = @($script:FixtureExe)
        CliPath = if ($script:CliPresent) { $script:FixtureExe } else { $null }
        CliDiscovery = if ($script:CliPresent) { 'Verified' } else { 'Missing' }
    }
}

function Test-GuardAnthropicSignature([string]$Path) { $Path -eq $script:FixtureExe }
function Test-GuardRecordedProgramExists([string]$Path) { $Path -eq $script:HiddenInstalledProgram }

function Get-GuardFirewallKey([string]$Alias, [string]$Program, [string]$Package, [string]$RemoteAddress) {
    "$Alias|$Program|$Package|$RemoteAddress"
}

function Get-GuardReusableRules($Specifications, [string[]]$CandidateNames) {
    if ($script:FailSecondCreate) { return }
    foreach ($name in $CandidateNames) {
        $program = $script:RulePrograms[$name]
        if ($program -and $program -in $Specifications.Program -and $script:Rules[$name] -eq 'Outbound Block') {
            [pscustomobject]@{
                Name = $name
                Key = Get-GuardFirewallKey 'Fixture Ethernet' $program '' 'Any'
            }
        }
    }
}

function Get-GuardSpecifications($Inventory, $Adapters) {
    foreach ($program in (@($Inventory.Programs) + $script:NewProgram | Where-Object { $_ } | Select-Object -Unique)) {
        [pscustomobject]@{ Alias = 'Fixture Ethernet'; Program = $program }
    }
    if ($script:FailSecondCreate) {
        [pscustomobject]@{ Alias = 'Any'; Program = $script:FixtureExe; RemoteAddress = '::/0' }
    }
}

function Assert-GuardCoverage($Specifications, [string[]]$RuleNames, [switch]$DuringRefresh) {
    if ($DuringRefresh -and $script:FailStagedVerification) { throw 'Fixture staged coverage was not effective.' }
    if (@($Specifications).Count -gt $RuleNames.Count -or
        ($DuringRefresh -and @($Specifications).Count -ne $RuleNames.Count)) { throw 'Fixture rule count changed.' }
    foreach ($name in $RuleNames) {
        if ($script:Rules[$name] -ne 'Outbound Block') { throw 'Fixture effective rule missing or altered.' }
    }
}

function Get-GuardRunningProcesses($Inventory) {
    if ($script:Started) {
        [pscustomobject]@{
            Id = 42; ParentId = 10; Created = 4200L; SessionId = 1; Path = $script:FixtureExe
        }
    }
    if ($script:ExistingProgram -and $script:ExistingProgram -in $Inventory.Programs) {
        [pscustomobject]@{ Id = 43; Path = $script:ExistingProgram }
    }
}

function Start-Process {
    [CmdletBinding()]
    param([string]$FilePath, [switch]$PassThru)
    if ($FilePath -ne $script:FixtureExe -or -not $PassThru) { throw 'Unexpected fixture process launch.' }
    $script:Started = $true
    $process = [pscustomobject]@{ Id = 42; HasExited = $false }
    Add-Member -InputObject $process -MemberType ScriptMethod -Name Dispose -Value {}
    $process
}

function Start-GuardWindowsApplication { throw 'Unexpected Store activation in the native executable fixture.' }
function Get-Process { throw 'Unexpected process enumeration in the test fixture.' }
function Get-AppxPackage { throw 'Unexpected Store discovery in the native executable fixture.' }

function Get-GuardSessionZone { $script:CurrentZone }
function Start-GuardSessionZone([string]$Zone) {}
function Restore-GuardSessionZone {}
function Start-GuardNativeCli([string]$Path, [string[]]$Arguments) {
    if ($Path -ne $script:FixtureExe) { throw 'Unexpected fixture CLI launch.' }
    $script:ObservedArgs = $Arguments
    $process = [pscustomobject]@{ Id = 42; HasExited = $true; ExitCode = 17 }
    Add-Member -InputObject $process -MemberType ScriptMethod -Name Dispose -Value {}
    $process | Add-Member ScriptMethod WaitForExit { param($Timeout) $this.HasExited }
    $job = [pscustomobject]@{ Root = $process }
    $job | Add-Member ScriptMethod GetActiveProcessCount { [int](-not $this.Root.HasExited) }
    $job | Add-Member ScriptMethod StopAndConfirm {
        param($Timeout)
        $script:StopRequested = $true
        $this.Root.HasExited = $true
    }
    $job | Add-Member ScriptMethod Dispose {}
    $job
}

function Get-GuardStartedProcessIdentity($StartedProcess, [string]$ExpectedPath) {
    [pscustomobject]@{ Id = $StartedProcess.Id; Created = 4200L; SessionId = 1 }
}
function Test-GuardSessionProcessRunning($Identity) {
    if ($Identity.Id -ne 42 -or $Identity.Created -ne 4200L) { throw 'Wrong fixture process identity.' }
    $script:Started -and (-not $script:StopRequested -or $script:LeaveProcessRunning)
}
function Stop-GuardRunningProcesses($Inventory, $StartedProcess, $StartedIdentity) {
    if ($StartedProcess.Id -ne 42) { throw 'Wrong fixture process selected for shutdown.' }
    $script:StopRequested = $true
    if (-not $script:LeaveProcessRunning) { $StartedProcess.HasExited = $true }
}

function Start-Sleep {
    param([int]$Milliseconds)
    $script:SleepCount++
    if ($script:FailDuringSession) {
        $lossTick = 1
        if ($script:ChangeAdapterMetadataDuringSession) {
            if ($script:SleepCount -eq 1) {
                $script:FixtureAdapterStatus = 'Disconnected'
                return
            }
            $lossTick = 2
        }
        if ($script:SleepCount -gt $lossTick) {
            throw 'Fixture monitor did not stop on the missing rule.'
        }
        $script:Rules.Remove($script:OldRule)
        return
    }
    if ($script:FailExitDuringSession) {
        if ($script:SleepCount -gt 2) {
            throw 'Fixture monitor did not stop on exit drift.'
        }
        return
    }
    throw 'Fixture monitor did not stop as expected.'
}

function New-NetFirewallRule {
    [CmdletBinding()]
    param($Name, $DisplayName, $PolicyStore, $Direction, $Action, $Profile, $Enabled, $InterfaceAlias, $RemoteAddress, $Program, $Package)
    $script:CreateCount++
    if ($script:NewProgram -and $Program -eq $script:FixtureExe) { throw 'Fixture refused a duplicate rule for the existing program.' }
    if ($script:FailSecondCreate -and $script:CreateCount -eq 2) { throw 'Fixture failure creating the second rule.' }
    $script:Rules[$Name] = "$Direction $Action"
    $script:RulePrograms[$Name] = $Program
}

function Get-NetFirewallRule {
    [CmdletBinding()]
    param($PolicyStore, $Name)
    if ($script:Rules.ContainsKey($Name)) { [pscustomobject]@{ Name = $Name } }
}

function Get-GuardRules {
    foreach ($name in $script:Rules.Keys) { [pscustomobject]@{ Name = $name } }
}

function Get-NetFirewallApplicationFilter {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$Rule)
    process { [pscustomobject]@{ Program = $script:RulePrograms[$Rule.Name] } }
}

function Remove-NetFirewallRule {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$InputObject)
    process {
        $script:RemovedRules.Add($InputObject.Name)
        $script:Rules.Remove($InputObject.Name)
        $script:RulePrograms.Remove($InputObject.Name)
    }
}

function Save-GuardNativeState($State) {
    $script:WriteCount++
    $script:FixtureState = $State
}

function Assert-Check([bool]$Condition, [string]$Description) {
    if (-not $Condition) { throw "FAIL: $Description" }
    $script:Passed++
    Write-Output "PASS: $Description"
}

& {
    function Get-ScheduledTask { [CmdletBinding()] param([string]$TaskPath)
        [pscustomobject]@{ TaskName = 'Claude Guard Native Refresh'; State = 'Ready' }
    }
    function Get-ScheduledTaskInfo { [CmdletBinding()] param([string]$TaskName,[string]$TaskPath)
        [pscustomobject]@{ LastRunTime = [datetime]'2026-11-29T12:00:00'; LastTaskResult = $lastResult }
    }
    $lastResult = 1
    Assert-Check ((& $readRefreshTaskState) -like 'Refresh failed (1,*') 'A failed last refresh is visible even when Windows has queued the next run.'
    $lastResult = 0
    Assert-Check ((& $readRefreshTaskState) -like 'Ready (last:*') 'A successful refresh restores the normal scheduled status.'
}

function Assert-Throws([scriptblock]$Action, [string]$Expected) {
    try { $null = & $Action }
    catch {
        if ($_.Exception.Message -like "*$Expected*") { return }
        throw
    }
    throw "Expected failure containing '$Expected'."
}

$supportedExitZones = [ordered]@{
    JP = 'Tokyo Standard Time'
    SG = 'Singapore Standard Time'
    KR = 'Korea Standard Time'
    TW = 'Taipei Standard Time'
    HK = 'China Standard Time'
    GB = 'GMT Standard Time'
    DE = 'W. Europe Standard Time'
    FR = 'Romance Standard Time'
}
foreach ($zone in $supportedExitZones.GetEnumerator()) {
    $probe = [pscustomobject]@{ Ok = $true; PolicyAllowed = $true; Country = $zone.Key }
    Assert-Check ((Get-GuardExitWindowsTimeZone $probe) -ceq $zone.Value) "A verified $($zone.Key) exit resolves to its installed Windows time zone."
}
foreach ($country in 'US', 'CA', 'AU', 'ZZ', 'sg', '', 'SGP') {
    $probe = [pscustomobject]@{ Ok = $true; PolicyAllowed = $true; Country = $country }
    Assert-Check (-not (Get-GuardExitWindowsTimeZone $probe)) "Exit code '$country' leaves the startup zone unknown."
}
$probe = [pscustomobject]@{ Ok = $false; PolicyAllowed = $true; Country = 'SG' }
Assert-Check (-not (Get-GuardExitWindowsTimeZone $probe)) 'A failed probe cannot determine the Windows time zone.'
$probe.Ok = $true
$probe.PolicyAllowed = $false
Assert-Check (-not (Get-GuardExitWindowsTimeZone $probe)) 'A policy-denied exit cannot determine the Windows time zone.'
Assert-Check (-not (Get-GuardExitWindowsTimeZone $null)) 'A missing exit probe leaves the startup zone unknown.'
& {
    function Test-GuardSessionZoneInstalled([string]$Id) {
        if ($Id -cne 'Singapore Standard Time') { throw 'Unexpected Windows time zone lookup.' }
        $false
    }
    $probe = [pscustomobject]@{ Ok = $true; PolicyAllowed = $true; Country = 'SG' }
    Assert-Check (-not (Get-GuardExitWindowsTimeZone $probe)) 'A mapped zone missing from Windows leaves the startup zone unknown.'
}

Reset-Fixture
$status = Get-GuardNativeStatus
Assert-Check ($status.Ready -and $status.CanConfigure) 'Verified local state enables guarded launch.'

$statusDispatch = [scriptblock]::Create($ast.EndBlock.Statements[-1].Extent.Text)
Reset-Fixture
$status = & { $Mode = 'StatusOverview'; & $statusDispatch }
Assert-Check (
    $status.Ready -and $status.DesktopReady -and $status.CliReady -and $status.Claude -ceq 'Desktop verified' -and
    $script:InventoryCalls -eq 1 -and $script:ExitChecks -eq 1
) 'Overview prefers Desktop with both clients in a single inventory and protection check.'

Reset-Fixture
$script:CliPresent = $false
$status = & { $Mode = 'StatusOverview'; & $statusDispatch }
$consoleCliStatus = & { $Mode = 'StatusCli'; & $statusDispatch }
Assert-Check (
    $status.Ready -and $status.DesktopReady -and -not $status.CliReady -and $status.CliDiscovery -ceq 'Missing' -and
    -not $consoleCliStatus.Ready
) 'Overview accepts Desktop alone and explicit console CLI status still requires the CLI.'

Reset-Fixture
$script:DesktopPresent = $false
$status = & { $Mode = 'StatusOverview'; & $statusDispatch }
Assert-Check (
    $status.Ready -and $status.CliReady -and -not $status.DesktopReady -and $status.Claude -ceq 'Claude Code verified' -and
    $script:InventoryCalls -eq 1 -and $script:ExitChecks -eq 1
) 'Ordinary Overview status accepts CLI alone in a single inventory and protection check.'
$consoleDesktopStatus = & { $Mode = 'Status'; & $statusDispatch }
$consoleCliStatus = & { $Mode = 'StatusCli'; & $statusDispatch }
Assert-Check (-not $consoleDesktopStatus.Ready -and $consoleCliStatus.Ready) 'Explicit console statuses still select Desktop or CLI.'

Reset-Fixture
$script:DesktopPresent = $false
$afterStop = & { $Mode = 'StopClaude'; & $statusDispatch }
$afterAdopt = & { $Mode = 'Adopt'; & $statusDispatch }
Assert-Check (
    $afterStop.Ready -and $afterStop.CliReady -and -not $afterStop.DesktopReady -and
    $afterStop.Message -like 'No running Claude*' -and
    $afterAdopt.Ready -and $afterAdopt.CliReady -and -not $afterAdopt.DesktopReady -and -not $afterAdopt.SessionMonitored
) 'No-client stop and adoption return CLI-only readiness for the Overview cache.'

Reset-Fixture
$script:DesktopPresent = $false
$script:CliPresent = $false
$status = & { $Mode = 'StatusOverview'; & $statusDispatch }
Assert-Check (-not $status.Ready -and -not $status.CanConfigure -and -not $status.CliReady -and -not $status.DesktopReady) 'No verified client leaves Overview blocked.'

Reset-Fixture
$script:DesktopPresent = $false
$script:FixtureState = $null
$status = & { $Mode = 'StatusOverview'; & $statusDispatch }
Assert-Check (-not $status.Ready -and $status.CanConfigure -and $status.Firewall -ceq 'Setup required') 'CLI-only Overview offers firewall setup.'
$configured = Set-GuardNativeProtection
$status = & { $Mode = 'StatusOverview'; & $statusDispatch }
Assert-Check ($configured.Ready -and $status.Ready -and $status.CliReady -and -not $status.DesktopReady) 'CLI-only setup and the next ordinary Overview check report readiness.'

Reset-Fixture
$script:DesktopPresent = $false
$script:NoActiveRoute = $true
$status = & { $Mode = 'StatusOverview'; & $statusDispatch }
Assert-Check (-not $status.Ready -and $status.Route -ceq 'Unverified' -and $script:ExitChecks -eq 0) 'CLI fallback cannot turn an unverified VPN route into readiness.'

Reset-Fixture
$script:DesktopPresent = $false
$script:Rules.Remove($script:OldRule)
$status = & { $Mode = 'StatusOverview'; & $statusDispatch }
Assert-Check (-not $status.Ready -and $status.CanRepair -and $script:ExitChecks -eq 0) 'CLI fallback preserves missing firewall coverage.'

Reset-Fixture
$script:DesktopPresent = $false
$script:MockExitResult = [pscustomobject]@{ Ok = $true; PolicyAllowed = $false; Message = 'Fixture exit mismatch.' }
$status = & { $Mode = 'StatusOverview'; & $statusDispatch }
Assert-Check (-not $status.Ready -and $status.ExitStatus -ceq 'Policy mismatch' -and $script:ExitChecks -eq 1) 'CLI fallback preserves exit rejection without a second probe.'

Reset-Fixture
$script:DesktopPresent = $false
$script:CurrentZone = 'Pacific Standard Time'
$status = & { $Mode = 'StatusOverview'; & $statusDispatch }
Assert-Check (-not $status.Ready -and $status.TimeZoneStatus -ceq 'Mismatch') 'CLI fallback preserves the required startup time-zone match.'

Reset-Fixture
$script:FixtureState = $null
$status = Get-GuardNativeStatus
Assert-Check (-not $status.Ready -and $status.CanConfigure -and $status.FirewallSetupReason -ceq 'FirstSetup') 'Missing state requires setup before launch.'

Reset-Fixture
$script:FixtureState.VpnGuid = 'e66722c7-d6e4-460c-b254-22c1abb25e45'
foreach ($checkMode in 'StatusOverview', 'StatusCli') {
    $status = & { $Mode = $checkMode; & $statusDispatch }
    Assert-Check (
        $status.Firewall -ceq 'Setup required' -and $status.FirewallSetupReason -ceq 'AdapterChanged' -and
        $status.Route -ceq 'VPN route verified' -and $status.ProxyIssue -ceq 'None' -and
        $status.VpnName -ceq 'Fixture Wintun VPN' -and $status.RegionalStatus -ceq 'Allowed' -and
        $status.CanConfigure -and -not $status.CanRepair -and -not $status.Ready -and
        $status.RunningClaudeCount -eq 0 -and $status.ExitStatus -ceq 'Not checked' -and
        $script:ExitChecks -eq 0 -and $script:WriteCount -eq 0 -and $script:CreateCount -eq 0
    ) "$checkMode distinguishes a different adapter ID from first setup without trusting its name or probing the exit."
}

Reset-Fixture
$script:Rules.Remove($script:OldRule)
$status = Get-GuardNativeStatus
Assert-Check (
    -not $status.Ready -and $status.CanRepair -and $status.Firewall -eq 'Repair required' -and
    $status.Message -like '*effective rule missing*'
) 'Missing effective rules require repair before launch.'

Reset-Fixture
$script:Rules[$script:OldRule] = 'Outbound Allow'
$status = Get-GuardNativeStatus
Assert-Check (-not $status.Ready -and $status.Message -like '*missing or altered*') 'An altered effective rule disables launch.'

Reset-Fixture
$script:FixtureState.Adapters[0].Alias = 'Old adapter name'
$status = Get-GuardNativeStatus
Assert-Check (-not $status.Ready -and $status.Message -like '*interface changed*') 'A changed adapter invalidates saved coverage.'

Reset-Fixture
$script:FixtureState.Version = 0
$status = Get-GuardNativeStatus
Assert-Check (-not $status.Ready -and $status.Message -like '*incomplete or invalid*') 'An unsupported state version is rejected.'

Reset-Fixture
$script:FixtureState.Rules = @('Claude-VPN-Guard-Block-legacy')
$status = Get-GuardNativeStatus
Assert-Check (-not $status.Ready -and $status.Message -like '*incomplete or invalid*') 'Legacy upstream rule names are rejected.'

Reset-Fixture
$script:DailyPresent = $true
$status = Get-GuardNativeStatus
Assert-Check (-not $status.Ready -and $status.Message -like '*Daily Guard*') 'Existing Daily Guard policy prevents native readiness.'

Reset-Fixture
$script:Rules.Remove($script:OldRule)
$blocked = Invoke-GuardNativeDesktop
Assert-Check (
    -not $blocked.Ok -and $blocked.CanRepair -and -not $script:Started -and -not $script:StopRequested
) 'Launch requests repair before creating a process with unverified coverage.'

Reset-Fixture
$script:ProfilesBlocked = $true
Assert-Throws { Invoke-GuardNativeDesktop } 'Firewall profiles are unavailable'
Assert-Check (-not $script:Started) 'A disabled firewall profile stops launch without requesting repair.'

Reset-Fixture
$script:FixtureState.OwnerSid = ''
$script:Rules.Remove($script:OldRule)
$status = Get-GuardNativeStatus
Assert-Check (-not $status.Ready -and -not $status.CanRepair) 'Rules without a saved owner require explicit setup.'
Assert-Throws { Set-GuardNativeProtection -Repair } 'record the Windows account'

Reset-Fixture
$script:FailDuringSession = $true
Assert-Throws { Invoke-GuardNativeDesktop } 'effective rule missing'
Assert-Check ($script:Started -and $script:SleepCount -eq 1 -and $script:StopRequested) 'Losing a verified rule during a session requests shutdown.'

Reset-Fixture
$script:FailExitDuringSession = $true
$script:SimulateEventWake = $true
$script:LeaveProcessRunning = $true
$tripFailure = $null
try { $null = Invoke-GuardNativeDesktop } catch { $tripFailure = $_.Exception }
Assert-Check (
    $script:StopRequested -and $tripFailure.Data['ExitFailureStage'] -ceq 'Policy' -and
    $tripFailure.Data['ExitProbeAttempts'] -eq 1 -and $tripFailure.Data['ShutdownStatus'] -ceq 'Unconfirmed'
) 'A trip keeps its original probe failure and reports unconfirmed shutdown when the same process remains.'

& {
    function Restore-GuardSessionZone { throw 'Fixture time-zone recovery failure.' }
    Reset-Fixture
    $script:FailExitDuringSession = $true
    $script:SimulateEventWake = $true
    $tripFailure = $null
    try { $null = Invoke-GuardNativeDesktop } catch { $tripFailure = $_.Exception }
    Assert-Check (
        $script:StopRequested -and $tripFailure.Data['ExitFailureStage'] -ceq 'Policy' -and
        $tripFailure.Data['ShutdownStatus'] -ceq 'Confirmed' -and
        $tripFailure.Message -like '*time zone recovery failed*'
    ) 'A time-zone recovery error retains the exit probe and confirmed shutdown evidence.'
}

Reset-Fixture
$script:FailDuringSession = $true
$script:ChangeAdapterMetadataDuringSession = $true
$script:SimulateEventWake = $true
Assert-Throws { Invoke-GuardNativeDesktop } 'effective rule missing'
Assert-Check (
    $script:Started -and $script:SleepCount -eq 2 -and $script:StopRequested
) 'A covered adapter disconnect and a new IPv6-only interface keep the session running until firewall coverage actually fails.'

Reset-Fixture
$script:FailSecondCreate = $true
Assert-Throws { Set-GuardNativeProtection } 'failure creating the second rule'
Assert-Check (
    $script:CreateCount -eq 2 -and $script:RemovedRules.Count -eq 1 -and
    $script:RemovedRules[0] -ne $script:OldRule -and $script:Rules.Count -eq 1 -and
    $script:Rules.ContainsKey($script:OldRule) -and $script:WriteCount -eq 0
) 'Partial setup removes its staged rule and preserves the prior generation.'

& {
    $inventorySource = Join-Path $PSScriptRoot 'ApplicationInventory.ps1'
    $inventoryAst = [scriptblock]::Create([IO.File]::ReadAllText($inventorySource)).Ast
    foreach ($definition in $inventoryAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -in @('Initialize-GuardApplicationInterop', 'Get-GuardInventory', 'Get-GuardInventoryWithSignatures',
                'Start-GuardSignatureCheck', 'Receive-GuardSignatureCheck', 'Get-GuardSignaturePublisher')
    }, $false)) {
        . ([scriptblock]::Create($definition.Extent.Text))
    }

    $originalExe = $script:FixtureExe
    $readFixturePath = ${function:Test-Path}
    $startFixtureCli = ${function:Start-GuardNativeCli}
    $cliFixture = @{
        Process = $null
        Monitor = [Collections.Generic.List[object]]::new()
        WindowsZone = 'Tokyo Standard Time'
        PreviousZone = $null
    }
    $enabledPolicy = [pscustomobject]@{ Enabled = $true; MonitorIntervalSeconds = 300 }
    $verifiedExit = [pscustomobject]@{ Ok = $true; PolicyAllowed = $true; Attempts = 1; Country = 'JP'; Message = 'Fixture exit verified.' }
    $OnMonitoringStarted = [Action[System.Management.Automation.PSObject]] {
        param($Value)
        $cliFixture.Monitor.Add($Value)
    }
    function Get-AppxPackage {}
    function Get-GuardRegisteredCoworkServices {}
    function Test-Path {
        [CmdletBinding()]
        param([string]$LiteralPath, [string]$PathType)
        if ($PathType -eq 'Container') { return $false }
        & $readFixturePath -LiteralPath $LiteralPath -PathType $PathType
    }
    function Get-Command {
        [CmdletBinding()]
        param([string]$Name, [string]$CommandType)
        if ($Name -cne 'claude.exe' -or $CommandType -ne 'Application') { throw 'Unexpected fixture executable lookup.' }
        if ($missingFromPath) { return }
        if ($shadowed) { [pscustomobject]@{ Path = 'C:\NativeGuardFixture\Shadowed\claude.exe' } }
        [pscustomobject]@{ Path = $script:FixtureExe }
    }
    function Test-GuardAnthropicSignature([string]$Path) { $signed -and $Path -ieq $script:FixtureExe }
    function Get-GuardSessionZone { $cliFixture.WindowsZone }
    function Start-GuardSessionZone([string]$Id) {
        if ($Id) {
            $cliFixture.PreviousZone = $cliFixture.WindowsZone
            $cliFixture.WindowsZone = $Id
        }
    }
    function Restore-GuardSessionZone {
        if ($cliFixture.PreviousZone) {
            $cliFixture.WindowsZone = $cliFixture.PreviousZone
            $cliFixture.PreviousZone = $null
        }
    }
    function Start-GuardNativeCli([string]$Path, [string[]]$Arguments) {
        if ($cliFixture.WindowsZone -cne 'Tokyo Standard Time') { throw 'CLI started before the exit time zone matched.' }
        $job = & $startFixtureCli $Path $Arguments
        $cliFixture.Process = $job.Root
        $cliFixture.Process.HasExited = -not $keepRunning
        $job
    }
    function Get-GuardRunningProcesses($Inventory, [switch]$DetectNewWorkers) {
        if ($cliFixture.Process -and -not $cliFixture.Process.HasExited) {
            [pscustomobject]@{ Id = $cliFixture.Process.Id; Created = 4200L; SessionId = 1; Path = $script:FixtureExe }
        }
    }
    function Test-GuardSessionProcessRunning($Identity) {
        if ($Identity.Id -ne $cliFixture.Process.Id) { throw 'Wrong fixture CLI identity.' }
        -not $cliFixture.Process.HasExited
    }
    function Invoke-GuardExitCheck($Policy, [bool]$AllowRetry, [string]$LocalIpv4) {
        $script:ExitChecks++
        if ($script:ExitChecks -eq 1) { return $script:MockExitResult }
        if ($cliFixture.Monitor.Count -ne 1 -or $cliFixture.Process.HasExited) { throw 'CLI probe ran outside active monitoring.' }
        [pscustomobject]@{ Ok = $false; PolicyAllowed = $false; FailureStage = 'TLS'; Attempts = 3; Message = 'Fixture TLS probe failed.' }
    }
    function Wait-GuardMonitorTick($Watcher, [int]$Milliseconds) {
        if (++$script:SleepCount -gt 1) { throw 'CLI monitor failed to stop after the network change.' }
        $true
    }

    $folder = Join-Path ([IO.Path]::GetTempPath()) ('native-cli-fixture-' + [guid]::NewGuid().ToString('N'))
    $cliPath = Join-Path $folder 'claude.exe'
    try {
        $null = [IO.Directory]::CreateDirectory($folder)
        [IO.File]::WriteAllText($cliPath, 'Inert Native Guard inventory fixture')
        $script:FixtureExe = $cliPath
        Reset-Fixture
        $missingFromPath = $true
        $shadowed = $false
        $inventory = Get-GuardInventory
        Assert-Check (-not $inventory.CliPath -and $inventory.CliDiscovery -ceq 'Missing') 'Native CLI inventory recognizes that PATH has no candidate.'

        $missingFromPath = $false
        $shadowed = $true
        $signed = $true
        $inventory = Get-GuardInventory
        Assert-Check (-not $inventory.CliPath -and $inventory.CliDiscovery -ceq 'Rejected') 'Native CLI inventory rejects the first PATH candidate without selecting a later binary.'

        $shadowed = $false
        $signed = $false
        $inventory = Get-GuardInventory
        Assert-Check (-not $inventory.CliPath -and -not $inventory.Programs.Count) 'Native CLI inventory skips an executable without a verified signature.'

        $signed = $true
        $script:MockExitPolicy = $enabledPolicy
        $script:MockExitResult = $verifiedExit
        $status = Get-GuardNativeStatus -Cli
        Assert-Check (
            $status.Ready -and $status.CliReady -and -not $status.DesktopReady -and $status.ProtectedTargetCount -eq 1 -and
            $status.TimeZoneStatus -ceq 'Matched'
        ) 'Native inventory recognizes a signed standalone CLI on the simulated PATH.'
        $cliArguments = @('--print', '', 'two words', 'a"b')
        $script:ExitChecks = 0
        $keepRunning = $false
        $cli = Invoke-GuardNativeDesktop -Cli -Arguments $cliArguments
        Assert-Check (
            $cli.Ok -and $cli.ExitCode -eq 17 -and $script:ObservedArgs.Count -eq 4 -and
            $script:ObservedArgs[0] -ceq '--print' -and $script:ObservedArgs[1] -ceq '' -and
            $script:ObservedArgs[2] -ceq 'two words' -and $script:ObservedArgs[3] -ceq 'a"b'
        ) 'Guarded CLI forwards arguments and preserves the child exit code.'

        Reset-Fixture
        $cliFixture.Process = $null
        $keepRunning = $true
        $script:MockExitPolicy = $enabledPolicy
        $script:MockExitResult = [pscustomobject]@{ Ok = $true; PolicyAllowed = $false; Attempts = 1; Message = 'Fixture exit policy denied launch.' }
        $launchError = $null
        try { $null = Invoke-GuardNativeDesktop -Cli -Arguments $cliArguments } catch { $launchError = $_.Exception }
        Assert-Check (
            $launchError.Message -like '*Fixture exit policy denied launch*' -and
            $launchError.Data['ShutdownStatus'] -ceq 'NotAttempted' -and
            $script:ExitChecks -eq 1 -and -not $cliFixture.Process -and
            -not $script:StopRequested -and -not $cliFixture.Monitor.Count
        ) 'An exit policy denial refuses the standalone CLI before startup.'

        $script:ExitChecks = 0
        $script:MockExitResult = $verifiedExit
        $cliFixture.WindowsZone = 'Pacific Standard Time'
        $zoneError = $null
        try { $null = Invoke-GuardNativeDesktop -Cli -Arguments $cliArguments } catch { $zoneError = $_.Exception }
        Assert-Check (
            $zoneError.Data['TimeZoneStatus'] -ceq 'Mismatch' -and
            $zoneError.Data['WindowsTimeZone'] -ceq 'Pacific Standard Time' -and
            $zoneError.Data['ExitTimeZone'] -ceq 'Tokyo Standard Time' -and
            $zoneError.Data['ShutdownStatus'] -ceq 'NotAttempted' -and
            -not $cliFixture.Process -and $cliFixture.WindowsZone -ceq 'Pacific Standard Time'
        ) 'A mismatched Windows time zone blocks default standalone CLI startup without changing the zone.'

        $script:ExitChecks = 0
        $sessionError = $null
        try { $null = Invoke-GuardNativeDesktop -Cli -Zone Auto -Arguments $cliArguments } catch { $sessionError = $_.Exception }
        Assert-Check (
            $cliFixture.Monitor.Count -eq 1 -and $cliFixture.Monitor[0].SessionMonitored -and
            $cliFixture.Monitor[0].RunningClaudeCount -eq 1 -and $cliFixture.Monitor[0].ExitStatus -ceq 'Verified' -and
            $script:SleepCount -eq 1 -and $script:ExitChecks -eq 2
        ) 'Auto matches the zone before standalone CLI startup and Guard rechecks its exit after a network event.'
        Assert-Check (
            $sessionError.Message -like '*Fixture TLS probe failed*' -and $sessionError.Data['ExitFailureStage'] -ceq 'TLS' -and
            $sessionError.Data['ExitProbeAttempts'] -eq 3 -and $sessionError.Data['ShutdownStatus'] -ceq 'Confirmed' -and
            $script:StopRequested -and $cliFixture.Process.HasExited -and
            $cliFixture.WindowsZone -ceq 'Pacific Standard Time' -and
            $script:WriteCount -eq 0 -and $script:CreateCount -eq 0 -and $script:RemovedRules.Count -eq 0
        ) 'An in-session exit probe failure stops the CLI, restores the zone, and leaves the saved rules intact.'
    } finally {
        $script:FixtureExe = $originalExe
        [IO.File]::Delete($cliPath)
        if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder) }
    }
}

Reset-Fixture
$script:ProxyPresent = $true
$status = Get-GuardNativeStatus
Assert-Check (-not $status.Ready -and $status.Message -like '*proxy configured*') 'A configured proxy blocks launch readiness.'

Reset-Fixture
$script:NewProgram = 'C:\NativeGuardFixture\Updated\Claude.exe'
$blocked = Invoke-GuardNativeDesktop -Cli -Arguments @('--version')
Assert-Check (
    -not $blocked.Ok -and $blocked.CanRepair -and $null -eq $script:ObservedArgs
) 'An updated program with no rule coverage is held before its first guarded launch.'
$repaired = Set-GuardNativeProtection -Repair
$script:MockExitPolicy = [pscustomobject]@{ Enabled = $true }
$script:MockExitResult = [pscustomobject]@{ Ok = $true; PolicyAllowed = $false; Message = 'Blocked by the exit policy.' }
Assert-Throws { Invoke-GuardNativeDesktop -Cli -Arguments @('--version') } 'Blocked by the exit policy'
Assert-Check ($null -eq $script:ObservedArgs) 'A repaired firewall still requires the enabled exit policy to pass.'
$script:MockExitResult = [pscustomobject]@{ Ok = $true; PolicyAllowed = $true; Country = 'JP'; Message = 'Fixture exit verified.' }
$launched = Invoke-GuardNativeDesktop -Cli -Arguments @('--version')
Assert-Check (
    $repaired.Ok -and $launched.Ok -and $script:ObservedArgs[0] -eq '--version' -and
    $script:CreateCount -eq 1 -and $script:FixtureState.Rules -contains $script:OldRule -and
    $script:FixtureState.VpnGuid -eq $script:Pin
) 'Repair retains existing protection and verifies the added rule before launch.'

Reset-Fixture
$script:VpnChanged = $true
Assert-Throws { Set-GuardNativeProtection -Repair } 'saved VPN is no longer active'
Assert-Check (
    $script:CreateCount -eq 0 -and $script:WriteCount -eq 0
) 'Launch-time repair cannot silently switch to another VPN.'

$core = Join-Path $BuildDirectory 'NetworkCore.ps1'
$coreErrors = $null
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    # The distributable pair contains the generated core. Inspect it without
    # activating any compiled Guard types in this fixture's runspace.
    $package = Join-Path $BuildDirectory 'ClaudeGuardNativeConsole-2.1.2.16-x64.exe'
    $image = [Reflection.Assembly]::ReflectionOnlyLoadFrom((Resolve-Path -LiteralPath $package).Path)
    $reader = [IO.StreamReader]::new($image.GetManifestResourceStream('NetworkCore.ps1'))
    try { $coreSource = $reader.ReadToEnd() } finally { $reader.Dispose() }
    $coreAst = [System.Management.Automation.Language.Parser]::ParseInput($coreSource, [ref]$tokens, [ref]$coreErrors)
} else {
    # PowerShell 7 runs against the matching generated script in the build directory.
    $coreAst = [System.Management.Automation.Language.Parser]::ParseFile($core, [ref]$tokens, [ref]$coreErrors)
}
if ($coreErrors.Count) { throw ($coreErrors | Out-String) }
$escaping = $coreAst.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -ceq 'ConvertTo-GuardNativeArgument'
}, $false)
. ([scriptblock]::Create($escaping.Extent.Text))
$quoted = Get-GuardNativeCliCommandLine @('', 'two words', 'a"b', 'C:\a\')
Assert-Check ($quoted -ceq '"" "two words" "a\"b" "C:\a\\"') 'Native argument quoting preserves empty values, quotes and trailing separators.'

Reset-Fixture
$script:ProxyPresent = $true
$unchanged = Set-GuardNativeProtection -Refresh
Assert-Check (
    $unchanged.Ok -and $script:RefreshChecked -and $script:WriteCount -eq 0 -and
    $script:CreateCount -eq 0 -and $script:FixtureState.VpnGuid -eq $script:Pin
) 'Healthy background refresh keeps the pinned VPN and performs no policy write.'

Reset-Fixture
$script:ProxyPresent = $true
$script:Rules.Remove($script:OldRule)
$refreshed = Set-GuardNativeProtection -Refresh
Assert-Check (
    $refreshed.Ok -and $script:RefreshChecked -and $script:WriteCount -eq 1 -and
    $script:CreateCount -eq 1 -and $script:FixtureState.VpnGuid -eq $script:Pin -and
    $script:Rules.ContainsKey($script:FixtureState.Rules[0])
) 'Refresh repairs coverage without relying on a connected VPN or repinning.'

Reset-Fixture
$script:NewProgram = 'C:\NativeGuardFixture\Updated\Claude.exe'
$obsoleteRule = 'ClaudeGuardNative-Block-0451a40d99f34ef6892ad8aea82474bd-0'
$script:Rules[$obsoleteRule] = 'Outbound Block'
$retained = Set-GuardNativeProtection -Refresh
Assert-Check (
    $retained.Ok -and $script:WriteCount -eq 1 -and $script:CreateCount -eq 1 -and
    $script:FixtureState.Rules.Count -eq 2 -and $script:FixtureState.Rules -contains $script:OldRule -and
    $script:Rules.ContainsKey($script:OldRule) -and $script:RemovedRules.Count -eq 1 -and
    $script:RemovedRules[0] -eq $obsoleteRule
) 'Adding an updated program keeps its previously enforced rules and replaces only obsolete coverage.'

Reset-Fixture
$script:NewProgram = 'C:\NativeGuardFixture\Updated\Claude.exe'
$script:HiddenInstalledProgram = 'C:\NativeGuardFixture\Cli\claude.exe'
$script:FixtureState.Rules += $obsoleteRule
$script:Rules[$obsoleteRule] = 'Outbound Block'
$script:RulePrograms[$obsoleteRule] = $script:HiddenInstalledProgram
$retained = Set-GuardNativeProtection -Refresh
Assert-Check (
    $retained.Ok -and $script:CreateCount -eq 1 -and $script:FixtureState.Rules.Count -eq 3 -and
    $script:FixtureState.Rules -contains $obsoleteRule -and $script:RemovedRules.Count -eq 0 -and
    $script:HiddenInstalledProgram -notin (Get-GuardInventory).Programs
) 'Refresh retains recorded protection for an installed CLI that is missing from its PATH.'

Reset-Fixture
$script:NewProgram = 'C:\NativeGuardFixture\Updated\Claude.exe'
$script:ExistingProgram = 'E:\NativeGuardFixture\Previous\Claude.exe'
$script:Rules[$obsoleteRule] = 'Outbound Block'
$script:RulePrograms[$obsoleteRule] = $script:ExistingProgram
$refreshed = Set-GuardNativeProtection -Refresh
Assert-Check (
    $refreshed.Ok -and $script:WriteCount -eq 1 -and $script:CreateCount -eq 1 -and
    $script:FixtureState.VpnGuid -eq $script:Pin -and $script:FixtureState.Rules.Count -eq 2 -and
    $script:Rules.ContainsKey($obsoleteRule) -and $script:RemovedRules.Count -eq 0
) 'Refresh adds verified coverage while a formerly discovered executable is still running.'
$script:ExistingProgram = $null
$cleaned = Set-GuardNativeProtection -Refresh
Assert-Check (
    $cleaned.Ok -and $script:WriteCount -eq 1 -and $script:CreateCount -eq 1 -and
    $script:RemovedRules.Count -eq 1 -and $script:RemovedRules[0] -eq $obsoleteRule
) 'Refresh prunes obsolete rules once the old process exits, even when coverage already matches.'

Reset-Fixture
$script:FixtureState.Rules += $obsoleteRule
$script:Rules[$obsoleteRule] = 'Outbound Block'
$shrunk = Set-GuardNativeProtection -Refresh
Assert-Check (
    $shrunk.Ok -and $script:WriteCount -eq 1 -and $script:CreateCount -eq 0 -and
    $script:FixtureState.Rules.Count -eq 1 -and $script:FixtureState.Rules[0] -eq $script:OldRule -and
    $script:RemovedRules.Count -eq 1 -and $script:RemovedRules[0] -eq $obsoleteRule
) 'Refresh removes a recorded rule when its program disappears from the verified scope.'

Reset-Fixture
$script:NewProgram = 'C:\NativeGuardFixture\Updated\Claude.exe'
$script:Rules[$obsoleteRule] = 'Outbound Block'
& {
    $enterMutex = ${function:Enter-GuardNativeMutex}
    function Enter-GuardNativeMutex([string]$Name) {
        if ($Name -eq $script:GuardSessionMutexName) { return }
        & $enterMutex $Name
    }
    Assert-Throws { Set-GuardNativeProtection } 'A guarded session is already running'
    Assert-Throws { Remove-GuardNativeProtection } 'A guarded session is already running'
    $deferred = Set-GuardNativeProtection -Refresh -Background
    Assert-Check ($deferred.Ok -and -not $deferred.Ready -and $deferred.GuardReason -eq 'maintenance-deferred' -and
        $script:WriteCount -eq 0 -and $script:CreateCount -eq 0 -and $script:RemovedRules.Count -eq 0
    ) 'A scheduled refresh defers under a session lock without changing rules or issuing evidence.'
    $refreshed = Set-GuardNativeProtection -Refresh
    Assert-Check (
        $refreshed.Ok -and $script:WriteCount -eq 1 -and $script:CreateCount -eq 1 -and
        $script:Rules.ContainsKey($obsoleteRule) -and $script:RemovedRules.Count -eq 0
    ) 'Only additive refresh proceeds while the monitor holds the session lock.'
}

Reset-Fixture
$script:NewProgram = 'C:\NativeGuardFixture\Updated\Claude.exe'
$script:Started = $true
$script:FailStagedVerification = $true
Assert-Throws { Set-GuardNativeProtection -Refresh } 'staged coverage was not effective'
Assert-Check (
    $script:WriteCount -eq 0 -and $script:CreateCount -eq 1 -and $script:RemovedRules.Count -eq 1 -and
    $script:Rules.ContainsKey($script:OldRule) -and $script:FixtureState.Rules[0] -eq $script:OldRule -and
    -not $script:StopRequested
) 'Failed in-session refresh removes its staged block and leaves the original rule and state in place.'

Reset-Fixture
$script:FixtureState.OwnerSid = 'S-1-5-18'
Assert-Throws { Set-GuardNativeProtection -Refresh } 'another Windows user'
Assert-Check ($script:CreateCount -eq 0 -and $script:WriteCount -eq 0) 'Refresh rejects a different policy owner before writing.'

& {
    . (Join-Path $PSScriptRoot 'ApplicationInventory.ps1')
    $discoverRegistration = ${function:Get-GuardRegisteredCoworkServices}
    $servicePath = 'C:\NativeGuardFixture\Store\cowork-svc.exe'
    $desktopProcess = [pscustomobject]@{ SessionId = 1; ProcessName = 'Claude'; Id = 43; Path = $script:FixtureExe }
    $serviceProcess = [pscustomobject]@{ SessionId = 0; ProcessName = 'cowork-svc'; Id = 44; Path = $servicePath }
    $service = [pscustomobject]@{ Name = 'CoworkVMServiceStore'; Running = $true; Id = 44; Path = $servicePath; ResolvedPath = $servicePath }
    $trustedRegistration = $true
    $duplicateService = $false
    $signedService = $false
    $rawService = [pscustomobject]@{ Name = 'CoworkVMService'; State = 'Running'; StartName = 'LocalSystem'; ProcessId = 44; PathName = '' }
    $inventory = [pscustomobject]@{
        Programs = @($script:FixtureExe, $servicePath)
        Packages = @([pscustomobject]@{ Family = 'AnthropicPBC.Claude_fnn82j28hfe8t'; Root = 'C:\NativeGuardFixture\Store' })
        Services = @($service)
    }
    function Get-GuardRunningProcesses($Inventory, [switch]$DetectNewWorkers) {
        $serviceProcess
        if ($desktopProcess) { $desktopProcess }
    }
    function Get-GuardRegisteredCoworkServices {
        if ($trustedRegistration) { $service } else { & $discoverRegistration }
        if ($duplicateService) { $service }
    }
    function Get-CimInstance($ClassName, $Filter) {
        if ($ClassName -ne 'Win32_Service' -or $Filter -cne "Name='CoworkVMServiceStore' OR Name='CoworkVMService'") { throw 'Unexpected service query.' }
        $rawService
    }
    function Test-GuardAnthropicSignature([string]$Path) { $signedService -and $Path -ieq $logical }
    $clients = @(Get-GuardNativeClientProcesses $inventory)
    Assert-Check ($clients.Count -eq 1 -and $clients[0].Id -eq 43 -and $servicePath -in $inventory.Programs) 'The signed Store service retains firewall coverage without counting as an open Claude session.'
    $service.Id = 45
    Assert-Check (@(Get-GuardNativeClientProcesses $inventory).Count -eq 2) 'A process that does not match the registered service still blocks rule replacement.'

    $websiteRoot = 'C:\NativeGuardFixture\WindowsApps\Claude'
    $websiteResolvedRoot = Join-Path $PSScriptRoot 'Website Claude Storage'
    $logical = Join-Path $websiteRoot 'app\resources\cowork-svc.exe'
    $physical = Join-Path $websiteResolvedRoot 'app\resources\cowork-svc.exe'
    $websitePackage = [pscustomobject]@{ Family = 'Claude_pzs8sxrjxfjjc'; Root = $websiteRoot; ResolvedRoot = $websiteResolvedRoot }
    $inventory.Packages = @($websitePackage)
    $inventory.Programs = @($script:FixtureExe, $logical, $physical)
    $service.Name = 'CoworkVMService'
    $service.Id = 44
    $service.Path = $logical
    $service.ResolvedPath = $physical
    $serviceProcess.Path = $physical
    $clients = @(Get-GuardNativeClientProcesses $inventory)
    Assert-Check (
        $clients.Count -eq 1 -and $clients[0].Id -eq 43 -and $logical -in $inventory.Programs -and $physical -in $inventory.Programs
    ) 'The website package service is background when its process uses the covered physical executable.'

    $service.Path = $physical
    $serviceProcess.Path = $logical
    Assert-Check (@(Get-GuardNativeClientProcesses $inventory).Id -eq 43) 'The registered physical and logical service paths identify the same website package executable.'
    $desktopProcess = $null
    Assert-Check (@(Get-GuardNativeClientProcesses $inventory).Count -eq 0) 'A website service alone leaves no open Claude user session.'
    $desktopProcess = [pscustomobject]@{ SessionId = 1; ProcessName = 'Claude'; Id = 43; Path = $script:FixtureExe }

    foreach ($case in @(
        @{ Record = $service; Property = 'Name'; Value = 'CoworkVMServiceStore'; Reason = 'the wrong registered service name' }
        @{ Record = $service; Property = 'Id'; Value = 45; Reason = 'a different registered PID' }
        @{ Record = $service; Property = 'Running'; Value = $false; Reason = 'a stopped registration' }
        @{ Record = $service; Property = 'Path'; Value = 'C:\Outside\cowork-svc.exe'; Reason = 'a registration path outside the package' }
        @{ Record = $serviceProcess; Property = 'Path'; Value = 'C:\Outside\cowork-svc.exe'; Reason = 'a different running image' }
        @{ Record = $serviceProcess; Property = 'SessionId'; Value = 1; Reason = 'a non-service Windows session' }
        @{ Record = $websitePackage; Property = 'ResolvedRoot'; Value = 'C:\UnrelatedPackage'; Reason = 'an unexpected physical package root' }
        @{ Record = $inventory; Property = 'Programs'; Value = @($script:FixtureExe, $logical); Reason = 'missing executable coverage' }
    )) {
        $property = $case.Record.PSObject.Properties[$case.Property]
        $previous = $property.Value
        $property.Value = $case.Value
        try {
            Assert-Check (@(Get-GuardNativeClientProcesses $inventory -DetectNewWorkers).Count -eq 2) "The website worker blocks rule replacement with $($case.Reason)."
        } finally { $property.Value = $previous }
    }

    $trustedRegistration = $false
    $rawService.PathName = '"' + $logical + '"'
    Assert-Check (@(Get-GuardNativeClientProcesses $inventory).Count -eq 2) 'A cached website service remains counted when fresh signature verification fails.'
    $signedService = $true
    $rawService.StartName = 'FixtureUser'
    Assert-Check (@(Get-GuardNativeClientProcesses $inventory).Count -eq 2) 'A registered signed website service remains counted when it runs outside LocalSystem.'
    $trustedRegistration = $true
    $duplicateService = $true
    Assert-Check (@(Get-GuardNativeClientProcesses $inventory).Count -eq 2) 'Multiple trusted service records cannot hide a process with an ambiguous PID.'
}

& {
    . (Join-Path $PSScriptRoot 'NativeSession.ps1')
    $script:SessionJournal = Join-Path (Split-Path $core -Parent) ("zone-fixture-{0}.json" -f [guid]::NewGuid().ToString('N'))
    $script:CurrentZone = 'UTC'
    function Get-GuardSessionZoneJournal { $script:SessionJournal }
    function Get-GuardSessionZone { $script:CurrentZone }
    function Set-GuardSessionZone([string]$Id) {
        if (-not $script:IgnoreZoneChange) { $script:CurrentZone = $Id }
    }

    try {
        Start-GuardSessionZone ''
        Assert-Check ($script:CurrentZone -eq 'UTC' -and -not [IO.File]::Exists($script:SessionJournal)) 'A check-only session zone creates no recovery journal.'
        Start-GuardSessionZone 'Tokyo Standard Time'
        Assert-Check (
            $script:CurrentZone -eq 'Tokyo Standard Time' -and [IO.File]::Exists($script:SessionJournal)
        ) 'Opt-in session time zone creates a recovery journal before applying.'
        Restore-GuardSessionZone
        Assert-Check ($script:CurrentZone -eq 'UTC' -and -not [IO.File]::Exists($script:SessionJournal)) 'Session time zone restores and clears the journal.'
        Start-GuardSessionZone 'Tokyo Standard Time'
        $script:CurrentZone = 'Pacific Standard Time'
        Restore-GuardSessionZone
        Assert-Check (
            $script:CurrentZone -eq 'Pacific Standard Time' -and -not [IO.File]::Exists($script:SessionJournal)
        ) 'Session recovery preserves a later user change.'

        Reset-Fixture
        $script:CurrentZone = 'Pacific Standard Time'
        $status = Get-GuardNativeStatus
        Assert-Check (
            -not $status.Ready -and $status.TimeZoneStatus -ceq 'Mismatch' -and
            $status.WindowsTimeZone -ceq 'Pacific Standard Time' -and $status.ExitTimeZone -ceq 'Tokyo Standard Time'
        ) 'The launch status explains which Windows time zone disagrees with a verified Japanese exit.'
        Assert-Throws { Invoke-GuardNativeDesktop } 'does not match'
        Assert-Throws { Invoke-GuardNativeDesktop -Zone 'Pacific Standard Time' } 'selected session time zone must be'
        Assert-Check (-not $script:Started -and -not [IO.File]::Exists($script:SessionJournal)) 'A default or conflicting explicit zone refuses to launch without changing Windows.'

        $script:IgnoreZoneChange = $true
        Assert-Throws { Invoke-GuardNativeDesktop -Zone Auto } 'does not match'
        Assert-Check (
            -not $script:Started -and $script:CurrentZone -eq 'Pacific Standard Time' -and
            -not [IO.File]::Exists($script:SessionJournal)
        ) 'An automatic change must read back as the correct Windows zone before launch.'
        $script:IgnoreZoneChange = $false

        Reset-Fixture
        $script:MockExitResult.Country = 'SG'
        $script:CurrentZone = 'Singapore Standard Time'
        $status = Get-GuardNativeStatus
        Assert-Check (
            $status.Ready -and $status.TimeZoneStatus -ceq 'Matched' -and
            $status.ExitTimeZone -ceq 'Singapore Standard Time'
        ) 'A verified Singapore exit with a matching Windows time zone allows launch readiness.'
        $script:CurrentZone = 'Pacific Standard Time'
        $script:ExitChecks = 0
        $script:FailExitDuringSession = $true
        $script:SimulateEventWake = $true
        Assert-Throws { Invoke-GuardNativeDesktop -Zone Auto } 'Exit verification failed during this session'
        Assert-Check (
            $script:Started -and $script:StopRequested -and $script:CurrentZone -ceq 'Pacific Standard Time' -and
            -not [IO.File]::Exists($script:SessionJournal)
        ) 'Auto uses the Singapore exit time zone and restores the prior zone after a stopped session.'

        Reset-Fixture
        $script:MockExitResult.Country = 'US'
        $status = Get-GuardNativeStatus
        Assert-Throws { Invoke-GuardNativeDesktop -Zone Auto } 'cannot be determined'
        Assert-Check (
            -not $status.Ready -and $status.TimeZoneStatus -ceq 'Unknown' -and -not $script:Started
        ) 'A verified country without a supported time zone still blocks automatic launch.'
    } finally {
        $script:IgnoreZoneChange = $false
        [IO.File]::Delete($script:SessionJournal)
    }
}

& {
    $writer = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -ceq 'Save-GuardNativeState'
    }, $false)
    . ([scriptblock]::Create($writer.Extent.Text))
    function Assert-GuardNativeFolder {}
    function Initialize-GuardAdministratorDirectory([string]$Path) {}

    $folder = Join-Path ([IO.Path]::GetTempPath()) ('native-state-fixture-' + [guid]::NewGuid().ToString('N'))
    $priorFolder = $script:GuardFolder
    $priorFile = $script:GuardState
    try {
        $null = [IO.Directory]::CreateDirectory($folder)
        $script:GuardFolder = $folder
        $script:GuardState = Join-Path $folder 'firewall.json'
        Save-GuardNativeState ([pscustomobject]@{ Generation = 'first' })
        Save-GuardNativeState ([pscustomobject]@{ Generation = 'second' })
        $saved = [IO.File]::ReadAllText($script:GuardState) | ConvertFrom-Json
        Assert-Check ($saved.Generation -ceq 'second' -and [IO.Directory]::GetFiles($folder).Length -eq 1) 'Replacing saved rule state works in Windows PowerShell without a backup path.'
    } finally {
        [IO.File]::Delete((Join-Path $folder 'firewall.json'))
        if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder) }
        $script:GuardFolder = $priorFolder
        $script:GuardState = $priorFile
    }
}

# --- New 2.0.0 telemetry, proxy issue, exit policy, and event-driven monitor tests ---
Reset-Fixture
$script:MockExitPolicy = $null
$status = Get-GuardNativeStatus
Assert-Throws { Invoke-GuardNativeDesktop } 'No saved exit policy'
Assert-Check (
    $status.VpnName -ceq 'Fixture Wintun VPN' -and $status.BlockedAdapterCount -eq 1 -and
    $status.ProtectedTargetCount -eq 1 -and $status.DesktopReady -and $status.CliReady -and
    $status.ExitStatus -ceq 'Not configured' -and $status.ProxyIssue -ceq 'None' -and
    -not $status.Ready -and $status.TimeZoneStatus -ceq 'ExitPolicyMissing' -and -not $script:Started
) 'Status identifies a missing exit policy and blocks launch.'
$script:MockExitPolicy = [pscustomobject]@{ Enabled = $false }
$status = Get-GuardNativeStatus
Assert-Throws { Invoke-GuardNativeDesktop } 'requires public exit verification'
Assert-Check ($status.ExitStatus -ceq 'Disabled' -and -not $status.Ready -and
    $status.TimeZoneStatus -ceq 'ExitVerificationRequired' -and -not $script:Started) 'Status distinguishes a saved disabled exit policy.'

Reset-Fixture
$script:ProxyPresent = $true
$script:ProxyIssueKind = 'AutoDetect'
$status = Get-GuardNativeStatus
Assert-Check (-not $status.Ready -and $status.ProxyIssue -ceq 'AutoDetect') 'Status surfaces exact ProxyIssue classification for UI recovery.'

Reset-Fixture
$script:MockExitPolicy = [pscustomobject]@{ Enabled = $true; MonitorIntervalSeconds = 45 }
$script:MockExitResult = [pscustomobject]@{
    Ok = $true; PolicyAllowed = $false; Ip = '203.0.113.99'; MaskedIp = '203.0.*.*'
    Country = 'SG'; Colo = 'SIN'; Message = 'Blocked: country outside allowlist.'
}
$status = Get-GuardNativeStatus
Assert-Check (
    -not $status.Ready -and $status.ExitStatus -ceq 'Policy mismatch' -and
    $status.ExitMaskedIp -ceq '203.0.*.*' -and $status.ExitCountry -ceq 'SG'
) 'Enabled exit policy mismatch blocks launch readiness and reports masked IPv4.'
Assert-Throws { Invoke-GuardNativeDesktop } 'country outside allowlist'
Assert-Check (-not $script:Started) 'Launch refuses to start Claude when pre-launch exit policy fails.'

Reset-Fixture
$script:MockExitPolicy = [pscustomobject]@{ Enabled = $true; MonitorIntervalSeconds = 45 }
$script:MockExitResult = [pscustomobject]@{
    Ok = $true; PolicyAllowed = $true; Ip = '203.0.113.42'; MaskedIp = '203.0.*.*'
    Country = 'JP'; Colo = 'NRT'; Message = 'Exit verified: 203.0.*.* (JP/NRT)'
}
$status = Get-GuardNativeStatus
Assert-Check ($status.Ready -and $status.ExitStatus -ceq 'Verified' -and $status.ExitCountry -ceq 'JP') 'Enabled exit policy match allows launch readiness.'

Reset-Fixture
$script:MockExitPolicy = [pscustomobject]@{ Enabled = $true; MonitorIntervalSeconds = 300 }
$script:MockExitResult = [pscustomobject]@{
    Ok = $true; PolicyAllowed = $true; Ip = '203.0.113.42'; MaskedIp = '203.0.*.*'
    Country = 'JP'; Colo = 'NRT'; Message = 'Exit verified'
}
$script:FailExitDuringSession = $true
$script:SimulateEventWake = $true
Assert-Throws { Invoke-GuardNativeDesktop } 'Exit verification failed during this session'
Assert-Check ($script:Started -and $script:StopRequested -and $script:ExitChecks -eq 2) 'Route/interface event wakeup triggers immediate in-session exit recheck and stops Claude on drift.'

Reset-Fixture
$script:FailDuringSession = $true
$script:SimulateEventWake = $false
Assert-Throws { Invoke-GuardNativeDesktop } 'effective rule missing'
Assert-Check ($script:InventoryCalls -eq 2) 'Tiered session monitoring caches inventory across quiet ticks while still catching rule loss immediately.'

& {
    $desktop = [pscustomobject]@{
        Id = 120; ParentId = 100; Created = 1000L; SessionId = 1; ProcessName = 'Claude'; Path = $script:FixtureExe
    }
    $worker = [pscustomobject]@{
        Id = 130; ParentId = 110; Created = 2000L; SessionId = 1; ProcessName = 'claude'
        Path = 'D:\NativeGuardFixture\Code\claude.exe'
    }
    $workerRule = 'ClaudeGuardNative-Block-078fdcfdbecb4a8fb046212ccb9cd232-1'
    $script:AdoptClients = @($desktop)
    $script:AdoptRoots = [Collections.Generic.List[int]]::new()
    $script:AdoptStopped = [Collections.Generic.List[int]]::new()
    $script:AdoptPublished = [Collections.Generic.List[object]]::new()
    $OnMonitoringStarted = [Action[System.Management.Automation.PSObject]] {
        param($Value)
        $script:AdoptPublished.Add($Value)
    }
    function Get-GuardRunningProcesses($Inventory) { $script:AdoptClients }
    function Get-GuardInventory {
        $script:InventoryCalls++
        [pscustomobject]@{
            DesktopPaths = @($script:FixtureExe)
            DesktopProcessPaths = @($script:FixtureExe)
            DesktopCodePaths = @($script:NewProgram | Where-Object { $_ })
            Programs = @($script:FixtureExe) + @($script:NewProgram | Where-Object { $_ })
            Packages = @()
        }
    }
    $rejectWorkerOwner = $false
    $denyWorkerStop = $false
    $rejectWorkerSignature = $false
    $rejectWorkerCoverage = $false
    $workerExited = $false
    function Test-GuardAnthropicSignature([string]$Path) {
        $Path -eq $script:FixtureExe -or ($Path -eq $worker.Path -and -not $rejectWorkerSignature)
    }
    function Confirm-GuardSessionRoot($Client, [string]$OwnerSid) {
        if ($OwnerSid -cne $script:FixtureState.OwnerSid) { throw 'Wrong fixture owner.' }
        $script:AdoptRoots.Add($Client.Id)
        if ($Client.Id -eq $worker.Id -and $rejectWorkerOwner) {
            throw (New-GuardProcessIdentityFailure 'Fixture worker belongs to another Windows user.')
        }
        if ($Client.Id -eq $worker.Id -and $denyWorkerStop) {
            throw (New-GuardProcessIdentityFailure 'Fixture terminate access denied.')
        }
        -not ($Client.Id -eq $worker.Id -and $workerExited)
    }
    function Test-GuardSessionProcessRunning($Identity) {
        $script:AdoptStopped -notcontains $Identity.Id -and -not ($Identity.Id -eq $worker.Id -and $workerExited)
    }
    function Stop-GuardRunningProcesses($Inventory, $Process, $Identity) {
        if ($Process -and $Process.Id -ne $Identity.Id) { throw 'A different fixture process was selected for shutdown.' }
        $script:AdoptStopped.Add($Identity.Id)
    }
    function Start-GuardSessionZone { throw 'Adoption changed the session time zone.' }
    function Restore-GuardSessionZone { throw 'Adoption restored the session time zone.' }
    function Start-Process { throw 'Adoption tried to start a duplicate client.' }
    function Wait-GuardMonitorTick($Watcher, [int]$Milliseconds) {
        $script:SleepCount++
        if ($script:SleepCount -eq 1) {
            $script:AdoptClients += $worker
            $script:NewProgram = $worker.Path
            if (-not $rejectWorkerCoverage) {
                $script:FixtureState.Rules += $workerRule
                $script:Rules[$workerRule] = 'Outbound Block'
            }
        } elseif ($script:SleepCount -eq 2) {
            $script:Rules.Remove($script:OldRule)
        } else { throw 'Fixture monitor failed to detect missing coverage.' }
        $false
    }

    Reset-Fixture
    $status = Get-GuardNativeStatus
    Assert-Check (
        $status.RunningClaudeCount -eq 1 -and -not $status.Ready -and -not $status.SessionMonitored -and
        $script:AdoptRoots.Count -eq 0 -and $script:AdoptStopped.Count -eq 0 -and $script:AdoptPublished.Count -eq 0
    ) 'Status reports the existing process without attaching or stopping it.'

    $script:Rules.Remove($script:OldRule)
    $unverified = Invoke-GuardNativeDesktop -Adopt
    Assert-Check (
        -not $unverified.Ok -and -not $unverified.SessionMonitored -and $unverified.CanRepair -and
        $script:AdoptRoots.Count -eq 0 -and $script:AdoptStopped.Count -eq 0 -and $script:AdoptPublished.Count -eq 0
    ) 'Missing firewall coverage leaves an existing process running and offers an explicit repair.'

    Reset-Fixture
    $script:MockExitPolicy = [pscustomobject]@{ Enabled = $true; MonitorIntervalSeconds = 45 }
    $script:MockExitResult = $null
    $unverified = Invoke-GuardNativeDesktop -Adopt
    Assert-Check (
        -not $unverified.Ok -and -not $unverified.SessionMonitored -and $unverified.ExitStatus -eq 'Probe failed' -and
        $script:AdoptStopped.Count -eq 0 -and $script:AdoptPublished.Count -eq 0
    ) 'A missing result from the enabled exit check leaves the existing process untouched.'

    $script:AdoptRoots.Clear()
    Reset-Fixture
    $script:MockExitPolicy = $null
    $lost = Invoke-GuardNativeDesktop -Adopt
    Assert-Check (
        -not $lost.Ok -and $lost.AdoptedSession -and $lost.ShutdownStatus -ceq 'Confirmed' -and
        $lost.Message -like '*effective rule missing*' -and
        $script:AdoptPublished.Count -eq 2 -and $script:AdoptPublished[0].SessionMonitored -and
        $script:AdoptPublished[0].ExitStatus -eq 'Disabled' -and $script:AdoptPublished[1].RunningClaudeCount -eq 2 -and
        ($script:AdoptRoots -join ',') -eq '120,130' -and ($script:AdoptStopped -join ',') -eq '120,130'
    ) 'Adoption monitors verified clients in place, admits a newly covered worker, and stops scoped processes if enforcement fails.'

    & {
        Reset-Fixture
        $script:MockExitPolicy = $null
        $script:AdoptClients = @($desktop)
        $script:AdoptStopped.Clear()
        $script:AdoptPublished.Clear()
        function Get-GuardInventory {
            [pscustomobject]@{
                DesktopPaths = @(); DesktopProcessPaths = @(); DesktopCodePaths = @(); Packages = @()
                Programs = @($desktop.Path); CliProcessPaths = @($desktop.Path); CliPath = $desktop.Path
            }
        }
        function Wait-GuardMonitorTick { $script:Rules.Remove($script:OldRule); $false }
        $adoptedCli = Invoke-GuardNativeDesktop -Adopt
        Assert-Check (
            -not $adoptedCli.Ok -and $adoptedCli.AdoptedSession -and $adoptedCli.ShutdownStatus -ceq 'Unconfirmed' -and
            $adoptedCli.Message -like '*effective rule missing*' -and $script:AdoptPublished.Count -eq 1 -and
            $script:AdoptStopped.Count -eq 1 -and $script:AdoptStopped[0] -eq $desktop.Id
        ) 'GUI adoption stops the identified standalone CLI root and reports its unverified descendants.'
    }

    function Start-GuardSessionZone([string]$Id) {}
    function Restore-GuardSessionZone {}
    function Start-Process {
        [CmdletBinding()]
        param([string]$FilePath, [switch]$PassThru)
        if ($FilePath -ne $desktop.Path -or -not $PassThru) { throw 'Unexpected Desktop fixture launch.' }
        $script:AdoptClients = @($desktop)
        $process = [pscustomobject]@{ Id = $desktop.Id; HasExited = $false }
        Add-Member -InputObject $process -MemberType ScriptMethod -Name Dispose -Value {}
        $process
    }
    function Get-GuardStartedProcessIdentity($StartedProcess, [string]$ExpectedPath) {
        [pscustomobject]@{ Id = $desktop.Id; Created = $desktop.Created; SessionId = $desktop.SessionId }
    }
    $cases = @(
        @{ Rejection = ''; Failure = 'effective rule missing'; Exits = 2; Confirmed = '130'
            Published = 2; Stopped = '120,130'; Description = 'Desktop launch includes verified independent Code roots in fail-closed shutdown.' }
        @{ Rejection = 'Owner'; Failure = 'another Windows user'; Exits = 1; Confirmed = '130'; IdentityFailure = $true
            Published = 1; Stopped = '120'; Description = 'Desktop launch leaves a separate worker alone if it belongs to another user.' }
        @{ Rejection = 'Access'; Failure = 'terminate access denied'; Exits = 1; Confirmed = '130'; IdentityFailure = $true
            Published = 1; Stopped = '120'; Description = 'Desktop stops its verified root and reports unconfirmed shutdown if Windows denies termination access to a live worker.' }
        @{ Rejection = 'Signature'; Failure = 'tied to a verified Desktop or native CLI process'; Exits = 1; Confirmed = ''; IdentityFailure = $true
            Published = 1; Stopped = '120'; Description = 'Desktop launch leaves an independent worker of unverified publisher alone.' }
        @{ Rejection = 'Coverage'; Failure = 'rule count changed'; Exits = 1; Confirmed = ''
            Published = 1; Stopped = '120'; Description = 'Desktop launch leaves an independent worker with missing firewall coverage alone.' }
        @{ Rejection = 'Exit'; Failure = 'Exit verification failed during this session'; Exits = 2; Confirmed = '130'
            Published = 1; Stopped = '120,130'; Description = 'An exit trip stops the newly verified Code worker before publishing an updated monitoring status.' }
    )
    foreach ($case in $cases) {
        Reset-Fixture
        $script:AdoptClients = @()
        $script:AdoptRoots.Clear()
        $script:AdoptPublished.Clear()
        $script:AdoptStopped.Clear()
        $rejectWorkerOwner = $case.Rejection -eq 'Owner'
        $denyWorkerStop = $case.Rejection -eq 'Access'
        $rejectWorkerSignature = $case.Rejection -eq 'Signature'
        $rejectWorkerCoverage = $case.Rejection -eq 'Coverage'
        $script:FailExitDuringSession = $case.Rejection -eq 'Exit'
        $script:MockExitPolicy = [pscustomobject]@{ Enabled = $true; MonitorIntervalSeconds = 300 }
        $script:MockExitResult = [pscustomobject]@{ Ok = $true; PolicyAllowed = $true; Country = 'JP'; Message = 'Fixture exit verified.' }
        $desktopFailure = $null
        try { $null = Invoke-GuardNativeDesktop }
        catch { $desktopFailure = $_.Exception }
        Assert-Check (
            $desktopFailure -and $desktopFailure.Message -like "*$($case.Failure)*" -and
            (!$case.IdentityFailure -or ($desktopFailure.Data['ProcessIdentityFailure'] -and
                $desktopFailure.Data['ShutdownStatus'] -ceq 'Unconfirmed')) -and
            $script:ExitChecks -eq $case.Exits -and
            ($script:AdoptRoots -join ',') -eq $case.Confirmed -and
            $script:AdoptPublished.Count -eq $case.Published -and
            -not $script:AdoptPublished[0].AdoptedSession -and
            $script:AdoptPublished[$case.Published - 1].RunningClaudeCount -eq $case.Published -and
            ($script:AdoptStopped -join ',') -eq $case.Stopped
        ) $case.Description
    }

    Reset-Fixture
    $script:AdoptClients = @()
    $script:AdoptRoots.Clear()
    $script:AdoptPublished.Clear()
    $script:AdoptStopped.Clear()
    $workerExited = $true
    Assert-Throws { Invoke-GuardNativeDesktop } 'effective rule missing'
    Assert-Check (
        $script:SleepCount -eq 2 -and $script:ExitChecks -eq 1 -and
        ($script:AdoptStopped -join ',') -eq '120' -and
        $script:AdoptPublished.Count -gt 0 -and -not @($script:AdoptPublished | Where-Object RunningClaudeCount -NE 1).Count
    ) 'A vanished worker does not trip Desktop monitoring, affect its running count, or recheck the exit before a later firewall failure.'

    $child = [pscustomobject]@{
        Id = 140; ParentId = $worker.Id; Created = 3000L; SessionId = 1; Path = 'D:\NativeGuardFixture\Code\helper.exe'
    }
    $childInventory = [pscustomobject]@{ Programs = @($worker.Path, $child.Path); DesktopCodePaths = @($worker.Path) }
    $knownScope = @{}
    $knownScope[$worker.Id] = $worker
    $childFailure = $null
    try { $null = Update-GuardSessionScope $knownScope @($worker, $child) $childInventory $script:FixtureState.OwnerSid -Attach }
    catch { $childFailure = $_.Exception }
    Assert-Check (
        $childFailure -and $childFailure.Data['ProcessIdentityFailure'] -and
        $childFailure.Message -like '*could not be tied to a verified Desktop or native CLI process*' -and
        $knownScope.ContainsKey($worker.Id) -and -not $knownScope.ContainsKey($child.Id)
    ) 'An exited process stays in shutdown scope but cannot authorize a newly discovered child.'

    & {
        Reset-Fixture
        $script:AdoptClients = @()
        $script:AdoptPublished.Clear()
        $script:AdoptStopped.Clear()
        $startDesktopFixture = ${function:Start-Process}
        function Start-Process {
            [CmdletBinding()]
            param([string]$FilePath, [switch]$PassThru)
            $script:ClosingDesktop = & $startDesktopFixture @PSBoundParameters
            $script:ClosingDesktop
        }
        function Wait-GuardMonitorTick {
            $script:SleepCount++
            if ($script:SleepCount -gt 1) { throw 'Desktop monitoring continued after its fixture exited.' }
            $script:AdoptClients = @()
            $script:ClosingDesktop.HasExited = $true
            $false
        }
        function Test-GuardSessionProcessRunning($Identity) { $script:AdoptClients.Id -contains $Identity.Id }
        $closed = Invoke-GuardNativeDesktop
        Assert-Check (
            $closed.Ok -and $closed.Message -like '*session ended*' -and
            $script:AdoptPublished.Count -eq 1 -and $script:AdoptStopped.Count -eq 0
        ) 'Desktop monitoring ends normally after the launched client closes on its own.'
    }

    & {
        Reset-Fixture
        $script:AdoptRoots.Clear()
        $script:AdoptPublished.Clear()
        $script:AdoptStopped.Clear()
        $script:AdoptReadCount = 0
        $script:NewProgram = $worker.Path
        $script:FixtureState.Rules += $workerRule
        $script:Rules[$workerRule] = 'Outbound Block'
        $rejectedWorker = [pscustomobject]@{
            Id = 140; ParentId = 111; Created = 3000L; SessionId = 1; ProcessName = 'claude'; Path = $worker.Path
        }
        function Get-GuardRunningProcesses {
            $script:AdoptReadCount++
            $desktop
            if ($script:AdoptReadCount -ge 3) { $worker; $rejectedWorker }
        }
        function Confirm-GuardSessionRoot($Client, [string]$OwnerSid) {
            if ($OwnerSid -cne $script:FixtureState.OwnerSid) { throw 'Wrong fixture owner.' }
            $script:AdoptRoots.Add($Client.Id)
            if ($Client.Id -eq $rejectedWorker.Id) {
                throw (New-GuardProcessIdentityFailure 'Fixture worker belongs to another Windows user.')
            }
            $true
        }
        $workerExited = $false
        $lostBeforePublication = Invoke-GuardNativeDesktop -Adopt
        Assert-Check (
            -not $lostBeforePublication.Ok -and $lostBeforePublication.Message -like '*another Windows user*' -and
            $lostBeforePublication.ProcessIdentityFailure -and $lostBeforePublication.ShutdownStatus -ceq 'Unconfirmed' -and
            $script:AdoptPublished.Count -eq 0 -and ($script:AdoptRoots -join ',') -eq '120,130,140' -and
            ($script:AdoptStopped -join ',') -eq '120,130'
        ) 'A first-tick identity failure stops the verified roots and reports that shutdown could not be confirmed.'
    }
}

Reset-Fixture
$script:Started = $true
& {
    function Open-GuardSessionProcess($Client, [string]$OwnerSid) {
        if ($Client.Id -ne 42 -or $Client.SessionId -ne 1 -or $Client.Path -cne $script:FixtureExe -or
            $OwnerSid -cne $script:FixtureState.OwnerSid) {
            throw 'Wrong fixture snapshot selected for stop verification.'
        }
        if ($Client.Created -ne 4200L) { return $null }
        $script:ManualRootHandle = [pscustomobject]@{ Disposed = $false }
        Add-Member -InputObject $script:ManualRootHandle -MemberType ScriptMethod -Name Dispose -Value { $this.Disposed = $true }
        $script:ManualRootHandle
    }
    function Test-GuardSessionProcessRunning($Identity) {
        $Identity.Id -eq 42 -and $Identity.Created -eq 4200L -and $script:Started
    }
    function Stop-GuardRunningProcesses($Inventory, $StartedProcess, $StartedIdentity, $VerifiedRoot) {
        if ($StartedProcess -or $StartedIdentity.Id -ne 42 -or $StartedIdentity.Created -ne 4200L -or
            -not [object]::ReferenceEquals($VerifiedRoot, $script:ManualRootHandle) -or $VerifiedRoot.Disposed) {
            throw 'Manual stop failed to retain the verified fixture snapshot and its open handle.'
        }
        $script:StopRequested = $true
        $script:Started = $false
    }
    $stoppedRes = Stop-GuardClaudeSessions
    Assert-Check (
        $stoppedRes.Ok -and $script:StopRequested -and $script:ManualRootHandle.Disposed -and
        $stoppedRes.Message -like '*Stopped 1 Claude process tree*'
    ) 'Manual stop passes the exact handle to shutdown and disposes it after stopping the Desktop tree.'
    Reset-Fixture
    $script:Started = $true
    function Get-GuardInventory {
        [pscustomobject]@{
            CliPath = $script:FixtureExe; CliDiscovery = 'Verified'; CliProcessPaths = @($script:FixtureExe)
            Programs = @($script:FixtureExe); DesktopPaths = @(); DesktopProcessPaths = @(); Packages = @()
        }
    }
    $partial = Stop-GuardClaudeSessions
    Assert-Check (
        $script:StopRequested -and -not $script:Started -and $script:ManualRootHandle.Disposed -and -not $partial.Ok -and -not $partial.Ready -and
        $partial.ShutdownStatus -ceq 'Unconfirmed' -and $partial.Message -like '*cannot verify all descendants*'
    ) 'Manual stop terminates the identified standalone CLI root and reports unverified descendants.'

    & {
        Reset-Fixture
        $script:Started = $true
        $script:StopDiscoveryCount = 0
        function Get-GuardRunningProcesses($Inventory) {
            $script:StopDiscoveryCount++
            if ($script:StopDiscoveryCount -eq 1) {
                [pscustomobject]@{ Id = 42; ParentId = 10; Created = 4100L; SessionId = 1; Path = $script:FixtureExe }
            }
        }
        $staleStop = Stop-GuardClaudeSessions
        Assert-Check (
            -not $staleStop.Ok -and -not $staleStop.Ready -and $staleStop.ShutdownStatus -ceq 'Unconfirmed' -and
            $staleStop.Message -like '*cannot verify all descendants*' -and
            -not $script:StopRequested -and $script:Started -and $script:StopDiscoveryCount -ge 2
        ) 'Manual stop skips a stale CLI snapshot, preserves its live replacement, and reports that CLI descendants remain unverified.'
    }

    & {
        Reset-Fixture
        $script:Started = $true
        function Stop-GuardRunningProcesses { throw 'Fixture shutdown failed.' }
        Assert-Throws { Stop-GuardClaudeSessions } 'Fixture shutdown failed.'
        Assert-Check $script:ManualRootHandle.Disposed 'Manual stop disposes the verified handle when shutdown fails.'
    }
}

& {
    Reset-Fixture
    $script:AdmissionCoverageChecks = 0
    function Assert-GuardNativeCoverage {
        $script:AdmissionCoverageChecks++
        if ($script:AdmissionCoverageChecks -eq 2) {
            $failure = [InvalidOperationException]::new('A new Claude program appeared during admission.')
            $failure.Data['NewProgramCoverageMissing'] = $true
            throw $failure
        }
    }
    $failure = $null
    try { $null = Invoke-GuardNativeDesktop }
    catch { $failure = $_.Exception }
    Assert-Check (
        $failure -and $failure.Data['CanRepair'] -and $failure.Data['RetryAfterRepair'] -and
        $failure.Data['GuardReason'] -ceq 'firewall-coverage' -and $failure.Data['Route'] -ceq 'VPN route verified' -and
        $failure.Data['ShutdownStatus'] -ceq 'NotAttempted' -and -not $script:Started
    ) 'A new program during the final admission check requests repair before starting Claude and preserves the verified route.'
}

Write-Output "$script:Passed offline Native Guard checks passed."
