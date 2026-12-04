param(
    [ValidateSet('Status','StatusCli','StatusOverview','Configure','Repair','Launch','LaunchCli','Adopt','Refresh','RemoveRules','StopClaude')][string]$Mode,
    [string]$TimeZoneId,
    [string[]]$CliArguments,
    [Action[System.Management.Automation.PSObject]]$OnMonitoringStarted,
    [Func[bool]]$StudioStopRequested
)

$ErrorActionPreference = 'Stop'
$script:GuardRulePrefix = 'ClaudeGuardNative-Block'
$script:GuardFirewallMutexName = 'Global\ClaudeGuardNativeFirewallSetup'
$script:GuardSessionMutexName = 'Global\ClaudeGuardNativeSession'
$script:GuardSignatureCache = @{}
$script:GuardShutdownConfirmSeconds = 5
$script:GuardInventoryRefreshSeconds = 10
$script:ProgramDataRoot = [Environment]::GetFolderPath('CommonApplicationData')
$script:GuardFolder = Join-Path $script:ProgramDataRoot 'ClaudeGuardNative'
$script:GuardState = Join-Path $script:GuardFolder 'firewall.json'

function New-GuardResult([string]$Message = 'Checking local protection.') {
    [pscustomobject]@{
        Ok = $true
        Ready = $false
        CanConfigure = $false
        CanRepair = $false
        Route = 'Not checked'
        Firewall = 'Not checked'
        Claude = 'Not checked'
        Message = $Message
        ExitCode = 0
        VpnName = ''
        BlockedAdapterCount = 0
        ProtectedTargetCount = 0
        DesktopReady = $false
        CliReady = $false
        CliDiscovery = ''
        ProxyIssue = 'None'
        ExitStatus = 'Not checked'
        ExitFailureStage = ''
        ExitProbeAttempts = 0
        ProcessIdentityFailure = $false
        ShutdownStatus = ''
        TimeZoneStatus = ''
        WindowsTimeZone = ''
        ExitTimeZone = ''
        ExitIp = ''
        ExitMaskedIp = ''
        ExitCountry = ''
        ExitColo = ''
        CheckedUtc = [DateTime]::UtcNow.ToString('O')
        ExitCheckedUtc = ''
        RefreshTaskState = 'Not checked'
        DesktopAutoStart = $false
        RunningClaudeCount = 0
        SessionMonitored = $false
        AdoptedSession = $false
    }
}

function Test-GuardDesktopAutoStart {
    if ('ClaudeGuardNative.DesktopHygiene' -as [type]) {
        return [bool][ClaudeGuardNative.DesktopHygiene]::HasAutoStartWarning()
    }
    $false
}

function Get-GuardRefreshTaskState {
    if (-not (Get-Command -Name 'Get-ScheduledTask' -ErrorAction SilentlyContinue)) {
        return 'Unavailable'
    }
    try {
        $task = Get-ScheduledTask -TaskPath '\' -ErrorAction SilentlyContinue |
            Where-Object TaskName -eq 'Claude Guard Native Refresh' | Select-Object -First 1
        if (-not $task) { return 'Not installed' }
        $state = [string]$task.State
        $info = $null
        if (Get-Command -Name 'Get-ScheduledTaskInfo' -ErrorAction SilentlyContinue) {
            try { $info = Get-ScheduledTaskInfo -TaskName 'Claude Guard Native Refresh' -TaskPath '\' -ErrorAction SilentlyContinue }
            catch { $info = $null }
        }
        if ($info -and $info.LastRunTime -and $info.LastRunTime.Year -gt 2000) {
            if ($state -eq 'Ready' -and $null -ne $info.LastTaskResult -and
                $info.LastTaskResult -notin 0,0x41300,0x41301,0x41303) {
                return ('Refresh failed (' + $info.LastTaskResult + ', ' + $info.LastRunTime.ToString('yyyy-MM-dd HH:mm') + ')')
            }
            return ("$state (last: " + $info.LastRunTime.ToString('yyyy-MM-dd HH:mm') + ')')
        }
        return $state
    } catch {
        return 'Unavailable'
    }
}

function Get-GuardExitPolicy {
    if ('ClaudeGuardNative.ExitPolicyStore' -as [type]) {
        return [ClaudeGuardNative.ExitPolicyStore]::Load()
    }
    $null
}

function Get-GuardAdapterIpv4($Vpn) {
    if (-not $Vpn -or -not $Vpn.ifIndex) { return $null }
    if (-not (Get-Command -Name 'Get-NetIPAddress' -ErrorAction SilentlyContinue)) { return $null }
    try {
        $addr = Get-NetIPAddress -InterfaceIndex ([int]$Vpn.ifIndex) -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.IPAddress -and $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1' } |
            Select-Object -First 1
        if ($addr) { return [string]$addr.IPAddress }
    } catch { }
    $null
}

function Invoke-GuardExitCheck($Policy, [bool]$AllowRetry, [string]$LocalIpv4, [string]$ExpectedVpnGuid) {
    if (-not $Policy -or -not $Policy.Enabled) { return $null }
    if (-not ('ClaudeGuardNative.ExitProbe' -as [type])) { return $null }
    if (-not $LocalIpv4) {
        throw (New-GuardExitFailure 'Windows did not expose an IPv4 address on the verified VPN for the exit check.' 'Bind')
    }
    if (-not $ExpectedVpnGuid) { throw (New-GuardExitFailure 'The expected VPN identity is missing.' 'Bind') }
    $vpn = Get-GuardVpnAdapter $ExpectedVpnGuid
    if ((Get-GuardAdapterIpv4 $vpn) -cne $LocalIpv4) {
        throw (New-GuardExitFailure 'The verified VPN source changed before the exit check.' 'Bind')
    }
    [ClaudeGuardNative.ExitProbe]::CheckOnInterface($Policy, 6000, $AllowRetry, $LocalIpv4, [int]$vpn.ifIndex, [string]$vpn.InterfaceGuid)
}

function New-GuardExitFailure([string]$Message, [string]$Stage, [int]$Attempts = 0, [switch]$Mismatch) {
    $failure = [InvalidOperationException]::new($Message)
    $failure.Data['ExitStatus'] = if ($Mismatch) { 'Policy mismatch' } else { 'Probe failed' }
    $failure.Data['ExitFailureStage'] = $Stage
    $failure.Data['ExitProbeAttempts'] = $Attempts
    $failure
}

function Add-GuardFailureContext([string]$Message, [Exception]$Cause) {
    $failure = [InvalidOperationException]::new($Message, $Cause)
    foreach ($key in $Cause.Data.Keys) { $failure.Data[$key] = $Cause.Data[$key] }
    $failure
}

function Set-GuardFailureDetails($Answer, [Exception]$Failure) {
    foreach ($field in @('ProxyIssue', 'ExitStatus', 'ExitFailureStage', 'ExitProbeAttempts', 'ProcessIdentityFailure', 'ShutdownStatus',
            'TimeZoneStatus', 'WindowsTimeZone', 'ExitTimeZone', 'ExitCheckedUtc')) {
        if ($Failure.Data.Contains($field)) { $Answer.$field = $Failure.Data[$field] }
    }
}

function Get-GuardStartupTimeZone($Probe) {
    $required = [string](Get-GuardExitWindowsTimeZone $Probe)
    try { $current = [string](Get-GuardSessionZone) } catch { $current = '' }
    if (-not $required -or -not $current) {
        $status = 'Unknown'
        $message = if (-not $required) {
            'The expected Windows time zone cannot be determined. Verify an exit in JP, SG, KR, TW, HK, GB, DE, or FR and make sure its time zone is installed in Windows.'
        } else {
            'Windows could not report its current system time zone.'
        }
    } elseif ($current -cne $required) {
        $status = 'Mismatch'
        $message = "The Windows time zone '$current' does not match '$required', which the verified exit requires. Change it in Windows or select the verified exit time zone for this guarded session."
    } else {
        $status = 'Matched'
        $message = ''
    }
    [pscustomobject]@{
        TimeZoneStatus = $status
        WindowsTimeZone = $current
        ExitTimeZone = $required
        Message = $message
    }
}

function New-GuardTimeZoneFailure($ZoneCheck, [string]$Message = $ZoneCheck.Message) {
    $failure = [InvalidOperationException]::new($Message)
    $failure.Data['TimeZoneStatus'] = $ZoneCheck.TimeZoneStatus
    $failure.Data['WindowsTimeZone'] = $ZoneCheck.WindowsTimeZone
    $failure.Data['ExitTimeZone'] = $ZoneCheck.ExitTimeZone
    $failure
}

function New-GuardNetworkWatcher {
    if ('ClaudeGuardNative.NetworkChangeWatcher' -as [type]) {
        return [ClaudeGuardNative.NetworkChangeWatcher]::new($true)
    }
    $null
}

function Wait-GuardMonitorTick($Watcher, [int]$Milliseconds) {
    if ($Watcher) {
        return [bool]$Watcher.Wait($Milliseconds)
    }
    Start-Sleep -Milliseconds $Milliseconds
    return $false
}

function Assert-GuardNativeFolder {
    try { $item = Get-Item -LiteralPath $script:GuardFolder -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return }
    if ($item -and (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint))) {
        throw 'The native firewall state directory is not a regular directory.'
    }
    Assert-GuardAdministratorDirectory $script:GuardFolder
}

function Read-GuardNativeState {
    Assert-GuardNativeFolder
    if (-not (Test-Path -LiteralPath $script:GuardState -PathType Leaf)) { return $null }
    $file = Get-Item -LiteralPath $script:GuardState -Force
    if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 1MB) {
        throw 'The native firewall state file could not be trusted.'
    }
    $state = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
    $pin = [guid]::Empty
    $names = @($state.Rules)
    if ($state.Version -ne 1 -or -not [guid]::TryParse([string]$state.VpnGuid, [ref]$pin) -or
        $pin -eq [guid]::Empty -or -not $names.Count -or
        @($names | Where-Object { $_ -cnotmatch '^ClaudeGuardNative-Block-[a-f0-9]{32}-[0-9]+$' }).Count -or
        @($names | Sort-Object -Unique).Count -ne $names.Count) {
        throw 'The native firewall state file is incomplete or invalid.'
    }
    if ($state.OwnerSid -and $state.OwnerSid -cne (Get-GuardNativeOwner)) {
        throw 'This native firewall policy belongs to another Windows user.'
    }
    $state
}

function Get-GuardNativeOwner {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $identity.User.Value } finally { $identity.Dispose() }
}

function Assert-GuardNoDailyPolicy {
    $daily = Join-Path $script:ProgramDataRoot 'ClaudeVPNGuard\daily-mode.json'
    if (Test-Path -LiteralPath $daily) {
        throw 'The installed Daily Guard policy is still configured. Native Guard cannot verify a native launch while that separate policy is present.'
    }
}

function Get-GuardNativeDesktop($Inventory) {
    $paths = @($Inventory.DesktopPaths | Where-Object { (Split-Path -Leaf $_) -ieq 'Claude.exe' })
    foreach ($path in $paths) {
        if (-not (Test-GuardAnthropicSignature $path)) { continue }
        $registered = @($Inventory.Packages | Where-Object {
            $path.StartsWith($_.Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
        })
        if ($registered.Count -gt 1) { throw 'More than one Windows package matched Claude Desktop.' }
        $appId = $null
        if ($registered.Count -eq 1) {
            $family = $registered[0].Family
            $package = @(Get-AppxPackage -ErrorAction Stop | Where-Object PackageFamilyName -eq $family)
            if ($package.Count -ne 1) { throw 'The Claude Desktop package registration changed.' }
            $manifest = Get-AppxPackageManifest -Package $package[0].PackageFullName -ErrorAction Stop
            $entry = @($manifest.Package.Applications.Application | Where-Object {
                $_.Id -and $_.Executable -and ([IO.Path]::GetFullPath((Join-Path $package[0].InstallLocation $_.Executable)) -ieq $path)
            })
            if ($entry.Count -ne 1) { continue }
            $appId = "$family!$($entry[0].Id)"
        }
        [pscustomobject]@{ Path = $path; AppId = $appId }
        return
    }
    throw 'No supported, publisher-verified Claude Desktop installation was found.'
}

function Get-GuardNativeCli($Inventory) {
    if (-not $Inventory.CliPath -or $Inventory.Programs -notcontains $Inventory.CliPath -or
        -not (Test-GuardAnthropicSignature $Inventory.CliPath)) {
        throw 'No supported, publisher-verified native Claude Code executable was found on PATH.'
    }
    [pscustomobject]@{ Path = $Inventory.CliPath; AppId = $null }
}

function Get-GuardNativeContext([string]$Pin, $Status, [switch]$Cli, [switch]$Setup, [switch]$AllowVpnDown, $CachedInventory, [switch]$CoverageOnly, [switch]$Overview) {
    if ($AllowVpnDown) {
        if (-not $Pin) { throw 'A saved VPN is required for background refresh.' }
        $vpn = Get-GuardPinnedVpnAdapter $Pin
    } else {
        Assert-GuardNoProxy
        $vpn = Get-GuardVpnAdapter $Pin
    }
    if ($Status) {
        $Status.Route = 'VPN route verified'
        if ($vpn.Name) { $Status.VpnName = [string]$vpn.Name }
    }
    $adapters = @(Get-GuardBlockedAdapters $vpn -AllowVpnDown:$AllowVpnDown)
    if (-not $adapters.Count) { throw 'Windows did not expose the other interfaces for verification.' }
    if ($Status) {
        $Status.BlockedAdapterCount = @($adapters | Where-Object { $_.Ipv4Present -ne $false }).Count
    }
    $inventory = if ($null -ne $CachedInventory) { $CachedInventory } else { Get-GuardInventory }
    $verifiedDesktop = $null
    $verifiedCli = $null
    if ($Status) {
        $Status.ProtectedTargetCount = @($inventory.Programs).Count + @($inventory.Packages).Count
        try { $verifiedDesktop = Get-GuardNativeDesktop $inventory; $Status.DesktopReady = $true } catch { $Status.DesktopReady = $false }
        try { $verifiedCli = Get-GuardNativeCli $inventory; $Status.CliReady = $true } catch { $Status.CliReady = $false }
        $Status.CliDiscovery = if (-not $Status.CliReady -and $inventory.CliDiscovery -eq 'Verified') { 'Rejected' } else { [string]$inventory.CliDiscovery }
    }
    $desktop = $null
    $usingCli = $Cli
    if (-not $CoverageOnly) {
        if ($Cli) {
            $desktop = Get-GuardNativeCli $inventory
        } elseif ($Overview) {
            $desktop = $verifiedDesktop
            if (-not $desktop) {
                if (-not $verifiedCli) { throw 'No supported, publisher-verified Claude Desktop or native Claude Code executable was found.' }
                $desktop = $verifiedCli
                $usingCli = $true
            }
        } elseif ($Setup) {
            try { $desktop = Get-GuardNativeDesktop $inventory }
            catch { $desktop = Get-GuardNativeCli $inventory }
        } else {
            $desktop = Get-GuardNativeDesktop $inventory
        }
    }
    if ($Status -and -not $CoverageOnly) { $Status.Claude = if ($usingCli) { 'Claude Code verified' } else { 'Desktop verified' } }
    $specifications = @(Get-GuardSpecifications $inventory $adapters)
    if (-not $specifications.Count) { throw 'No Claude firewall coverage could be determined.' }
    [pscustomobject]@{ Vpn = $vpn; Adapters = $adapters; Inventory = $inventory; Desktop = $desktop; Rules = $specifications }
}

function Get-GuardNativeFingerprint($Context, [switch]$ForSession) {
    $parts = @([string]$Context.Vpn.InterfaceGuid, [string]$Context.Desktop.Path, [string]$Context.Desktop.AppId)
    if ($ForSession) {
        # The current route and firewall checks determine whether adapter changes are safe.
        $parts += @($Context.Inventory.Programs | Sort-Object)
        $parts += @($Context.Inventory.Packages | ForEach-Object Sid | Sort-Object)
        return $parts -join [Environment]::NewLine
    }
    $parts += @($Context.Adapters | ForEach-Object {
        '{0}|{1}|{2}|{3}' -f $_.InterfaceGuid, $_.Name, $_.Status, $_.Ipv4Present
    } | Sort-Object)
    $parts += @($Context.Rules | ForEach-Object {
        '{0}|{1}|{2}|{3}' -f $_.Alias, $_.Program, $_.Package, $_.RemoteAddress
    } | Sort-Object)
    $parts -join [Environment]::NewLine
}

function Assert-GuardNativeCoverage($State, $Context) {
    Assert-GuardProfiles
    foreach ($adapter in $Context.Adapters) {
        if ($adapter.Ipv4Present -eq $false) { continue }
        if (-not @($State.Adapters | Where-Object { $_.Guid -eq "$($adapter.InterfaceGuid)" -and $_.Alias -eq $adapter.Name }).Count) {
            throw 'A network interface changed since the native rules were applied.'
        }
    }
    Assert-GuardCoverage $Context.Rules @($State.Rules)
}

function Get-GuardNativeClientProcesses($Inventory, [switch]$DetectNewWorkers) {
    try { $running = @(Get-GuardRunningProcesses $Inventory -DetectNewWorkers:$DetectNewWorkers) }
    catch {
        $_.Exception.Data['ProcessIdentityFailure'] = $true
        throw
    }
    $background = @($running | Where-Object { $_.SessionId -eq 0 -and $_.ProcessName -ieq 'cowork-svc' })
    if (!$background.Count -or !$Inventory.Packages) { return $running }

    $families = @{
        CoworkVMServiceStore = 'AnthropicPBC.Claude_fnn82j28hfe8t'
        CoworkVMService = 'Claude_pzs8sxrjxfjjc'
    }
    $services = @(Get-GuardRegisteredCoworkServices | Where-Object Running)
    $excluded = [Collections.Generic.HashSet[int]]::new()
    foreach ($process in $background) {
        $registered = @($services | Where-Object Id -EQ $process.Id)
        if ($registered.Count -ne 1 -or !$registered[0].Name) { continue }
        $service = $registered[0]
        $family = $families[$service.Name]
        if (!$family) { continue }
        $packages = @($Inventory.Packages | Where-Object Family -CEQ $family)
        if ($packages.Count -ne 1 -or !$packages[0].Root) { continue }
        $package = $packages[0]
        $resolvedRoot = if ($package.ResolvedRoot) { $package.ResolvedRoot } else { $package.Root }
        if (!$service.ResolvedPath -or !(Test-GuardPathWithin $service.ResolvedPath $resolvedRoot)) { continue }

        $relative = $service.ResolvedPath.Substring($resolvedRoot.TrimEnd('\').Length + 1)
        $logicalPath = Join-Path $package.Root $relative
        $paths = @($logicalPath, $service.ResolvedPath)
        if ($service.Path -inotin $paths -or $process.Path -inotin $paths -or $Inventory.Programs -inotcontains $logicalPath -or
            $Inventory.Programs -inotcontains $service.ResolvedPath) { continue }

        # Keep the service's outbound coverage while counting only its user-session clients.
        $null = $excluded.Add($process.Id)
    }
    $running | Where-Object { !$excluded.Contains($_.Id) }
}

function Get-GuardNativeStatus([switch]$Cli, [switch]$Overview) {
    $answer = New-GuardResult
    $answer.RefreshTaskState = Get-GuardRefreshTaskState
    $answer.DesktopAutoStart = Test-GuardDesktopAutoStart
    try {
        $state = Read-GuardNativeState
        Assert-GuardNoDailyPolicy
        $inventory = Get-GuardInventory
        $runningClients = @(Get-GuardNativeClientProcesses $inventory)
        $answer.RunningClaudeCount = $runningClients.Count
        $context = Get-GuardNativeContext '' $answer -Cli:$Cli -Overview:$Overview -CachedInventory $inventory -CoverageOnly:($runningClients.Count -gt 0)
        Assert-GuardProfiles
        if ($runningClients.Count) {
            $answer.Claude = 'Already running'
        }
        $answer.CanConfigure = $runningClients.Count -eq 0
        if (-not $state) {
            $answer.Firewall = 'Setup required'
            $answer.Message = 'Set up the scoped Windows Firewall rules to enable guarded launch.'
            return $answer
        }
        if ([guid]$state.VpnGuid -ne [guid]$context.Vpn.InterfaceGuid) {
            $answer.Firewall = 'Setup required'
            $answer.Message = 'The VPN changed. Confirm firewall setup for the new route before launching.'
            return $answer
        }
        try {
            Assert-GuardNativeCoverage $state $context
        } catch {
            $answer.CanRepair = [bool]$state.OwnerSid
            if ($answer.CanRepair) { $answer.Firewall = 'Repair required' }
            throw
        }
        $answer.Firewall = 'Effective blocks verified'
        if ($runningClients.Count) {
            $answer.Message = 'Claude is running. This status check does not establish active session monitoring.'
            return $answer
        }

        $exitResult = $null
        $exitPolicy = Get-GuardExitPolicy
        if ($exitPolicy -and $exitPolicy.Enabled) {
            $localIpv4 = Get-GuardAdapterIpv4 $context.Vpn
            $exitResult = Invoke-GuardExitCheck $exitPolicy $true $localIpv4 ([string]$context.Vpn.InterfaceGuid)
            if (-not $exitResult) {
                throw (New-GuardExitFailure 'The configured exit policy could not be verified.' 'Configuration')
            }
            $answer.ExitFailureStage = [string]$exitResult.FailureStage
            $answer.ExitProbeAttempts = [int]$exitResult.Attempts
            $answer.ExitIp = [string]$exitResult.Ip
            $answer.ExitMaskedIp = [string]$exitResult.MaskedIp
            $answer.ExitCountry = [string]$exitResult.Country
            $answer.ExitColo = [string]$exitResult.Colo
            $answer.ExitCheckedUtc = [string]$exitResult.CheckedUtc
            if (-not $exitResult.PolicyAllowed) {
                $answer.ExitStatus = if ($exitResult.Ok) { 'Policy mismatch' } else { 'Probe failed' }
                $answer.Message = [string]$exitResult.Message
                return $answer
            }
            $answer.ExitStatus = 'Verified'
        } else {
            $answer.ExitStatus = 'Disabled'
        }

        $zone = Get-GuardStartupTimeZone $exitResult
        $answer.TimeZoneStatus = $zone.TimeZoneStatus
        $answer.WindowsTimeZone = $zone.WindowsTimeZone
        $answer.ExitTimeZone = $zone.ExitTimeZone
        if ($zone.TimeZoneStatus -ne 'Matched') {
            $answer.Message = $zone.Message
            return $answer
        }

        $answer.Ready = $true
        $answer.Message = if ($answer.ExitStatus -eq 'Verified') {
            'The verified local route, firewall rules, and public IPv4 exit are ready for a guarded launch.'
        } else {
            'The verified local route and rules are ready for a guarded launch.'
        }
    } catch {
        Set-GuardFailureDetails $answer $_.Exception
        if ($answer.Route -eq 'Not checked') { $answer.Route = 'Unverified' }
        if ($answer.Firewall -eq 'Not checked') { $answer.Firewall = 'Unverified' }
        $answer.Message = $_.Exception.Message
    }
    $answer
}

function Save-GuardNativeState($State) {
    Assert-GuardNativeFolder
    Initialize-GuardAdministratorDirectory $script:GuardFolder
    $temp = Join-Path $script:GuardFolder ('state-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($temp, ($State | ConvertTo-Json -Depth 5 -Compress))
        if ([IO.File]::Exists($script:GuardState)) {
            [IO.File]::Replace($temp, $script:GuardState, [NullString]::Value)
        } else {
            [IO.File]::Move($temp, $script:GuardState)
        }
    } finally {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}

function Remove-GuardNativeRules([string[]]$Names) {
    if (!$Names.Count) { return }
    $owned = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($name in $Names) {
        if ($name -cnotmatch '^ClaudeGuardNative-Block-[a-f0-9]{32}-[0-9]+$') { throw 'Unexpected rule identity.' }
        $null = $owned.Add($name)
    }
    $rules = @(Get-GuardRules | Where-Object { $owned.Contains($_.Name) })
    if ($rules.Count) { $rules | Remove-NetFirewallRule -ErrorAction Stop }
}

function Enter-GuardNativeMutex([string]$Name) {
    $mutex = [Threading.Mutex]::new($false, $Name)
    $owned = $false
    try {
        try { $owned = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
        if ($owned) { return $mutex }
    } finally {
        if (-not $owned) { $mutex.Dispose() }
    }
}

function Get-GuardInventoryWithRulePrograms($Inventory, $Rules) {
    if (!$Rules.Count) { return $Inventory }
    # Use previously recorded program paths to check if old rules can be removed.
    $programs = @($Rules | Get-NetFirewallApplicationFilter -ErrorAction Stop |
        ForEach-Object Program | Where-Object { $_ -match '^[a-z]:\\[^*?]+\.exe$' })
    [pscustomobject]@{
        Programs = @($Inventory.Programs) + $programs
        InstallationRoots = $Inventory.InstallationRoots
        Packages = $Inventory.Packages
        Services = $Inventory.Services
    }
}

function Remove-GuardObsoleteNativeRules($Rules, [string[]]$RecordedNames, $Inventory) {
    $obsolete = @($Rules | Where-Object Name -CNotIn $RecordedNames)
    if (!$obsolete.Count) { return }
    $processInventory = Get-GuardInventoryWithRulePrograms $Inventory $obsolete
    if (@(Get-GuardNativeClientProcesses $processInventory).Count) { return }
    Remove-GuardNativeRules @($obsolete.Name)
}

function Set-GuardNativeProtection([switch]$Refresh, [switch]$Repair) {
    $keepVpn = $Refresh -or $Repair
    $writer = Enter-GuardNativeMutex $script:GuardFirewallMutexName
    if (-not $writer) { throw 'Another firewall setup is in progress.' }
    $session = $null
    try {
        $session = Enter-GuardNativeMutex $script:GuardSessionMutexName
        if (-not $session -and -not $keepVpn) { throw 'A guarded session is already running.' }
        Assert-GuardNoDailyPolicy
        Assert-GuardProfiles
        $previous = Read-GuardNativeState
        if ($Refresh -and -not $previous) {
            return (New-GuardResult 'No saved native firewall policy is available to refresh.')
        }
        if ($Repair -and -not $previous) {
            throw 'Set up the native firewall rules before attempting a repair.'
        }
        if ($keepVpn -and -not $previous.OwnerSid) {
            throw 'Run firewall setup once to record the Windows account that owns this policy.'
        }
        $pin = if ($keepVpn) { [string]$previous.VpnGuid } else { '' }
        $context = Get-GuardNativeContext $pin -Setup -AllowVpnDown:$Refresh
        $previousRules = @(Get-GuardRules)
        if ($keepVpn -and @($previous.Rules).Count -eq @($context.Rules).Count) {
            $verified = $false
            try {
                Assert-GuardNativeCoverage $previous $context
                $verified = $true
            } catch {
                # Keep existing blocks in place until the replacement has passed verification.
            }
            if ($verified) {
                if ($session) { Remove-GuardObsoleteNativeRules $previousRules @($previous.Rules) $context.Inventory }
                $answer = New-GuardResult 'Saved rule coverage is already effective.'
                $answer.Firewall = 'Effective blocks verified'
                return $answer
            }
        }
        if (-not $keepVpn) {
            $processInventory = Get-GuardInventoryWithRulePrograms $context.Inventory $previousRules
            if (@(Get-GuardNativeClientProcesses $processInventory).Count) {
                throw 'Close Claude before applying native firewall rules.'
            }
        }
        $generation = [guid]::NewGuid().ToString('N')
        $reusable = @{}
        foreach ($match in Get-GuardReusableRules $context.Rules @($previousRules | ForEach-Object Name)) {
            $reusable[$match.Key] = $match.Name
        }
        $selected = [Collections.Generic.List[string]]::new()
        $staged = [Collections.Generic.List[string]]::new()
        $committed = $false
        try {
            foreach ($spec in $context.Rules) {
                $remote = if ($spec.RemoteAddress) { $spec.RemoteAddress } else { 'Any' }
                $key = Get-GuardFirewallKey $spec.Alias $spec.Program $spec.Package $remote
                if ($reusable.ContainsKey($key)) {
                    $selected.Add($reusable[$key])
                    continue
                }
                $name = "$script:GuardRulePrefix-$generation-$($staged.Count)"
                $params = @{
                    Name = $name
                    DisplayName = "Claude Guard Native: block on $($spec.Alias)"
                    PolicyStore = 'PersistentStore'
                    Direction = 'Outbound'
                    Action = 'Block'
                    Profile = 'Any'
                    Enabled = 'True'
                    ErrorAction = 'Stop'
                }
                if ($spec.Alias -ne 'Any') { $params.InterfaceAlias = $spec.Alias }
                if ($spec.RemoteAddress) { $params.RemoteAddress = $spec.RemoteAddress }
                if ($spec.Program) { $params.Program = $spec.Program } else { $params.Package = $spec.Package }
                $staged.Add($name)
                New-NetFirewallRule @params | Out-Null
                $selected.Add($name)
            }
            $current = Get-GuardNativeContext ([string]$context.Vpn.InterfaceGuid) -Setup -AllowVpnDown:$Refresh
            if ((Get-GuardNativeFingerprint $current) -cne (Get-GuardNativeFingerprint $context)) {
                throw 'The VPN, adapter inventory or Claude installation changed during setup.'
            }
            if (-not $keepVpn) {
                $processInventory = Get-GuardInventoryWithRulePrograms $current.Inventory $previousRules
                if (@(Get-GuardNativeClientProcesses $processInventory).Count) {
                    throw 'A Claude session appeared during firewall setup.'
                }
            }
            $state = [pscustomobject]@{
                Version = 1
                OwnerSid = Get-GuardNativeOwner
                VpnGuid = [string]$context.Vpn.InterfaceGuid
                Rules = $selected.ToArray()
                Adapters = @($context.Adapters | ForEach-Object {
                    [pscustomobject]@{ Guid = [string]$_.InterfaceGuid; Alias = $_.Name }
                })
            }
            Assert-GuardProfiles
            Assert-GuardCoverage $current.Rules @($state.Rules) -DuringRefresh
            Save-GuardNativeState $state
            $committed = $true
        } finally {
            if (-not $committed) { Remove-GuardNativeRules $staged.ToArray() }
        }
        # A monitor can still hold a snapshot of the earlier rule identities.
        if ($session) { Remove-GuardObsoleteNativeRules $previousRules @($state.Rules) $current.Inventory }
        $current = Get-GuardNativeContext ([string]$state.VpnGuid) -Setup -AllowVpnDown:$Refresh
        Assert-GuardNativeCoverage $state $current
        if ($keepVpn) {
            $message = if ($Repair) { 'Firewall coverage repaired for the saved VPN.' } else { 'Rules refreshed for the saved VPN.' }
            $answer = New-GuardResult $message
            $answer.Firewall = 'Effective blocks verified'
            return $answer
        }
        $answer = Get-GuardNativeStatus -Overview
        if ($answer.Ready) { return $answer }
        $answer.Firewall = 'Rules applied'
        $answer.Ok = $true
        $answer.Message = 'Windows applied the scoped rules. Check the launch status again. ' + $answer.Message
        $answer
    } finally {
        try {
            if ($session) {
                $session.ReleaseMutex()
                $session.Dispose()
            }
        } finally {
            $writer.ReleaseMutex()
            $writer.Dispose()
        }
    }
}

function Remove-GuardNativeProtection {
    $session = Enter-GuardNativeMutex $script:GuardSessionMutexName
    if (-not $session) { throw 'A guarded session is already running.' }
    try {
        $null = Read-GuardNativeState
        $rules = @(Get-GuardRules)
        $processInventory = Get-GuardInventoryWithRulePrograms (Get-GuardInventory) $rules
        if (@(Get-GuardRunningProcesses $processInventory).Count) {
            throw 'Close Claude before removing the native rules.'
        }
        Remove-GuardNativeRules @($rules | ForEach-Object Name)
        if (@(Get-GuardRules).Count) { throw 'Some native firewall rules could not be removed.' }
        if ([IO.File]::Exists($script:GuardState)) { [IO.File]::Delete($script:GuardState) }
        New-GuardResult 'Native firewall rules removed.'
    } finally {
        $session.ReleaseMutex()
        $session.Dispose()
    }
}

function Confirm-GuardSessionExit($Policy, [string]$LocalIpv4, [string]$ExpectedVpnGuid) {
    if (-not $Policy -or -not $Policy.Enabled) { return $null }
    $probe = Invoke-GuardExitCheck $Policy $true $LocalIpv4 $ExpectedVpnGuid
    if (-not $probe) { throw (New-GuardExitFailure 'The configured exit policy could not be verified.' 'Configuration') }
    if (-not $probe.PolicyAllowed) {
        $failure = New-GuardExitFailure ([string]$probe.Message) ([string]$probe.FailureStage) ([int]$probe.Attempts) -Mismatch:([bool]$probe.Ok)
        $failure.Data['ExitCheckedUtc'] = [string]$probe.CheckedUtc
        throw $failure
    }
    $probe
}

function New-GuardProcessIdentityFailure([string]$Message) {
    $failure = [InvalidOperationException]::new($Message)
    $failure.Data['ProcessIdentityFailure'] = $true
    $failure
}

function Open-GuardSessionProcess($Client, [string]$OwnerSid) {
    if ($Client.Id -le 0 -or $Client.Created -le 0) {
        throw (New-GuardProcessIdentityFailure 'Windows did not provide an exact identity for the Claude process.')
    }
    Initialize-GuardApplicationInterop
    try {
        [ClaudeGuardNative.ApplicationInterop]::OpenVerifiedSessionProcess(
            $Client.Id, $Client.Created, $Client.SessionId, $Client.Path, $OwnerSid)
    } catch {
        $_.Exception.Data['ProcessIdentityFailure'] = $true
        throw
    }
}

function Confirm-GuardSessionRoot($Client, [string]$OwnerSid) {
    $handle = Open-GuardSessionProcess $Client $OwnerSid
    if (!$handle) { return $false }
    $handle.Dispose()
    $true
}

function Update-GuardSessionScope($Scope, $Running, $Inventory, [string]$OwnerSid, $LaunchedIdentity, [switch]$Attach) {
    $present = @{}
    $admitted = [Collections.Generic.List[object]]::new()
    $trustedRoots = @($Inventory.DesktopProcessPaths) + @($Inventory.CliProcessPaths) + @($Inventory.DesktopCodePaths)
    $addedRoot = $false
    foreach ($client in @($Running | Sort-Object Created)) {
        if ($client.Id -le 0 -or $client.Created -le 0) {
            throw (New-GuardProcessIdentityFailure 'Windows could not identify the running Claude process.')
        }
        if (-not $client.SessionId -or -not $client.Path) {
            if (-not (Test-GuardSessionProcessRunning $client)) { continue }
            throw (New-GuardProcessIdentityFailure 'Windows could not identify the running Claude process.')
        }
        if ($Inventory.Programs -inotcontains $client.Path) {
            if (-not (Test-GuardSessionProcessRunning $client)) { continue }
            throw 'A running Claude executable is outside the verified firewall program scope.'
        }
        $known = $Scope[$client.Id]
        $knownIdentity = $known -and $known.Created -eq $client.Created -and
            $known.Path -ieq $client.Path -and $known.SessionId -eq $client.SessionId
        $launched = $LaunchedIdentity -and $client.Id -eq $LaunchedIdentity.Id -and
            $client.SessionId -eq $LaunchedIdentity.SessionId -and
            [math]::Abs($client.Created - $LaunchedIdentity.Created) -lt 10
        if (-not $knownIdentity -and -not $launched) {
            $parent = $present[$client.ParentId]
            $independent = -not $parent -or $client.Created + 9 -lt $parent.Created -or
                $client.SessionId -ne $parent.SessionId -or -not (Test-GuardSessionProcessRunning $parent)
            if ($independent -and (-not $Attach -or $trustedRoots -inotcontains $client.Path -or
                    -not (Test-GuardAnthropicSignature $client.Path))) {
                if (-not (Test-GuardSessionProcessRunning $client)) { continue }
                throw (New-GuardProcessIdentityFailure 'A running Claude process could not be tied to a verified Desktop or native CLI process.')
            }
            if (-not (Confirm-GuardSessionRoot $client $OwnerSid)) { continue }
            $addedRoot = $addedRoot -or $independent
        }
        # Retain each verified entry for shutdown if a later candidate fails admission.
        $Scope[$client.Id] = $client
        $present[$client.Id] = $client
        $admitted.Add($client)
    }
    [pscustomobject]@{ Running = $admitted.ToArray(); AddedRoot = $addedRoot }
}

function Test-GuardSessionProcessRunning($Identity) {
    Initialize-GuardApplicationInterop
    try { [ClaudeGuardNative.ApplicationInterop]::IsMatchingProcessRunning($Identity.Id, $Identity.Created) }
    catch {
        $_.Exception.Data['ProcessIdentityFailure'] = $true
        throw
    }
}

function Test-GuardStandaloneCliPresent($Running, $Inventory) {
    foreach ($client in $Running) {
        # Keep evidence of an external CLI even if that root has since exited.
        # Its children were never admitted to Guard's private Windows job.
        if ($Inventory.CliProcessPaths -icontains $client.Path -and
            $Inventory.DesktopProcessPaths -inotcontains $client.Path -and
            $Inventory.DesktopCodePaths -inotcontains $client.Path) { return $true }
    }
    $false
}

function Assert-GuardSessionProcessesGone($Scope, $Inventory) {
    foreach ($identity in $Scope.Values) {
        if ($Inventory -and $Inventory.Programs -icontains $identity.Path) { continue }
        if (Test-GuardSessionProcessRunning $identity) {
            if ($Inventory) { throw 'A running Claude executable is outside the current firewall program scope.' }
            throw 'Windows did not confirm that all guarded Claude processes stopped.'
        }
    }
}

function Stop-GuardSessionProcesses($Scope, $HandledRoot) {
    $failures = @()
    foreach ($identity in @($Scope.Values | Sort-Object Created)) {
        if ($HandledRoot -and $identity.Id -eq $HandledRoot.Id -and
            [math]::Abs($identity.Created - $HandledRoot.Created) -lt 10) { continue }
        try {
            if (Test-GuardSessionProcessRunning $identity) {
                Stop-GuardRunningProcesses $null $null $identity
                if (Test-GuardSessionProcessRunning $identity) {
                    throw 'Windows did not confirm that a guarded Claude process stopped.'
                }
            }
        } catch { $failures += $_.Exception.Message }
    }
    if ($failures.Count) { throw ($failures -join ' ') }
}

function Publish-GuardMonitoring($Context, $Running, $Probe, [bool]$Adopted) {
    if (-not $OnMonitoringStarted) { return }
    $answer = New-GuardResult 'Session monitoring is active.'
    if ($Adopted) {
        $answer.RefreshTaskState = $adoptionResult.RefreshTaskState
        $answer.DesktopAutoStart = $adoptionResult.DesktopAutoStart
    }
    $answer.SessionMonitored = $true
    $answer.AdoptedSession = $Adopted
    $answer.RunningClaudeCount = @($Running).Count
    $answer.Route = 'VPN route verified'
    $answer.Firewall = 'Effective blocks verified'
    $answer.Claude = 'Already running'
    $answer.VpnName = [string]$Context.Vpn.Name
    $answer.BlockedAdapterCount = @($Context.Adapters | Where-Object { $_.Ipv4Present -ne $false }).Count
    $answer.ProtectedTargetCount = @($Context.Inventory.Programs).Count + @($Context.Inventory.Packages).Count
    $answer.ExitStatus = if ($Probe) { 'Verified' } else { 'Disabled' }
    if ($Probe) {
        $answer.ExitIp = [string]$Probe.Ip
        $answer.ExitMaskedIp = [string]$Probe.MaskedIp
        $answer.ExitCountry = [string]$Probe.Country
        $answer.ExitColo = [string]$Probe.Colo
        $answer.ExitCheckedUtc = [string]$Probe.CheckedUtc
    }
    $OnMonitoringStarted.Invoke([System.Management.Automation.PSObject]$answer)
}

function Assert-GuardStudioRunActive([Func[bool]]$StopRequested) {
    if ($StopRequested -and $StopRequested.Invoke()) {
        $cancelled = [OperationCanceledException]::new('Studio requested a stop for this guarded Claude Code run.')
        $cancelled.Data['StudioStopRequested'] = $true
        throw $cancelled
    }
}

function Invoke-GuardNativeDesktop([switch]$Cli, [string]$Zone, [string[]]$Arguments, [switch]$Adopt, [Func[bool]]$StudioStopRequested) {
    $startupLock = Enter-GuardNativeMutex $script:GuardFirewallMutexName
    if (-not $startupLock) {
        $busy = [InvalidOperationException]::new('A guarded session or firewall setup is already running.')
        if ($StudioStopRequested) { $busy.Data['ShutdownStatus'] = 'NotAttempted' }
        throw $busy
    }
    $started = $null
    $cliJob = $null
    $startedIdentity = $null
    $watcher = $null
    $zoneStarted = $false
    $failure = $null
    $monitored = $false
    $scopeArmed = $false
    $externalCliSeen = $false
    $scope = @{}
    $running = @()
    $adoptionResult = if ($Adopt) { New-GuardResult }
    $exitCode = 0
    $studioShutdown = 'NotAttempted'
    try {
        if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
        if ($Adopt) {
            $adoptionResult.RefreshTaskState = Get-GuardRefreshTaskState
            $adoptionResult.DesktopAutoStart = Test-GuardDesktopAutoStart
        }
        Assert-GuardNoDailyPolicy
        $state = Read-GuardNativeState
        if (-not $state) { throw 'The native firewall rules need to be set up first.' }
        $ownerSid = if ($state.OwnerSid) { $state.OwnerSid } else { Get-GuardNativeOwner }
        $context = Get-GuardNativeContext ([string]$state.VpnGuid) $adoptionResult -Cli:$Cli -CoverageOnly:$Adopt
        $running = @(Get-GuardNativeClientProcesses $context.Inventory)
        if (-not $Adopt -and $running.Count) {
            throw 'Close the existing Claude session before opening a guarded one.'
        }
        if ($Adopt -and -not $running.Count) { return (Get-GuardNativeStatus -Overview) }
        Assert-GuardProfiles
        try {
            Assert-GuardNativeCoverage $state $context
        } catch {
            if ($Adopt) {
                $adoptionResult.CanRepair = [bool]$state.OwnerSid
                $adoptionResult.Firewall = if ($adoptionResult.CanRepair) { 'Repair required' } else { 'Unverified' }
                throw
            }
            if (-not $state.OwnerSid) { throw }
            $answer = New-GuardResult $_.Exception.Message
            $answer.Ok = $false
            $answer.CanRepair = $true
            $answer.Firewall = 'Repair required'
            if ($StudioStopRequested) { $answer.ShutdownStatus = 'NotAttempted' }
            return $answer
        }
        if ($Adopt) {
            if (-not $state.OwnerSid) { throw 'The saved firewall policy does not identify its Windows user.' }
            $adoptionResult.Firewall = 'Effective blocks verified'
            $externalCliSeen = Test-GuardStandaloneCliPresent $running $context.Inventory
            $scopeUpdate = Update-GuardSessionScope $scope $running $context.Inventory $ownerSid -Attach
            if (-not $scopeUpdate.Running.Count) { return (Get-GuardNativeStatus -Overview) }
        }
        $watcher = New-GuardNetworkWatcher
        $exitPolicy = Get-GuardExitPolicy
        $localIpv4 = if ($exitPolicy -and $exitPolicy.Enabled) { Get-GuardAdapterIpv4 $context.Vpn }
        $probe = Confirm-GuardSessionExit $exitPolicy $localIpv4 ([string]$state.VpnGuid)
        if (-not $Adopt) {
            $zoneCheck = Get-GuardStartupTimeZone $probe
            if ($zoneCheck.TimeZoneStatus -eq 'Unknown') { throw (New-GuardTimeZoneFailure $zoneCheck) }
            $requestedZone = if ($Zone -ieq 'Auto') { $zoneCheck.ExitTimeZone } else { $Zone }
            if ($requestedZone -and $requestedZone -cne $zoneCheck.ExitTimeZone) {
                throw (New-GuardTimeZoneFailure $zoneCheck "The selected session time zone must be '$($zoneCheck.ExitTimeZone)' to match this exit.")
            }
            if (-not $requestedZone -and $zoneCheck.TimeZoneStatus -ne 'Matched') {
                throw (New-GuardTimeZoneFailure $zoneCheck)
            }
            $zoneStarted = $true
            Start-GuardSessionZone $requestedZone
        }
        $beforeSession = Get-GuardNativeContext ([string]$state.VpnGuid) -Cli:$Cli -CoverageOnly:$Adopt
        Assert-GuardNativeCoverage $state $beforeSession
        if ($exitPolicy -and $exitPolicy.Enabled -and (Get-GuardAdapterIpv4 $beforeSession.Vpn) -ne $localIpv4) {
            throw (New-GuardExitFailure 'The verified VPN IPv4 address changed during the exit check.' 'Bind' ([int]$probe.Attempts))
        }
        $running = @(Get-GuardNativeClientProcesses $beforeSession.Inventory)
        if ($Adopt) {
            if (-not $running.Count) { return (Get-GuardNativeStatus -Overview) }
            $externalCliSeen = $externalCliSeen -or (Test-GuardStandaloneCliPresent $running $beforeSession.Inventory)
            $scopeUpdate = Update-GuardSessionScope $scope $running $beforeSession.Inventory $ownerSid
            if (-not $scopeUpdate.Running.Count) { return (Get-GuardNativeStatus -Overview) }
        } else {
            if ($running.Count) { throw 'Claude opened while Guard was verifying the session.' }
            if ((Get-GuardNativeFingerprint $beforeSession -ForSession) -cne (Get-GuardNativeFingerprint $context -ForSession)) {
                throw 'The verified VPN or Claude application inventory changed before launch.'
            }
            $zoneCheck = Get-GuardStartupTimeZone $probe
            if ($zoneCheck.TimeZoneStatus -ne 'Matched') { throw (New-GuardTimeZoneFailure $zoneCheck) }
            if ($Cli) {
                if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
                $cliJob = Start-GuardNativeCli $context.Desktop.Path $Arguments
                $started = $cliJob.Root
            } elseif ($context.Desktop.AppId) {
                $id = Start-GuardWindowsApplication $context.Desktop.AppId ''
                $started = Get-Process -Id $id -ErrorAction Stop
            } else {
                $started = Start-Process -FilePath $context.Desktop.Path -PassThru -ErrorAction Stop
            }
            if (-not $started) { throw 'Windows did not start the guarded process.' }
            if (-not $Cli) { $startedIdentity = Get-GuardStartedProcessIdentity $started $context.Desktop.Path }
        }
        $scopeArmed = -not $Cli
        $context = $beforeSession
        $startupLock.ReleaseMutex()
        $startupLock.Dispose()
        $startupLock = $null

        $clock = [Diagnostics.Stopwatch]::StartNew()
        $inventoryClock = [Diagnostics.Stopwatch]::StartNew()
        $exitClock = [Diagnostics.Stopwatch]::StartNew()
        $inventoryRefreshSec = if ($script:GuardInventoryRefreshSeconds -gt 0) { [int]$script:GuardInventoryRefreshSeconds } else { 10 }
        $rules = @($state.Rules) -join '|'
        $seen = $false
        $wokeByEvent = $false
        do {
            if ($Cli) {
                if ($cliJob.GetActiveProcessCount() -eq 0) {
                    $cliJob.StopAndConfirm(1000 * $script:GuardShutdownConfirmSeconds)
                    if (-not $started.WaitForExit(1000)) { throw 'Windows did not confirm the guarded CLI root exited.' }
                    $exitCode = $started.ExitCode
                    break
                }
                # The verified root may have exited while its helpers are still running.
                $seen = $true
            }
            $running = @(Get-GuardNativeClientProcesses $context.Inventory -DetectNewWorkers)
            if (-not $Cli -and -not $externalCliSeen) { $externalCliSeen = Test-GuardStandaloneCliPresent $running $context.Inventory }
            if ($running.Count) { $seen = $true }
            if (-not $Cli -and -not $running.Count -and ($Adopt -or ($started.HasExited -and $seen))) {
                # A formerly covered path might have disappeared from discovery, while its process is still open.
                Assert-GuardSessionProcessesGone $scope
                break
            }
            if (-not $seen -and $clock.Elapsed.TotalSeconds -gt 15) {
                throw 'The Claude process could not be confirmed after startup.'
            }
            Assert-GuardNoDailyPolicy
            $currentState = Read-GuardNativeState
            if (-not $currentState -or $currentState.OwnerSid -cne $state.OwnerSid -or
                [guid]$currentState.VpnGuid -ne [guid]$state.VpnGuid) {
                throw 'The saved firewall policy changed its Windows user or pinned VPN during this session.'
            }
            $currentRules = @($currentState.Rules) -join '|'
            $needFullInventory = $wokeByEvent -or $currentRules -cne $rules -or
                ($inventoryClock.Elapsed.TotalSeconds -ge $inventoryRefreshSec) -or
                @($running | Where-Object { $_.Path -and $context.Inventory.Programs -inotcontains $_.Path }).Count
            $cached = if (-not $needFullInventory) { $context.Inventory }
            $current = Get-GuardNativeContext ([string]$state.VpnGuid) -CachedInventory $cached -CoverageOnly
            Assert-GuardNativeCoverage $currentState $current
            $rules = $currentRules
            if ($needFullInventory) {
                $inventoryClock.Restart()
                $running = @(Get-GuardNativeClientProcesses $current.Inventory -DetectNewWorkers)
                if (-not $Cli -and -not $externalCliSeen) { $externalCliSeen = Test-GuardStandaloneCliPresent $running $current.Inventory }
                if (-not $Cli) { Assert-GuardSessionProcessesGone $scope -Inventory $current.Inventory }
                if ($started -and -not $started.HasExited -and $current.Inventory.Programs -inotcontains $beforeSession.Desktop.Path) {
                    throw 'The running Claude executable is outside the current firewall program scope.'
                }
            }
            if ($Cli) {
                foreach ($client in $running) {
                    if ($client.Path -and $current.Inventory.Programs -inotcontains $client.Path -and
                        (!$client.Created -or (Test-GuardSessionProcessRunning $client))) {
                        throw 'A running Claude executable is outside the current firewall program scope.'
                    }
                }
            }
            $addedRoot = $false
            if (-not $Cli) {
                $scopeUpdate = Update-GuardSessionScope $scope $running $current.Inventory $ownerSid $startedIdentity -Attach
                $running = $scopeUpdate.Running
                $addedRoot = $scopeUpdate.AddedRoot
            }
            $currentPolicy = Get-GuardExitPolicy
            $policyChanged = (ConvertTo-Json -InputObject $currentPolicy -Compress) -cne (ConvertTo-Json -InputObject $exitPolicy -Compress)
            $exitChecked = $false
            if ($currentPolicy -and $currentPolicy.Enabled) {
                $interval = if ($currentPolicy.MonitorIntervalSeconds -ge 15) { [int]$currentPolicy.MonitorIntervalSeconds } else { 45 }
                $currentIpv4 = Get-GuardAdapterIpv4 $current.Vpn
                if ($policyChanged -or $wokeByEvent -or $addedRoot -or $currentIpv4 -ne $localIpv4 -or $exitClock.Elapsed.TotalSeconds -ge $interval) {
                    try { $probe = Confirm-GuardSessionExit $currentPolicy $currentIpv4 ([string]$state.VpnGuid) }
                    catch { throw (Add-GuardFailureContext ('Exit verification failed during this session. ' + $_.Exception.Message) $_.Exception) }
                    $exitClock.Restart()
                    $localIpv4 = $currentIpv4
                    $exitChecked = $true
                }
            } else { $probe = $null }
            $exitPolicy = $currentPolicy
            if (($Cli -or $running.Count) -and (-not $monitored -or $needFullInventory -or $exitChecked -or $policyChanged -or $addedRoot)) {
                $monitored = $true
                Publish-GuardMonitoring $current $running $probe $Adopt
            }
            $context = $current
            if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
            $wokeByEvent = Wait-GuardMonitorTick $watcher 1000
        } while ($true)
    } catch {
        $cause = $_.Exception
        $reason = $cause.Message
        $stopFailures = @()
        $handledRoot = $null
        if ($cliJob) {
            try { $cliJob.StopAndConfirm(1000 * $script:GuardShutdownConfirmSeconds) }
            catch { $stopFailures += $_.Exception.Message }
        } elseif (-not $Cli -and $started) {
            try {
                if (-not $startedIdentity) {
                    throw 'Windows did not verify the identity of the started Claude process for shutdown.'
                }
                Stop-GuardRunningProcesses $context.Inventory $started $startedIdentity
                if (Test-GuardSessionProcessRunning $startedIdentity) {
                    throw 'Windows did not confirm that the started Claude process tree stopped.'
                }
                $handledRoot = $startedIdentity
            } catch { $stopFailures += $_.Exception.Message }
        }
        if ($scopeArmed -and $scope.Count) {
            try { Stop-GuardSessionProcesses $scope $handledRoot }
            catch { $stopFailures += $_.Exception.Message }
        }
        if ($externalCliSeen -and ($started -or $scopeArmed)) {
            $stopFailures += 'Windows cannot verify all descendants of a Claude Code process started outside the guarded CLI job.'
        }
        if (-not $Cli -and ($started -or $scopeArmed) -and $cause.Data['ProcessIdentityFailure']) {
            $stopFailures += 'Windows did not verify the identity and exit of every process observed during this session.'
        }
        $shutdown = if ($cause.Data.Contains('ShutdownStatus')) { $cause.Data['ShutdownStatus'] } else { 'NotAttempted' }
        if ($stopFailures.Count) {
            $shutdown = 'Unconfirmed'
            $reason += ' Protection verification failed and Claude may still be open. ' + ($stopFailures -join ' ')
        } elseif ($cliJob -or ($scopeArmed -and $scope.Count) -or (-not $Cli -and $started)) {
            $shutdown = 'Confirmed'
        }
        $studioShutdown = $shutdown
        if ($cause.Data['StudioStopRequested'] -and -not $stopFailures.Count) {
            $answer = New-GuardResult $reason
            $answer.ExitCode = 130
            $answer.ShutdownStatus = $shutdown
            return $answer
        }
        $failure = Add-GuardFailureContext $reason $cause
        $failure.Data['ShutdownStatus'] = $shutdown
        if (-not $Adopt) { throw $failure }
        $answer = if ($monitored) { New-GuardResult $reason } else { $adoptionResult }
        $answer.Ok = $false
        $answer.Message = $reason
        Set-GuardFailureDetails $answer $failure
        $answer.AdoptedSession = $scopeArmed
        $answer.Claude = 'Already running'
        $answer.RunningClaudeCount = @($running).Count
        return $answer
    } finally {
        if ($startupLock) {
            $startupLock.ReleaseMutex()
            $startupLock.Dispose()
        }
        try {
            if ($watcher) { $watcher.Dispose() }
        } finally {
            try { if ($zoneStarted) { Restore-GuardSessionZone } }
            catch {
                if ($StudioStopRequested) { $_.Exception.Data['ShutdownStatus'] = $studioShutdown }
                if (-not $failure) { throw }
                $message = $failure.Message + ' Windows time zone recovery failed. ' + $_.Exception.Message
                throw (Add-GuardFailureContext $message $failure)
            }
            finally {
                if ($cliJob) { $cliJob.Dispose() }
                elseif ($started) { $started.Dispose() }
            }
        }
    }
    if ($Cli) {
        $answer = New-GuardResult 'The guarded Claude Code session ended.'
        $answer.ExitCode = $exitCode
        if ($StudioStopRequested) { $answer.ShutdownStatus = 'NotAttempted' }
        return $answer
    }
    $answer = Get-GuardNativeStatus -Overview:$Adopt
    if ($answer.Ready) { $answer.Message = 'The guarded Claude session ended.' }
    $answer
}

function Get-GuardNativeCliCommandLine([string[]]$Arguments) {
    $escaped = foreach ($argument in $Arguments) { ConvertTo-GuardNativeArgument $argument }
    $escaped -join ' '
}

function Stop-GuardClaudeSessions {
    $inventory = Get-GuardInventory
    $clients = @(Get-GuardNativeClientProcesses $inventory)
    if (-not $clients.Count) {
        $answer = Get-GuardNativeStatus -Overview
        $answer.Ok = $true
        $answer.Message = 'No running Claude Desktop or CLI sessions were found.'
        return $answer
    }
    $standaloneCli = Test-GuardStandaloneCliPresent $clients $inventory
    $stopped = 0
    $ownerSid = Get-GuardNativeOwner
    foreach ($client in $clients) {
        $handle = Open-GuardSessionProcess $client $ownerSid
        if (!$handle) { continue }
        try {
            Stop-GuardRunningProcesses $inventory $null $client $handle
            $stopped++
        } finally { $handle.Dispose() }
    }
    $remaining = @(Get-GuardNativeClientProcesses $inventory)
    if ($remaining.Count) {
        if ($standaloneCli) { throw "$($remaining.Count) identified Claude process(es) are still running after the stop request." }
        throw "Stopped $stopped process tree(s), but $($remaining.Count) Claude process(es) are still running."
    }
    $answer = Get-GuardNativeStatus -Overview
    if ($standaloneCli) {
        $answer.Ok = $false
        $answer.Ready = $false
        $answer.ShutdownStatus = 'Unconfirmed'
        $answer.Message = "Stopped $stopped identified Claude process(es). This stop command cannot verify all descendants of the running CLI."
        return $answer
    }
    $answer.Ok = $true
    $answer.Message = "Stopped $stopped Claude process tree(s). " + $answer.Message
    $answer
}

function Start-GuardNativeCli([string]$Path, [string[]]$Arguments) {
    $command = Get-GuardNativeCliCommandLine $Arguments
    $job = [ClaudeGuardNative.CliProcessJob]::new()
    try {
        $job.StartSuspended($Path, $command, (Get-Location).ProviderPath)
        if (-not (Get-GuardStartedProcessIdentity $job.Root $Path)) {
            throw 'Windows did not verify the guarded CLI before startup.'
        }
        $job.Resume()
        return $job
    } catch {
        $failure = $_.Exception
        try {
            if ($job.CreatedRoot) {
                try {
                    $job.StopAndConfirm(1000 * $script:GuardShutdownConfirmSeconds)
                    $failure.Data['ShutdownStatus'] = 'Confirmed'
                } catch {
                    $failure = Add-GuardFailureContext ($failure.Message + ' ' + $_.Exception.Message) $failure
                    $failure.Data['ShutdownStatus'] = 'Unconfirmed'
                }
            }
        } finally { $job.Dispose() }
        throw $failure
    }
}

try {
    switch ($Mode) {
        'Status' { Get-GuardNativeStatus }
        'StatusCli' { Get-GuardNativeStatus -Cli }
        'StatusOverview' { Get-GuardNativeStatus -Overview }
        'Configure' { Set-GuardNativeProtection }
        'Repair' { Set-GuardNativeProtection -Repair }
        'Launch' { Invoke-GuardNativeDesktop -Zone $TimeZoneId }
        'LaunchCli' { Invoke-GuardNativeDesktop -Cli -Zone $TimeZoneId -Arguments $CliArguments -StudioStopRequested $StudioStopRequested }
        'Adopt' { Invoke-GuardNativeDesktop -Adopt }
        'Refresh' { Set-GuardNativeProtection -Refresh }
        'RemoveRules' { Remove-GuardNativeProtection }
        'StopClaude' { Stop-GuardClaudeSessions }
    }
} catch {
    $answer = New-GuardResult $_.Exception.Message
    $answer.Ok = $false
    $answer.Firewall = 'Unverified'
    Set-GuardFailureDetails $answer $_.Exception
    $answer
}
