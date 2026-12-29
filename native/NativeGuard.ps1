param(
    [ValidateSet('Status','StatusCli','StatusOverview','Configure','Repair','Launch','LaunchCli','Adopt','Refresh','RequestRefresh','RemoveRules','StopClaude','VerifyFirewall','StatusMonitor','StatusStartup','StatusEndurance','WatchFirewall')][string]$Mode,
    [string]$TimeZoneId,
    [string[]]$CliArguments,
    [string]$CliDirectory,
    $Protection,
    [Action[System.Management.Automation.PSObject]]$OnMonitoringStarted,
    [Func[bool]]$StudioStopRequested,
    $ParallelOwner,
    [Diagnostics.Stopwatch]$AdmissionClock,
    [string]$RefreshConsolePath,
    [switch]$ScheduledMaintenance,
    $FirewallMonitor,
    [string]$FirewallSeed,
    [string]$FirewallContract,
    [bool]$FirewallSegmented,
    $FirewallFirst,
    [long]$FirewallQueued,
    [bool]$FirewallStandby
)

$ErrorActionPreference = 'Stop'
$script:RecordGuardRun = $null -ne ('ClaudeGuardNative.GuardRunLog' -as [type])
if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('NativeGuard', [string]$Mode) }
$script:GuardRulePrefix = 'ClaudeGuardNative-Block'
$script:GuardFirewallMutexName = 'Global\ClaudeGuardNativeFirewallSetup'
$script:GuardSessionMutexName = 'Global\ClaudeGuardNativeSession'
$script:GuardPolicyReader = $null
$script:GuardMonitorModuleReady = $false
$script:GuardSignatureCache = @{}
if ($Mode -eq 'VerifyFirewall' -and $GuardApprovedSignatureCache -is [hashtable]) {
    $script:GuardSignatureCache = $GuardApprovedSignatureCache
}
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
        FirewallSetupReason = ''
        NewProgramCoverageMissing = $false
        RetryAfterRepair = $false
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
        ExitAttemptHistory = ''
        ExitAttemptTiming = ''
        ProtectionTrip = ''
        AdmissionTiming = ''
        StartupStage = ''
        ProcessIdentityFailure = $false
        GuardReason = ''
        FirewallProof = ''
        FirewallReaderProcessId = 0
        ShutdownStatus = ''
        TimeZoneStatus = ''
        RegionalStatus = 'Not checked'
        RegionalMessage = ''
        WindowsDisplayLanguage = ''
        WindowsUiResourceLanguage = ''
        WindowsHomeLocation = ''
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
        DesktopAutoStartChecked = $false
        RunningClaudeCount = 0
        VerifiedStudioOnly = $false
        VerifiedDesktopSession = $false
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

function Request-GuardImmediateRefresh([string]$ConsolePath, [Func[bool]]$StopRequested) {
    # The foreground launch has released its writer and session locks before this runs.
    # Use the already approved installed task. The task computes the live inventory itself.
    if (!$ConsolePath) { throw 'An installed Guard refresh task is required for automatic firewall repair.' }
    $saved = Read-GuardNativeState -RequireAdministratorFile
    $sid = Get-GuardNativeOwner
    if (!$saved -or $saved.OwnerSid -cne $sid) {
        throw 'The saved firewall policy is not owned by this Windows user.'
    }
    $name = 'Claude Guard Native Refresh'
    $task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop
    $actions = @($task.Actions)
    $identity = [string]$task.Principal.UserId
    if ($identity -notmatch '^S-1-') {
        $identity = ([Security.Principal.NTAccount]::new($identity)).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    if ($identity -cne $sid -or $actions.Count -ne 1 -or $actions[0].Execute -ine $ConsolePath -or
        $actions[0].WorkingDirectory -ine [IO.Path]::GetDirectoryName($ConsolePath) -or $actions[0].Arguments -cne '--refresh' -or
        $task.Principal.LogonType -ne 'S4U' -or $task.Principal.RunLevel -ne 'Highest' -or $task.State -notin 'Ready','Running') {
        throw 'The scheduled firewall refresh does not match this Guard installation or Windows user.'
    }
    if ([ClaudeGuardNative.GuardMutex]::HasConversationGroup($script:GuardSessionMutexName + '-Studio')) {
        throw 'Another guarded session is active. Wait for it to finish before repairing coverage.'
    }
    $previous = (Get-ScheduledTaskInfo -TaskName $name -TaskPath '\' -ErrorAction Stop).LastRunTime
    $observedRun = $task.State -eq 'Running'
    if ($StopRequested) { Assert-GuardStudioRunActive $StopRequested }
    if (!$observedRun) { Start-ScheduledTask -InputObject $task -ErrorAction Stop }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ($StopRequested) { Assert-GuardStudioRunActive $StopRequested }
        $current = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop
        if ($current.State -eq 'Running') { $observedRun = $true }
        elseif ($current.State -eq 'Ready') {
            $info = Get-ScheduledTaskInfo -TaskName $name -TaskPath '\' -ErrorAction Stop
            if ($observedRun -or $info.LastRunTime -gt $previous) {
                if ($info.LastTaskResult -ne 0) { throw 'The scheduled firewall repair did not complete successfully.' }
                # A task exit is never admission evidence. The caller runs all checks again.
                return (New-GuardResult 'The maintenance request returned. Check effective firewall coverage again.')
            }
        } elseif ($current.State -ne 'Queued') {
            throw 'The approved scheduled firewall refresh is no longer available.'
        }
        Start-Sleep -Milliseconds 400
    } while ($clock.Elapsed.TotalSeconds -lt 90)
    throw 'Timed out waiting for Windows to finish the scheduled firewall repair.'
}

function Get-GuardExitPolicy {
    if (-not ('ClaudeGuardNative.ExitPolicyStore' -as [type])) {
        throw (New-GuardExitFailure 'The exit policy reader is not available.' 'Configuration')
    }
    try {
        $loaded = [ClaudeGuardNative.ExitPolicyStore]::ReadWithPresence()
    } catch {
        throw (New-GuardExitFailure 'The saved exit policy could not be read or validated. Check Exit Policy settings.' 'Configuration')
    }
    if (!$loaded.Found -or !$loaded.Policy.Enabled) {
        throw (New-GuardExitFailure 'An enabled exit policy is required on this installation.' 'Configuration')
    }
    if (!$loaded.Policy.AllowedIpv4s -or $loaded.Policy.AllowedIpv4s.Length -eq 0) {
        throw (New-GuardExitFailure 'Approve an exact IPv4 address in Exit Policy before using Guard. A country alone is for diagnostics only.' 'Configuration')
    }
    [ClaudeGuardNative.WindowsLocationGate]::RequireDisabled()
    $loaded.Policy
}

function Get-GuardLiveAdapterIpv4($Vpn, $Unique = $null) {
    if ($null -ne $Unique) { $Unique.Value = $false }
    if ($Vpn -and $Vpn.ifIndex -and $Vpn.InterfaceGuid -and ('ClaudeGuardNative.ExitProbe' -as [type])) {
        $single = [ClaudeGuardNative.ExitProbe]::SingleAdapterAddress([int]$Vpn.ifIndex, [string]$Vpn.InterfaceGuid)
        if ($single) {
            if ($null -ne $Unique) { $Unique.Value = $true }
            return $single
        }
    }
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('LocalAddress', 'WindowsSelector') }
    Get-GuardAdapterIpv4 $Vpn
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
    $probe = [ClaudeGuardNative.ExitProbe]::CheckOnInterface($Policy, 6000, $AllowRetry, $LocalIpv4, [int]$vpn.ifIndex, [string]$vpn.InterfaceGuid)
    if ($probe -and $probe.Ok -and $probe.PolicyAllowed -and
        ![ClaudeGuardNative.ExitPolicyStore]::IsApprovedSessionExit($Policy, $probe)) {
        throw (New-GuardExitFailure 'The observed exit does not match the approved address and country rules.' 'Policy' ([int]$probe.Attempts) -Mismatch)
    }
    $probe
}

function New-GuardExitFailure([string]$Message, [string]$Stage, [int]$Attempts = 0, [switch]$Mismatch,
    [string]$AttemptHistory = '', [string]$AttemptTiming = '') {
    $failure = [InvalidOperationException]::new($Message)
    $failure.Data['ExitStatus'] = if ($Mismatch) { 'Policy mismatch' } else { 'Probe failed' }
    $failure.Data['ExitFailureStage'] = $Stage
    $failure.Data['ExitProbeAttempts'] = $Attempts
    $failure.Data['ExitAttemptHistory'] = $AttemptHistory
    $failure.Data['ExitAttemptTiming'] = $AttemptTiming
    $failure
}

function Add-GuardFailureContext([string]$Message, [Exception]$Cause) {
    $failure = [InvalidOperationException]::new($Message, $Cause)
    foreach ($key in $Cause.Data.Keys) { $failure.Data[$key] = $Cause.Data[$key] }
    $failure
}

function Set-GuardFailureDetails($Answer, [Exception]$Failure) {
    foreach ($field in @('ProxyIssue', 'ExitStatus', 'ExitFailureStage', 'ExitProbeAttempts', 'ExitAttemptHistory', 'ExitAttemptTiming', 'ProtectionTrip', 'ProcessIdentityFailure', 'ShutdownStatus',
            'TimeZoneStatus', 'WindowsTimeZone', 'ExitTimeZone', 'ExitCheckedUtc', 'GuardReason', 'AdmissionTiming',
            'StartupStage',
            'Route', 'VpnName', 'NewProgramCoverageMissing', 'CanRepair', 'RetryAfterRepair',
            'RegionalStatus', 'RegionalMessage', 'WindowsDisplayLanguage', 'WindowsUiResourceLanguage', 'WindowsHomeLocation')) {
        if ($Failure.Data.Contains($field)) { $Answer.$field = $Failure.Data[$field] }
    }
    if ($Answer.GuardReason -eq 'firewall-read-denied') {
        $Answer.Firewall = 'Firewall verification needs Windows approval'
        $Answer.CanRepair = $false
    } elseif ($Answer.GuardReason -eq 'firewall-coverage') {
        $Answer.Firewall = if ($Answer.CanRepair) { 'Repair required' } else { 'Unverified' }
    }
}

function Get-GuardStartupRegion {
    try {
        if ('ClaudeGuardNative.WindowsStartupRegion' -as [type]) {
            return [ClaudeGuardNative.WindowsStartupRegion]::Check()
        }
    } catch {
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::ScriptError('Get-GuardStartupRegion', $_) }
    }
    [pscustomobject]@{
        Status = 'Unverified'
        WindowsDisplayLanguage = ''
        WindowsUiResourceLanguage = ''
        WindowsHomeLocation = ''
        Message = 'Unable to verify the Windows default display language and country or region.'
    }
}

function Assert-GuardStartupRegion($Region = (Get-GuardStartupRegion)) {
    if ($region.Status -eq 'Allowed') { return }
    $failure = [InvalidOperationException]::new($region.Message)
    $failure.Data['RegionalStatus'] = $region.Status
    $failure.Data['RegionalMessage'] = $region.Message
    $failure.Data['WindowsDisplayLanguage'] = $region.WindowsDisplayLanguage
    $failure.Data['WindowsUiResourceLanguage'] = $region.WindowsUiResourceLanguage
    $failure.Data['WindowsHomeLocation'] = $region.WindowsHomeLocation
    throw $failure
}

function Get-GuardStartupTimeZone($Probe, [switch]$ExitVerificationDisabled, [switch]$ExitPolicyMissing) {
    $required = [string](Get-GuardExitWindowsTimeZone $Probe)
    try { $current = [string](Get-GuardSessionZone) } catch { $current = '' }
    if ($ExitPolicyMissing) {
        $status = 'ExitPolicyMissing'
        $message = 'No saved exit policy was found for this Windows user. Configure and verify an exit before a new guarded launch.'
    } elseif ($ExitVerificationDisabled) {
        $status = 'ExitVerificationRequired'
        $message = 'A new guarded launch requires public exit verification. Enable it in Exit Policy and verify a supported exit before launching.'
    } elseif (-not $required -or -not $current) {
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
    if ($ZoneCheck.TimeZoneStatus -eq 'ExitVerificationRequired') { $failure.Data['ExitStatus'] = 'Disabled' }
    if ($ZoneCheck.TimeZoneStatus -eq 'ExitPolicyMissing') { $failure.Data['ExitStatus'] = 'Not configured' }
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

function Test-GuardAdministratorStateFile([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $sidType = [Security.Principal.SecurityIdentifier]
    $writers = @('S-1-5-32-544', 'S-1-5-18')
    if ($acl.GetOwner($sidType).Value -notin $writers) { return $false }
    $readRights = [Security.AccessControl.FileSystemRights]'ReadAndExecute, Synchronize'
    foreach ($access in $acl.GetAccessRules($true, $true, $sidType)) {
        if ($access.AccessControlType -eq 'Allow' -and $access.IdentityReference.Value -notin $writers -and
            ($access.FileSystemRights -band (-bnot $readRights))) { return $false }
    }
    $true
}

function Read-GuardStateJson([string]$Path) {
    try {
        $utf8 = [Text.UTF8Encoding]::new($false, $true)
        $json = $utf8.GetString([IO.File]::ReadAllBytes($Path)).TrimStart([char]0xfeff)
        $json | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw 'The native firewall state file could not be read as valid JSON. Check the firewall state in System maintenance.'
    }
}

function Read-GuardNativeState([switch]$RequireAdministratorFile, [int]$MonitorGroup = 0, [switch]$FinalPolicy) {
    # The per-reader object is created only in the isolated live monitor.
    # Setup, consent, legacy state and administrator checks keep the original reader.
    $fast = !$RequireAdministratorFile -and $null -ne $script:GuardPolicyReader
    if ($fast) {
        if (![ClaudeGuardNative.MonitorPolicyReader]::Supports($script:GuardFolder, $script:GuardState)) {
            throw 'Unexpected change to monitor policy location.'
        }
        $prior = $script:GuardPolicyReader.Read($MonitorGroup, [bool]$FinalPolicy)
        if ($null -ne $prior) { return $prior }
        try { $state = ConvertFrom-Json -InputObject $script:GuardPolicyReader.Decode() -ErrorAction Stop }
        catch { throw 'The native firewall state file could not be read as valid JSON. Check the firewall state in System maintenance.' }
        $script:GuardPolicyReader.Parsed()
    } else {
        Assert-GuardNativeFolder
        if (-not (Test-Path -LiteralPath $script:GuardState -PathType Leaf)) { return $null }
        $file = Get-Item -LiteralPath $script:GuardState -Force
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 1MB) {
            throw 'The native firewall state file could not be trusted.'
        }
        if ($RequireAdministratorFile -and -not (Test-GuardAdministratorStateFile $file.FullName)) {
            throw 'The saved firewall state file does not have administrator-only write permissions. Run firewall repair in Guard to replace it.'
        }
        $state = Read-GuardStateJson $file.FullName
    }
    $pin = [guid]::Empty
    $names = @($state.Rules)
    if ($state.Version -ne 1 -or -not [guid]::TryParse([string]$state.VpnGuid, [ref]$pin) -or
        $pin -eq [guid]::Empty -or -not $names.Count) {
        throw 'The native firewall state file is incomplete or invalid.'
    }
    $seenNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $names) {
        if ($name -isnot [string] -or $name -cnotmatch '^ClaudeGuardNative-Block-[a-f0-9]{32}-[0-9]+\z' -or
            !$seenNames.Add($name)) {
            throw 'The native firewall state file is incomplete or invalid.'
        }
    }
    if ($state.OwnerSid -and $state.OwnerSid -cne (Get-GuardNativeOwner)) {
        throw 'This native firewall policy belongs to another Windows user.'
    }
    if ($fast) {
        [string[]]$ids = @(foreach ($row in $state.Adapters) { [string]$row.Guid })
        [string[]]$aliases = @(foreach ($row in $state.Adapters) { [string]$row.Alias })
        return $script:GuardPolicyReader.Accept([string]$state.OwnerSid, [string]$state.VpnGuid, [string[]]$names, $ids, $aliases)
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

function Resolve-GuardManifestAppImage([string]$PackageRoot, [string]$Relative) {
    if (!$Relative -or $Relative -match '(^[\\/]|[:*?"<>|]|(^|[\\/])\.{1,2}([\\/]|$))') { return }
    $full = [IO.Path]::GetFullPath((Join-Path $PackageRoot $Relative))
    if (-not (Test-GuardPathWithin $full $PackageRoot)) { return }
    $full
}

function Test-GuardAliasLeaf([string]$Alias) {
    $Alias -cmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,122}\.[Ee][Xx][Ee]$' -and
        $Alias -notmatch '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\.' -and $Alias -notmatch '\.\.'
}

function Get-GuardManifestDesktopAlias([Xml.XmlElement]$Application, [string]$PackageRoot, [string]$ExpectedImage) {
    $appImage = Resolve-GuardManifestAppImage $PackageRoot ($Application.GetAttribute('Executable'))
    if (!$Application.GetAttribute('Id') -or !$appImage -or $appImage -ine $ExpectedImage) {
        throw 'The execution alias was not selected from the verified Desktop application.'
    }
    $uapAliasNs = '^http://schemas\.microsoft\.com/appx/manifest/uap/windows10/(3|5|8)$'
    $declarations = @($Application.SelectNodes("*[local-name()='Extensions']/*[local-name()='Extension']") |
        Where-Object { $_.ParentNode.NamespaceURI -ceq $Application.NamespaceURI -and
            $_.GetAttribute('Category') -ceq 'windows.appExecutionAlias' })
    if ($declarations.Count -ne 1 -or $declarations[0].NamespaceURI -cnotmatch $uapAliasNs) {
        throw 'The registered Desktop has no single supported GUI execution alias declaration.'
    }
    $extension = $declarations[0]
    $extensionEntry = $extension.GetAttribute('EntryPoint')
    if ($extensionEntry -and $extensionEntry -cne $Application.GetAttribute('EntryPoint')) {
        throw 'The execution alias does not use the verified Desktop entry point.'
    }
    $extensionImage = $extension.GetAttribute('Executable')
    if ($extensionImage -and (Resolve-GuardManifestAppImage $PackageRoot $extensionImage) -ine $ExpectedImage) {
        throw 'The execution alias does not launch the verified Desktop executable.'
    }
    $aliases = @($extension.SelectNodes("*[local-name()='AppExecutionAlias']"))
    if ($aliases.Count -ne 1 -or $aliases[0].NamespaceURI -cnotmatch $uapAliasNs) {
        throw 'The registered Desktop has no single supported Windows execution alias.'
    }
    $subsystems = @(@($extension.Attributes) + @($aliases[0].Attributes) |
        Where-Object { $_.LocalName -ceq 'Subsystem' })
    if (@($subsystems | Where-Object Value -CNE 'windows').Count) {
        throw 'The execution alias does not declare a Windows GUI subsystem.'
    }
    $leaves = @($aliases[0].SelectNodes("*[local-name()='ExecutionAlias']"))
    if ($leaves.Count -ne 1 -or $leaves[0].NamespaceURI -cnotmatch $uapAliasNs) {
        throw 'The registered Desktop has no single unambiguous Windows execution alias name.'
    }
    $name = $leaves[0].GetAttribute('Alias')
    if (-not (Test-GuardAliasLeaf $name)) { throw 'The execution alias is not a safe local executable name.' }
    $name
}

function Test-GuardAliasDirectory([string]$Path) {
    try { $attributes = [IO.File]::GetAttributes($Path) }
    catch [IO.FileNotFoundException] { return $false }
    catch [IO.DirectoryNotFoundException] { return $false }
    if (($attributes -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) -ne
            [IO.FileAttributes]::Directory) { throw 'A Windows execution alias directory could not be trusted.' }
    $true
}

function Test-GuardRegisteredExecutionAlias([string]$Path) {
    if (-not ('ClaudeGuardNative.WindowsAliasInterop' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace ClaudeGuardNative {
    public static class WindowsAliasInterop {
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        struct FindData {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            public uint SizeHigh, SizeLow, Tag, Reserved;
            [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr,SizeConst=14)] public string Alternate;
        }
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        static extern IntPtr FindFirstFileW(string path, out FindData data);
        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr find);

        public static bool IsRegisteredAlias(string path) {
            FindData data;
            IntPtr h=FindFirstFileW(path,out data);
            if(h==new IntPtr(-1)) {
                int error=Marshal.GetLastWin32Error();
                if(error==2||error==3) return false;
                throw new Win32Exception(error,"Windows could not inspect the registered execution alias.");
            }
            try {
                const uint Directory=0x10, Device=0x40, ReparsePoint=0x400, AppExecLink=0x8000001B;
                if((data.Attributes&(Directory|Device|ReparsePoint))!=ReparsePoint || data.Tag!=AppExecLink)
                    throw new IOException("The execution alias path is not a Windows-managed app execution link.");
                return true;
            } finally { FindClose(h); }
        }
    }
}
'@
    }
    [ClaudeGuardNative.WindowsAliasInterop]::IsRegisteredAlias($Path)
}

function Resolve-GuardDesktopExecutionAlias([string]$Family, [string]$Name) {
    if ($Family -cnotmatch '^[A-Za-z0-9][A-Za-z0-9.-]{2,49}_[A-Za-z0-9]{13}$' -or
            -not (Test-GuardAliasLeaf $Name)) {
        throw 'Windows did not expose a safe execution alias package identity and name.'
    }
    $local = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
    if ($local -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new([IO.Path]::GetPathRoot($local)).DriveType -ne
            [IO.DriveType]::Fixed) { throw 'The Windows execution alias profile is not on a fixed local drive.' }
    $microsoft = [IO.Path]::GetFullPath((Join-Path $local 'Microsoft'))
    $root = Join-Path $microsoft 'WindowsApps'
    if (-not (Test-GuardAliasDirectory $microsoft) -or -not (Test-GuardAliasDirectory $root)) {
        throw 'The current user has no Windows Apps execution alias directory.'
    }
    $scoped = Join-Path $root $Family
    if (Test-GuardAliasDirectory $scoped) {
        $candidate = Join-Path $scoped $Name
        if (Test-GuardRegisteredExecutionAlias $candidate) { return $candidate }
    }
    # A same-name global alias may belong to another package or may mask a disabled scoped alias.
    throw 'The package-qualified Desktop execution alias is missing or disabled.'
}

function Resolve-GuardPackageDesktopEntry([Xml.XmlElement[]]$Apps,[string]$Family,[string]$Root,[string]$Path) {
    $matching = @($Apps | Where-Object {
        $_.GetAttribute('Id') -and
        (Resolve-GuardManifestAppImage $Root ($_.GetAttribute('Executable'))) -ieq $Path
    })
    if ($Family -ceq 'Claude_pzs8sxrjxfjjc') {
        # The signed Desktop package also declares a non-aliased ClaudeDirect
        # entry for the same image. It must never become a Guard launch target.
        $primary = @($matching | Where-Object { $_.GetAttribute('Id') -ceq 'Claude' })
        if ($primary.Count -ne 1 -or $primary[0].GetAttribute('EntryPoint') -cne 'Windows.FullTrustApplication' -or
            $primary[0].GetAttribute('Executable') -ine 'app\Claude.exe' -or $matching.Count -gt 2) {
            throw 'The publisher package has no unique trusted Desktop entry.'
        }
        foreach ($other in $matching) {
            if ($other.GetAttribute('Id') -ceq 'Claude') { continue }
            if ($other.GetAttribute('Id') -cne 'ClaudeDirect' -or $other.GetAttribute('EntryPoint') -or
                $other.SelectNodes(".//*[local-name()='ExecutionAlias' or @Category='windows.appExecutionAlias']").Count) {
                throw 'An unexpected entry shares the publisher Desktop executable.'
            }
        }
        $aliases = @($Apps | ForEach-Object {
            $_.SelectNodes(".//*[local-name()='ExecutionAlias']") | Where-Object { $_.GetAttribute('Alias') -ieq 'claude-desktop.exe' }
        })
        if ($aliases.Count -ne 1 -or
            (Get-GuardManifestDesktopAlias $primary[0] $Root $Path) -ine 'claude-desktop.exe') {
            throw 'The publisher Desktop alias is missing or ambiguous.'
        }
        $matching = $primary
    }
    if ($matching.Count -ne 1 -or @($Apps | Where-Object { $_.GetAttribute('Id') -ceq $matching[0].GetAttribute('Id') }).Count -ne 1) {
        throw 'Windows did not expose a unique registered Claude Desktop application for this executable.'
    }
    $matching[0]
}

function Get-GuardNativeDesktop($Inventory) {
    $paths = @($Inventory.DesktopPaths | Where-Object { (Split-Path -Leaf $_) -ieq 'Claude.exe' })
    # Keep all installed images covered. Launch only the original Store identity.
    $selectedFamily = 'AnthropicPBC.Claude_fnn82j28hfe8t'
    $selected = @($Inventory.Packages | Where-Object Family -CEQ $selectedFamily)
    if ($selected.Count -ne 1 -or !$selected[0].Root -or !$selected[0].ResolvedRoot) {
        throw 'The selected Desktop installation is missing or ambiguous.'
    }
    $target = Join-Path $selected[0].Root 'app\Claude.exe'
    $physical = Join-Path $selected[0].ResolvedRoot 'app\Claude.exe'
    $paths = @($paths | Where-Object { Test-GuardPathWithin $_ $selected[0].Root })
    if ($paths.Count -ne 1 -or $paths[0] -ine $target -or
        $Inventory.DesktopProcessPaths -inotcontains $target -or $Inventory.DesktopProcessPaths -inotcontains $physical) {
        throw 'The selected Desktop image is missing or ambiguous.'
    }
    foreach ($path in $paths) {
        if (-not (Test-GuardAnthropicSignature $path)) { continue }
        $registered = @($Inventory.Packages | Where-Object {
            $path.StartsWith($_.Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
        })
        if ($registered.Count -ne 1 -or $registered[0].Family -cne $selectedFamily) { throw 'Unexpected Desktop package ownership.' }
        $appId = $null
        $packageFullName = $null
        $family = $null
        $launchAlias = $null
        $aliasIssue = $null
        if ($registered.Count -eq 1) {
            $family = $registered[0].Family
            $package = @(Get-AppxPackage -ErrorAction Stop | Where-Object PackageFamilyName -eq $family)
            if ($package.Count -ne 1) { throw 'The Claude Desktop package registration changed.' }
            $manifest = Get-AppxPackageManifest -Package $package[0].PackageFullName -ErrorAction Stop
            $apps = @($manifest.DocumentElement.SelectNodes("*[local-name()='Applications']/*[local-name()='Application']") |
                Where-Object { $_.NamespaceURI -ceq $manifest.DocumentElement.NamespaceURI -and
                    $_.ParentNode.NamespaceURI -ceq $manifest.DocumentElement.NamespaceURI })
            if ($family -ceq 'Claude_pzs8sxrjxfjjc' -and
                ($package[0].PackageFamilyName -cne $family -or $package[0].IsDevelopmentMode -or
                 [string]$package[0].SignatureKind -ne 'Developer' -or [string]$package[0].Status -ne 'Ok' -or
                 $package[0].InstallLocation -ine $registered[0].Root -or
                 $package[0].Publisher -cne $manifest.Package.Identity.Publisher -or
                 [ClaudeGuardNative.ApplicationInterop]::FinalPath($path) -ine (Join-Path $registered[0].ResolvedRoot 'app\Claude.exe') -or
                 -not (Test-GuardAnthropicSignature $path $package[0].Publisher))) {
                throw 'The publisher Desktop registration changed during verification.'
            }
            if ($family -ceq 'AnthropicPBC.Claude_fnn82j28hfe8t' -and
                ($package[0].PackageFamilyName -cne $family -or $package[0].IsDevelopmentMode -or
                 [string]$package[0].SignatureKind -ne 'Store' -or [string]$package[0].Status -ne 'Ok' -or
                 $package[0].InstallLocation -ine $selected[0].Root -or
                 $package[0].Publisher -cne $manifest.Package.Identity.Publisher -or
                 [ClaudeGuardNative.ApplicationInterop]::FinalPath($path) -ine $physical)) {
                throw 'The signed Store Desktop registration changed during verification.'
            }
            $entry = @(Resolve-GuardPackageDesktopEntry $apps $family $package[0].InstallLocation $path)
            if ($entry[0].GetAttribute('Id') -cne 'Claude') { throw 'Unexpected Desktop application identity.' }
            $appId = "$family!$($entry[0].GetAttribute('Id'))"
            $packageFullName = [string]$package[0].PackageFullName
            try {
                $aliasName = Get-GuardManifestDesktopAlias $entry[0] $package[0].InstallLocation $path
                $expectedAlias = if ($family -ceq 'AnthropicPBC.Claude_fnn82j28hfe8t') { 'claude-desktop-msstore.exe' } else { 'claude-desktop.exe' }
                if ($aliasName -ine $expectedAlias) { throw 'The Desktop alias does not match the selected installation.' }
                $launchAlias = Resolve-GuardDesktopExecutionAlias $family $aliasName
            } catch { $aliasIssue = $_.Exception.Message }
        }
        [pscustomobject]@{ Path = $path; AppId = $appId; PackageFullName = $packageFullName;
            PackageFamilyName = $family; LaunchAlias = $launchAlias; AliasIssue = $aliasIssue; VerifiedPaths = [string[]]@($target, $physical | Select-Object -Unique) }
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

function Get-GuardNativeContext([string]$Pin, $Status, [switch]$Cli, [switch]$Setup, [switch]$AllowVpnDown, $CachedInventory,
        [switch]$CoverageOnly, [switch]$Overview, [string[]]$RecordedPrograms,
        $PendingInventory, [long]$InventoryRound, [switch]$RepeatInventory, $CensusHandoff) {
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Context.Start', "cached=$($null -ne $CachedInventory) coverageOnly=$CoverageOnly") }
    if ($AllowVpnDown) {
        if (-not $Pin) { throw 'A saved VPN is required for background refresh.' }
        $vpn = Get-GuardPinnedVpnAdapter $Pin
    } else {
        Assert-GuardNoProxy
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Context.Proxy', 'returned') }
        try { $vpn = Get-GuardVpnAdapter $Pin }
        catch {
            $_.Exception.Data['Route'] = 'Unverified'
            throw
        }
    }
    if ($Status) {
        $Status.Route = 'VPN route verified'
        if ($vpn.Name) { $Status.VpnName = [string]$vpn.Name }
    }
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Context.Route', 'returned') }
    $adapters = @(Get-GuardBlockedAdapters $vpn -AllowVpnDown:$AllowVpnDown)
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Context.Adapters', "count=$($adapters.Count)") }
    if (-not $adapters.Count) { throw 'Windows did not expose the other interfaces for verification.' }
    if ($Status) {
        $Status.BlockedAdapterCount = @($adapters | Where-Object { $_.Ipv4Present -ne $false }).Count
    }
    $inventory = if ($PendingInventory) {
        if ($null -ne $CachedInventory -or $InventoryRound -le 0) { throw 'Invalid inventory handoff.' }
        $join = [Diagnostics.Stopwatch]::StartNew()
        while (!$PendingInventory.WaitForSlice($InventoryRound)) {
            $Protection.EnsureHealthy()
            if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
        }
        $Protection.EnsureHealthy()
        if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
        $fresh = $PendingInventory.Receive($InventoryRound)
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Inventory.Wait', "start=$InventoryRound ms=$($join.ElapsedMilliseconds) repeat=$RepeatInventory") }
        if ($RepeatInventory) { $fresh = Get-GuardConcurrentInventory }
        Assert-GuardInventoryReceipt $fresh
        if ($CensusHandoff) {
            # Discovery and a second file identity read must succeed first.
            # The worker only acquires rows. Contract verification and matching
            # still belong to the owner and cannot be satisfied by this ticket.
            $Protection.EnsureHealthy()
            $CensusHandoff.Basis = [Diagnostics.Stopwatch]::GetTimestamp()
            try {
                $CensusHandoff.Reader.BeginBefore($InventoryRound, $true, $Protection.CurrentLocalDeadline())
                $CensusHandoff.Started = $true
            } catch { $Protection.EnsureHealthy(); throw }
        }
        $fresh.Inventory
    } elseif ($null -ne $CachedInventory) { $CachedInventory } else { Get-GuardInventory }
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Context.Inventory', "programs=$(@($inventory.Programs).Count) packages=$(@($inventory.Packages).Count)") }
    $verifiedDesktop = $null
    $verifiedCli = $null
    if ($Status) {
        $Status.ProtectedTargetCount = @($inventory.Programs).Count + @($inventory.Packages).Count
        try {
            $verifiedDesktop = Get-GuardNativeDesktop $inventory
            $Status.DesktopReady = [bool]$verifiedDesktop.AppId -and [bool]$verifiedDesktop.LaunchAlias
        } catch { $Status.DesktopReady = $false }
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
    $ruleInventory = $inventory
    if ($RecordedPrograms.Count) {
        $retained = @($RecordedPrograms | Where-Object {
            $inventory.Programs -inotcontains $_ -and (Test-GuardRecordedProgramExists $_)
        })
        $ruleInventory = @{ Programs = @($inventory.Programs) + $retained; Packages = $inventory.Packages }
    }
    $specifications = @(Get-GuardSpecifications $ruleInventory $adapters)
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Context.End', "specifications=$($specifications.Count)") }
    if (-not $specifications.Count) { throw 'No Claude firewall coverage could be determined.' }
    [pscustomobject]@{ Vpn = $vpn; Adapters = $adapters; Inventory = $inventory; Desktop = $desktop; SelectedDesktop = $verifiedDesktop; Rules = $specifications }
}

function Get-GuardNativeFingerprint($Context, [switch]$ForSession) {
    $parts = @([string]$Context.Vpn.InterfaceGuid, [string]$Context.Desktop.Path, [string]$Context.Desktop.AppId,
        [string]$Context.Desktop.PackageFullName, [string]$Context.Desktop.PackageFamilyName, [string]$Context.Desktop.LaunchAlias)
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

function Test-GuardNativeAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } finally { $identity.Dispose() }
}

function Test-GuardFirewallReadDenied([System.Management.Automation.ErrorRecord]$Failure) {
    $firewallReadCommands = 'Get-NetFirewall(?:Profile|Rule|ApplicationFilter|AddressFilter|InterfaceFilter|InterfaceTypeFilter|PortFilter|SecurityFilter|ServiceFilter)'
    $errorId = $Failure.FullyQualifiedErrorId
    if ($Failure.InvocationInfo.MyCommand.Name -notmatch "^$firewallReadCommands$" -and
        $errorId -notmatch ",$firewallReadCommands$") { return $false }

    # The NetSecurity CIM provider can report Win32 error 5 in the error ID.
    if ($errorId -match "^Windows System Error 5,$firewallReadCommands$") { return $true }
    for ($exception = $Failure.Exception; $exception; $exception = $exception.InnerException) {
        if ($exception -is [UnauthorizedAccessException] -or
            $exception.HResult -in (-2147024891, -2147217405) -or
            ($exception -is [ComponentModel.Win32Exception] -and $exception.NativeErrorCode -eq 5) -or
            ($exception.GetType().FullName -eq 'Microsoft.Management.Infrastructure.CimException' -and
                [string]$exception.NativeErrorCode -eq 'AccessDenied')) { return $true }
    }
    $false
}

function Get-GuardFirewallTopologyDigest($State, $Context) {
    # Encode each row before sorting it so delimiters in aliases and paths cannot
    # change field boundaries. Ordinal ordering is the same in either process.
    [string[]]$names = @(foreach ($name in $State.Rules) { ([string]$name).ToUpperInvariant() })
    [string[]]$knownAdapters = @(foreach ($saved in $State.Adapters) {
        ConvertTo-Json -Compress -InputObject @(([guid]$saved.Guid).ToString('D'), ([string]$saved.Alias).ToUpperInvariant())
    })
    [string[]]$currentAdapters = @(foreach ($item in $Context.Adapters) {
        ConvertTo-Json -Compress -InputObject @(([guid]$item.InterfaceGuid).ToString('D'), ([string]$item.Name).ToUpperInvariant(),
            ([string]$item.Status).ToUpperInvariant(), [int]$item.ifIndex, ($item.Ipv4Present -ne $false))
    })

    [Array]::Sort($names, [StringComparer]::Ordinal)
    [Array]::Sort($knownAdapters, [StringComparer]::Ordinal)
    [Array]::Sort($currentAdapters, [StringComparer]::Ordinal)

    $contract = [ordered]@{
        Version = 1
        OwnerSid = [string]$State.OwnerSid
        VpnPin = ([guid]$State.VpnGuid).ToString('D')
        RuleNames = $names
        SavedAdapters = $knownAdapters
        Vpn = @(([guid]$Context.Vpn.InterfaceGuid).ToString('D'), ([string]$Context.Vpn.Name).ToUpperInvariant(),
            ([string]$Context.Vpn.Status).ToUpperInvariant(), [int]$Context.Vpn.ifIndex)
        CurrentAdapters = $currentAdapters

    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $contract -Depth 4 -Compress))
        return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Get-GuardFirewallProof($State, $Context, $Membership) {
    if (!$Membership -or !$Membership.Count) { throw 'Windows did not provide firewall scope evidence.' }
    $rows = [Collections.Generic.SortedDictionary[string,byte[]]]::new([StringComparer]::Ordinal)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        foreach ($key in $Membership.Keys) {
            $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($key.ToUpperInvariant()))
            $id = [BitConverter]::ToString($hash)
            if ($rows.ContainsKey($id)) { throw 'The firewall scope evidence has duplicate identities.' }
            $row = [byte[]]::new(33)
            [Array]::Copy($hash, $row, 32)
            $row[32] = [byte][bool]$Membership[$key]
            $rows.Add($id, $row)
        }
    } finally { $sha.Dispose() }
    $encoded = [byte[]]::new(33 * $rows.Count)
    $offset = 0
    foreach ($row in $rows.Values) {
        [Array]::Copy($row, 0, $encoded, $offset, 33)
        $offset += 33
    }
    '{0}.{1}' -f (Get-GuardFirewallTopologyDigest $State $Context), [Convert]::ToBase64String($encoded)
}

function Start-GuardCoverageRead($SavedState, $KnownContext, [Func[bool]]$StopRequested, [int]$Segment = 0, [switch]$NeedMap) {
    if (-not $GuardPreparedFirewall -or -not $Protection) { return $null }
    try {
        # A prior approved PID is a scheduling hint only. The current ordinary
        # read must still report access denial before this result can be used.
        if ($Segment -eq 0 -and $script:GuardFirewallReaderProcessId -gt 0 -and $SavedState.OwnerSid) {
            if ($StopRequested -and $StopRequested.Invoke()) { return $null }
            $requirements = Get-GuardFirewallRequirements $KnownContext.Rules
            $proof = Get-GuardFirewallProof $SavedState $KnownContext $requirements
            return [ClaudeGuardNative.FirewallVerification]::BeginCheck($proof)
        }
        $specs = @($KnownContext.Rules)
        return [ClaudeGuardNative.PreparedFirewallReader]::BeginCoverage([string[]]$SavedState.Rules,
            [string[]]$specs.Alias, [string[]]$specs.Program, [string[]]$specs.Package,
            [string[]]$specs.RemoteAddress, [bool[]]$specs.RequireEnforced, $StopRequested, $Segment, [bool]$NeedMap)
    } catch { return $null }
}

function Assert-GuardNativeCoverage($State, $Context, [switch]$Direct, [switch]$IncludeEvidence, [Func[bool]]$MonitorStopRequested, $Pending, [ref]$ReadEvidence,
        [int]$LocalSegment=0, [string]$LocalContract, $JoinReader, [string]$JoinSeed, [switch]$AdmissionGroup) {
    if ($LocalSegment -and (!$ReadEvidence -or $Pending -or $LocalSegment -notin 1,2 -or $LocalContract -cnotmatch '^[A-F0-9]{64}$')) {
        throw 'Invalid local verification request.'
    }
    if ($ReadEvidence) { $ReadEvidence.Value = $null }
    $script:GuardFirewallReaderProcessId = 0
    foreach ($adapter in $Context.Adapters) {
        if ($adapter.Ipv4Present -eq $false) { continue }
        $matched = $false
        foreach ($known in $State.Adapters) {
            if ($known.Guid -eq "$($adapter.InterfaceGuid)" -and $known.Alias -eq $adapter.Name) {
                $matched = $true
                break
            }
        }
        if (!$matched) {
            throw 'A network interface changed since the native rules were applied.'
        }
    }
    $checkingProfiles = $true
    $canRetrySegment = $false
    $approvedRead = !$Direct -and !$IncludeEvidence -and $Pending -and $Pending.PSObject.Methods['CompleteApproved']
    try {
        if ($GuardPreparedFirewall) {
            if (-not $Direct -and -not $IncludeEvidence -and -not $approvedRead -and ($Pending -or (!$ReadEvidence -and $Mode -ne 'WatchFirewall'))) {
                $specs = @($Context.Rules)
                # Typed columns preserve empty program/package scopes. A fresh worker reply
                # covers only this call. A transport retry must collect new evidence.
                if ($Pending) {
                    # Complete consumes the one-shot reply only when the newly
                    # enumerated, exact requirements match the submitted bytes.
                    if ($ReadEvidence -and $Pending.PSObject.Methods['ReserveFallback']) {
                        $canRetrySegment = $Pending.Segment -in 1,2 -and $LocalContract -cmatch '^[A-F0-9]{64}$' -and
                            $script:GuardVerifiedRuleMap -and $script:GuardVerifiedRuleMap.Contract -ceq $LocalContract
                        $wait = if ($canRetrySegment) { $Protection.MappedWaitBudgetMs($Pending.Segment) }
                                else { $Protection.PreparedWaitBudgetMs() }
                        $Pending.ReserveFallback($wait)
                        if ($script:RecordGuardRun -and $Pending.PSObject.Properties['ConsumeAgeMs']) {
                            [ClaudeGuardNative.GuardRunLog]::Write('Firewall.WaitPlan', "group=$($Pending.Segment) mapped=$([bool]$canRetrySegment) offeredMs=$wait reservedMs=$($Pending.BudgetMs) requestAgeMs=$($Pending.ElapsedMs)")
                        }
                    }
                    $accepted = $Pending.Complete([string[]]$State.Rules,
                        [string[]]$specs.Alias, [string[]]$specs.Program, [string[]]$specs.Package,
                        [string[]]$specs.RemoteAddress, [bool[]]$specs.RequireEnforced, $MonitorStopRequested)
                    if ($Pending.PSObject.Properties['Outcome']) {
                        if ($ReadEvidence) {
                            if ($script:RecordGuardRun -and $Pending.PSObject.Properties['ConsumeAgeMs']) {
                                [ClaudeGuardNative.GuardRunLog]::Write('FirewallTransport', "group=$($Pending.Segment) queued=$Queued dispatchMs=$($Pending.DispatchAgeMs) replyMs=$($Pending.ReplyAgeMs) consumeMs=$($Pending.ConsumeAgeMs) endMs=$($Pending.ElapsedMs) result=$($Pending.Outcome)")
                            }
                            $Protection.RecordPreparedResult($Pending.Outcome, $Pending.Segment, $Pending.ElapsedMs, $Pending.BudgetMs)
                        }
                        if ($ReadEvidence -and $Pending.Outcome -in 'Timeout','Unavailable' -and
                            $Pending.GetType().FullName -ceq 'ClaudeGuardNative.PreparedFirewallReader+PendingCoverage') {
                            $Protection.ObserveRetiredRequest($Pending)
                        }
                        if ($Pending.Outcome -in 'Changed','Rejected','Stopped') {
                            if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
                            throw 'The firewall check was rejected or stopped.'
                        }
                        if ($accepted -and $Pending.VerifiedStart -le 0) { throw 'Untimed firewall reply.' }
                        if ($AdmissionGroup -and !$ReadEvidence -and !$accepted -and $Pending.Segment -in 1,2 -and
                            $Pending.Outcome -in 'Timeout','Unavailable' -and $Pending.GetType().FullName -ceq 'ClaudeGuardNative.PreparedFirewallReader+PendingCoverage') {
                            # A split admission can only use two timed receipts.
                            # A local full fallback would be discarded by the pair gate.
                            $loss = [InvalidOperationException]::new('Missing prepared startup group.')
                            $loss.Data['GuardPendingGroup'] = [int]$Pending.Segment
                            throw $loss
                        }
                    }
                } else {
                    $accepted = [ClaudeGuardNative.PreparedFirewallReader]::TryCoverage([string[]]$State.Rules,
                        [string[]]$specs.Alias, [string[]]$specs.Program, [string[]]$specs.Package,
                        [string[]]$specs.RemoteAddress, [bool[]]$specs.RequireEnforced, $MonitorStopRequested)
                }
                # A Studio stop during the read goes through the owning job's confirmed shutdown.
                # A lost reply is never a pass, even when a map is available.
                if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
                if ($accepted) {
                    if ($ReadEvidence) {
                        if (!$Pending -or $Pending.VerifiedStart -le 0) { throw 'Untimed firewall reply.' }
                        $ReadEvidence.Value = [pscustomobject]@{Source='Prepared';Started=[long]$Pending.VerifiedStart}
                    }
                    return
                }
            }
            if ($ReadEvidence) { $Protection.EnterFirewall('DirectImport') }
            if (!$script:GuardPolicyReader -or !$script:GuardMonitorModuleReady) {
                if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
                    $module = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\Modules\NetSecurity\NetSecurity.psd1')
                    Import-Module -Name $module -Global -ErrorAction Stop
                }
                if ($script:GuardPolicyReader) { $script:GuardMonitorModuleReady = $true }
            }
        }
        # Use only previously authenticated rule membership. Partial reads
        # always check profiles and every filter in their own group anew.
        # None of the discarded request or its waiting time is a local observation.
        if ($ReadEvidence -and $canRetrySegment -and $Pending -and $Pending.Outcome -in 'Timeout','Unavailable') {
            $LocalSegment = $Protection.PlanFirewallRetry($Pending.Segment)
            if ($script:RecordGuardRun) {
                [ClaudeGuardNative.GuardRunLog]::Write('FirewallRetry', "requested=$($Pending.Segment) local=$LocalSegment")
            }
        }
        $joinable = $ReadEvidence -and $JoinReader -and $LocalSegment -in 1,2 -and
            !$Protection.FirewallLanesActive -and $script:GuardVerifiedRuleMap -and
            $script:GuardVerifiedRuleMap.Contract -ceq $LocalContract
        $joinFirst = $joinable -and $LocalSegment -eq 1
        $joinSecond = $joinable -and $LocalSegment -eq 2 -and $JoinReader.PSObject.Methods['TryJoinVerifiedSecond']
        if ($joinFirst) {
            $directStart = $Protection.BeginDirectFirst()
        } elseif ($joinSecond) {
            $directStart = $Protection.BeginDirectSecond()
        } elseif ($LocalSegment -and $Protection.FirewallLanesActive) {
            $directStart = $Protection.BeginFirewallLane($LocalSegment)
        } else {
            if ($ReadEvidence) { $Protection.BeginFirewallRead($LocalSegment) }
            $directStart = [Diagnostics.Stopwatch]::GetTimestamp()
        }
        if ($ReadEvidence) { $Protection.EnterFirewall('DirectProfiles') }
        Assert-GuardProfiles
        $checkingProfiles = $false
        # Once profiles pass, keep the current direct read and give the
        # other group to a ready peer. Neither gets the other's receipt.
        if ($joinFirst -or $joinSecond) {
            if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
            if ($joinFirst) {
                $null = $JoinReader.TryJoinVerifiedFirst($JoinSeed,$LocalContract,$script:GuardVerifiedRuleMap,$directStart)
            } else {
                $null = $JoinReader.TryJoinVerifiedSecond($JoinSeed,$LocalContract,$script:GuardVerifiedRuleMap,$directStart)
            }
        }
        if ($LocalSegment -and $Protection.FirewallLanesActive) {
            $Protection.FirewallLaneProfilesChecked($LocalSegment,$directStart)
            if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
            $Protection.BeginFirewallFilters($LocalSegment,$directStart)
            $Protection.EnsureHealthy()
        }
        if ($ReadEvidence) { $Protection.EnterFirewall('DirectRules') }
        if ($IncludeEvidence) { return (Assert-GuardCoverage $Context.Rules @($State.Rules) -IncludeEvidence) }
        # The direct runspace is private to this monitor. Only report the fixed
        # association class names, never program names or addresses.
        $guardDirectTrace = if ($ReadEvidence) { $Protection }
        $guardDirectStarted = if ($LocalSegment -and $ReadEvidence -and $Protection.FirewallLanesActive) { $directStart } else { 0L }
        $localMap = $ReadEvidence -and $LocalContract -cmatch '^[A-F0-9]{64}$' -and @($State.Rules).Count -ge 32
        if ($localMap) {
            Assert-GuardCoverage $Context.Rules @($State.Rules) -MonitorStopRequested $MonitorStopRequested -Segment $LocalSegment -Contract $LocalContract
            if (!$script:GuardVerifiedRuleMap -or $script:GuardVerifiedRuleMap.Contract -cne $LocalContract) { throw 'Local mapping not established.' }
        } else {
            if ($LocalSegment) { throw 'Local verification requires a verified rule mapping.' }
            Assert-GuardCoverage $Context.Rules @($State.Rules) -MonitorStopRequested $MonitorStopRequested
        }
        if ($LocalSegment -and $Protection.FirewallLanesActive) {
            $Protection.FirewallFiltersRead($LocalSegment,$directStart)
        }
        if ($ReadEvidence) {
            $ReadEvidence.Value = [pscustomobject]@{Source='Direct';Started=$directStart;LocalSegment=$LocalSegment;LocalMap=$localMap}
        }
    } catch {
        # A failed independent read cannot turn into a full proof for both groups.
        if ($LocalSegment -and $Protection.FirewallLanesActive) { throw }
        $readDenied = Test-GuardFirewallReadDenied $_
        if ($checkingProfiles) { $_.Exception.Data['FirewallRepairUnavailable'] = $true }
        if ($Direct -or $IncludeEvidence -or -not $readDenied -or (Test-GuardNativeAdministrator)) { throw }
        try {
            if (-not $State.OwnerSid) { throw 'The saved firewall policy does not identify its Windows user.' }
            if ('ClaudeGuardNative.FirewallVerification' -as [type]) {
                $membership = Get-GuardFirewallRequirements $Context.Rules
                $expected = Get-GuardFirewallProof $State $Context $membership
                if ($ReadEvidence) {
                    if ($LocalSegment) { $Protection.BeginFirewallRead(0) }
                    $Protection.EnterFirewall('Approved')
                    if (!$approvedRead) {
                        $Pending = [ClaudeGuardNative.FirewallVerification]::BeginCheck($expected)
                        $approvedRead = $true
                    }
                }
                if ($approvedRead) {
                    $readerId = $Pending.CompleteApproved($expected, $MonitorStopRequested)
                    if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
                    if ($readerId -gt 0 -and $Pending.VerifiedStart -gt 0) {
                        $script:GuardFirewallReaderProcessId = $readerId
                        if ($ReadEvidence) {
                            $ReadEvidence.Value = [pscustomobject]@{Source='Approved';Started=[long]$Pending.VerifiedStart}
                        }
                        return
                    }
                } elseif ([ClaudeGuardNative.FirewallVerification]::TryCheck($expected)) {
                    $script:GuardFirewallReaderProcessId = [ClaudeGuardNative.FirewallVerification]::LastApprovedReaderProcessId
                    return
                }
            }
        } catch {
            if ($approvedRead -and $MonitorStopRequested -and $_.Exception.GetBaseException() -is [OperationCanceledException]) {
                $_.Exception.Data['StudioStopRequested'] = $true
                throw
            }
            if ($_.Exception.GetBaseException().Data['NewProgramCoverageMissing']) {
                $_.Exception.Data['NewProgramCoverageMissing'] = $true
            } else {
                $_.Exception.Data['FirewallRepairUnavailable'] = $true
            }
            throw
        }
        $failure = [InvalidOperationException]::new('Windows requires administrator approval to verify the active firewall rules.', $_.Exception)
        $failure.Data['GuardReason'] = 'firewall-read-denied'
        throw $failure
    }
}

function Assert-GuardLiveCoverage($State, $Context, [Func[bool]]$StopRequested, $Pending, [ref]$ReadEvidence,
        [int]$LocalSegment=0, [string]$LocalContract, $JoinReader, [string]$JoinSeed, [switch]$AdmissionGroup) {
    try {
        if ($ReadEvidence) {
            Assert-GuardNativeCoverage $State $Context -MonitorStopRequested $StopRequested -Pending $Pending -ReadEvidence $ReadEvidence -LocalSegment $LocalSegment -LocalContract $LocalContract -JoinReader $JoinReader -JoinSeed $JoinSeed
        } else {
            Assert-GuardNativeCoverage $State $Context -MonitorStopRequested $StopRequested -Pending $Pending -AdmissionGroup:$AdmissionGroup
        }
    } catch {
        $failure = $_.Exception
        if (!$failure.Data['StudioStopRequested']) {
            if (!$failure.Data.Contains('GuardReason')) { $failure.Data['GuardReason'] = 'firewall-coverage' }
            $failure.Data['Route'] = 'VPN route verified'
            $failure.Data['VpnName'] = [string]$Context.Vpn.Name
        }
        throw
    }
}

# Freeze only the verified application scope. The worker owns its own objects
# and independently reads the current adapter set and saved policy every pass.
function Get-GuardFirewallSeed($Inventory) {
    [string[]]$paths = @($Inventory.Programs | ForEach-Object { [string]$_ })
    [string[]]$sids = @($Inventory.Packages | ForEach-Object { [string]$_.Sid })
    if (!$paths.Count -and !$sids.Count) { throw 'No verified firewall applications.' }
    [Array]::Sort($paths,[StringComparer]::Ordinal)
    [Array]::Sort($sids,[StringComparer]::Ordinal)
    ConvertTo-Json -InputObject ([ordered]@{ Programs=$paths; Sids=$sids }) -Depth 3 -Compress
}

function Get-GuardMonitorContract($State, $Context) {
    # Rule specifications are a deterministic function of these targets and adapters.
    $topology = Get-GuardFirewallTopologyDigest $State $Context
    $scope = Get-GuardFirewallSeed $Context.Inventory
    if (@($State.Rules).Count -ge 32) {
        $rows = @($Context.Rules)
        $scope += [ClaudeGuardNative.PreparedFirewallReader]::ScopeDigest([string[]]$State.Rules,
            [string[]]$rows.Alias,[string[]]$rows.Program,[string[]]$rows.Package,[string[]]$rows.RemoteAddress,[bool[]]$rows.RequireEnforced)
    }
    $digest = [Security.Cryptography.SHA256]::Create()
    try {
        [BitConverter]::ToString($digest.ComputeHash([Text.Encoding]::UTF8.GetBytes($topology + ':' + $scope))).Replace('-', '')
    } finally { $digest.Dispose() }
}

function Invoke-GuardFirewallMonitor([string]$Seed,[string]$Contract,[bool]$Segmented,
    $First,[long]$Queued,[Func[bool]]$StopRequested) {
    # Park inside the loaded primary script. No reads, confirmations or client
    # objects cross this boundary. The peer uses its own assignment below.
    if (!$FirewallStandby) {
        $request = $FirewallMonitor.AwaitPrimary()
        if (!$request) { return }
        $Seed = $request.Seed
        $Contract = $request.Contract
        $Segmented = $request.Segmented
        $First = $request.First
        $Queued = $request.Queued
        $request = $null
    }
    # No process, package, signature or peer enumeration on this runspace.
    $data = ConvertFrom-Json -InputObject $Seed -ErrorAction Stop
    $inventory = [pscustomobject]@{
        Programs = [string[]]$data.Programs
        Packages = @($data.Sids | ForEach-Object { [pscustomobject]@{Sid=[string]$_} })
    }
    if ((Get-GuardFirewallSeed $inventory) -cne $Seed) { throw 'Incomplete firewall application snapshot.' }
    $segment = [int]$Segmented
    $pending = $First
    $readLocally = $false
    $lane = 0
    if ($FirewallStandby) {
        if (!$FirewallMonitor -or !$Segmented -or $pending) { throw 'Invalid firewall standby.' }
        # No handoff until this exact runspace has loaded both scripts.
        # Only the standby waits. Its preparation never extends a proof.
        $map = $FirewallMonitor.AwaitPeerMap($Seed,$Contract)
        if ($StopRequested.Invoke()) { return }
        if (!$Protection.FirewallLanesActive -or !$map -or $map.Contract -cne $Contract) {
            throw 'Invalid firewall peer.'
        }
        $script:GuardVerifiedRuleMap = $map
        $lane = $segment = if ($map.ContainsKey('DispatchGroup')) {
            if ($map.DispatchGroup -ne 1) { throw 'Invalid standby group.' }
            1
        } else { 2 }
        $Queued = [Diagnostics.Stopwatch]::GetTimestamp()
        $Protection.BindFirewallTrace($lane)
        $readLocally = $true
    }
    # Only adjacent, uninterrupted passes on this runspace can share the
    # route observation at their boundary. No filter or rule is reused.
    $boundary = $null
    $boundaryAt = 0L
    $boundaryRevision = -1L
    $script:GuardScopeBuilder = [ClaudeGuardNative.FirewallScopePlan]::new()
    $checkStartupMap = !$FirewallStandby -and $Segmented
    $frequency = [double][Diagnostics.Stopwatch]::Frequency
    while (!$StopRequested.Invoke()) {
        $Protection.EnsureHealthy()
        if ($lane) {
            # Honour a live sibling or its short reservation. No preflight result
            # survives a pause, and waiting cannot mark this group active.
            $pause = $Protection.FirewallTurnWaitMs($lane)
            if ($pause -gt 0) {
                $boundary = $null
                $Protection.EnterFirewall('WaitTurn')
                do {
                    [Threading.Thread]::Sleep($pause)
                    if ($StopRequested.Invoke()) { return }
                    $pause = $Protection.FirewallTurnWaitMs($lane)
                } while ($pause -gt 0)
                $Protection.EnsureHealthy()
            }
        }
        $Protection.EnterFirewall('Rules')
        Assert-GuardNoDailyPolicy
        $saved = Read-GuardNativeState -MonitorGroup $lane
        if (!$saved) { throw 'The saved firewall state is unavailable.' }
        if ($lane) { $Protection.FirewallPolicyLoaded($lane) }
        $Protection.EnterFirewall('Route')
        $age = [Diagnostics.Stopwatch]::GetTimestamp() - $boundaryAt
        $reuse = $lane -and $boundary -and $age -ge 0 -and $age -lt ($frequency / 4) -and
            $boundaryRevision -ge 0 -and $boundaryRevision -eq $Protection.FirewallNetworkRevision -and
            ([string]$saved.VpnGuid -ceq [string]$latest.VpnGuid)
        if ($reuse) {
            Assert-GuardNoProxy
            # A slow proxy check or a network notification consumes this opportunity.
            $age = [Diagnostics.Stopwatch]::GetTimestamp() - $boundaryAt
            $reuse = $age -ge 0 -and $age -lt ($frequency / 4) -and
                $boundaryRevision -eq $Protection.FirewallNetworkRevision
        }
        if ($reuse) {
            $view = $boundary
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('FirewallBoundary', "group=$lane gapTicks=$age") }
        } else {
            $view = Get-GuardNativeContext ([string]$saved.VpnGuid) -CoverageOnly -CachedInventory $inventory
        }
        $boundary = $null
        if ((Get-GuardMonitorContract $saved $view) -cne $Contract) {
            throw 'The firewall requirements changed during the protected session.'
        }
        if ($StopRequested.Invoke()) { return }
        if ($checkStartupMap) {
            $checkStartupMap = $false
            $rows = @($view.Rules)
            $script:GuardVerifiedRuleMap = $Protection.TakeStartupMembership($Contract, [string[]]$saved.Rules,
                [string[]]$rows.Alias, [string[]]$rows.Program, [string[]]$rows.Package,
                [string[]]$rows.RemoteAddress, [bool[]]$rows.RequireEnforced)
            if ($script:RecordGuardRun) {
                [ClaudeGuardNative.GuardRunLog]::Write('FirewallStartupMembership', "available=$([bool]$script:GuardVerifiedRuleMap)")
            }
        }
        # A prepared pair has two genuine live receipts, not a combined
        # timestamp. Check readiness again after preflight: the standby may
        # have finished loading while this reader checked the route.
        if (!$lane -and $readLocally -and $segment -eq 1 -and !$pending -and
            $FirewallMonitor -and $script:GuardVerifiedRuleMap -and
            $script:GuardVerifiedRuleMap.Contract -ceq $Contract -and
            $FirewallMonitor.TryStartVerifiedPair($Seed,$Contract,$script:GuardVerifiedRuleMap)) {
            $lane = 1
            $Protection.BindFirewallTrace($lane)
        }
        if (!$lane -and $readLocally -and $segment) {
            if (!$script:GuardVerifiedRuleMap -or $script:GuardVerifiedRuleMap.Contract -cne $Contract) {
                throw 'Lost the verified firewall mapping during dispatch.'
            }
            $segment = $Protection.PlanLocalFirewallRead($segment)
            if ($script:RecordGuardRun) {
                [ClaudeGuardNative.GuardRunLog]::Write('FirewallLocalScope', "group=$segment")
            }
            $Protection.RecordPreparedResult('Skipped', $segment, 0, 0)
        }
        if (!$pending -and !$readLocally) {
            $Protection.EnterFirewall('QueueRead')
            $pending = Start-GuardCoverageRead $saved $view $StopRequested $segment -NeedMap:($segment -and !$script:GuardVerifiedRuleMap)
            if (!$pending -and $segment -and $script:GuardVerifiedRuleMap -and
                $script:GuardVerifiedRuleMap.Contract -ceq $Contract) {
                if ($StopRequested.Invoke()) { return }
                # No worker could be queued. Keep this group, and do not arm
                # its active bit until the actual local call below.
                $segment = $Protection.PlanMissingFirewallRead($segment)
                $readLocally = $true
                $Protection.RecordPreparedResult('Unavailable',$segment,0,0)
            }
        }
        # Import and local preflight never arm an empty prepared request.
        if (!$lane -and $pending) {
            if ($pending.PSObject.Properties['Segment'] -and $pending.Segment -ne $segment) {
                throw 'The queued read belongs to a different firewall group.'
            }
            $Protection.BeginFirewallRead($segment)
        }
        $Protection.EnterFirewall('Firewall')
        $sample = $null
        $localPart = if ($readLocally) { $segment } else { 0 }
        Assert-GuardLiveCoverage $saved $view $StopRequested $pending ([ref]$sample) $localPart $Contract $FirewallMonitor $Seed
        if (!$lane -and $Protection.FirewallLanesActive) {
            if ($segment -notin 1,2 -or !$sample -or $sample.Source -cne 'Direct' -or $sample.LocalSegment -ne $segment) {
                throw 'Unexpected active firewall group.'
            }
            $lane = $segment
        }
        if ($StopRequested.Invoke()) { return }
        if (!$sample -or $sample.Source -cnotin 'Prepared','Direct','Approved' -or $sample.Started -le 0) {
            throw 'No timed firewall evidence.'
        }
        $started = [long]$sample.Started
        # A retry must cover the exact outstanding group, or be a new
        # complete read. A prepared timeout alone cannot renew either clock.
        $mapped = $sample.Source -ceq 'Direct' -and $sample.LocalMap
        if ($mapped -and $sample.LocalSegment -and $pending -and
            $pending.Outcome -in 'Timeout','Unavailable' -and $pending.Segment -eq $segment) {
            $localPart = $segment
        }
        if ($sample.Source -ceq 'Direct' -and ($sample.LocalSegment -ne $localPart -or ($localPart -and !$mapped))) {
            throw 'Unmatched local verification group.'
        }
        $partial = ($sample.Source -ceq 'Prepared' -and $segment -ne 0) -or ($mapped -and $localPart -ne 0)
        # Both readers are pinned to the same immutable admission contract. No
        # successful read can promote a changed policy, even during a slow call.
        $Protection.EnterFirewall('Rules')
        $latest = Read-GuardNativeState -MonitorGroup $lane -FinalPolicy
        if (!$latest) { throw 'The saved firewall state is unavailable.' }
        $Protection.EnterFirewall('Route')
        $boundaryRevision = $Protection.FirewallNetworkRevision
        $after = Get-GuardNativeContext ([string]$latest.VpnGuid) -CoverageOnly -CachedInventory $inventory
        $boundaryAt = [Diagnostics.Stopwatch]::GetTimestamp()
        if ((Get-GuardMonitorContract $latest $after) -cne $Contract) {
            throw 'The firewall requirements changed during the protected session.'
        }
        if ($StopRequested.Invoke()) { return }
        if ($lane) {
            if (!$mapped -or !$partial -or $sample.LocalSegment -ne $lane) { throw 'Unverified firewall lane.' }
            $Protection.ConfirmFirewallLane($lane,$started)
            # A serial timeout can turn into a verified local group
            # while the standby joins. Keep its receipt for the checks above,
            # then transfer ownership to the direct reader for every next turn.
            # A consumed request cannot supply another timeout or fresh proof.
            $retiredPrepared = $null -ne $pending
            $pending = $null
            $readLocally = $true
            if ($retiredPrepared -and $script:RecordGuardRun) {
                [ClaudeGuardNative.GuardRunLog]::Write('FirewallHandoff', "group=$lane retiredPrepared=True next=Direct")
            }
        } elseif ($partial) {
            $Protection.ConfirmFirewallSegment($segment,$started)
            $segment = 3 - $segment
        } else {
            # A failed prepared reply is never evidence. Only the complete
            # local check or authenticated approved fallback reaches this point.
            $Protection.ConfirmFirewallFull($started)
            # After a local fallback, the worker must verify the full map
            # again before it can safely process individual segments.
            $segment = [int]($Segmented -and $sample.Source -ceq 'Prepared')
        }
        $Protection.RecordFirewallRead($sample.Source, $Queued, $started)
        # Only a verified prepared segment, after the independent second
        # contract check, may supply rule membership. Keep provider handles,
        # results and timestamps private to each reader.
        if ($partial -and $sample.Source -ceq 'Prepared' -and $pending -and
            !$script:GuardVerifiedRuleMap -and $pending.PSObject.Methods['ConfirmedMembership']) {
            $confirmed = $pending.ConfirmedMembership($Contract)
            if ($confirmed) { $script:GuardVerifiedRuleMap = $confirmed }
            if ($script:RecordGuardRun) {
                [ClaudeGuardNative.GuardRunLog]::Write('FirewallMembership', "group=$($pending.Segment) available=$([bool]$confirmed)")
            }
        }
        # Warm the optional reader on the first slow verified reply. Load
        # modules while the current reader still owns the complete policy.
        if (!$lane -and $FirewallMonitor -and ($mapped -or
            ($Segmented -and $sample.Source -ceq 'Prepared' -and $pending -and
             $pending.PSObject.Properties['ElapsedMs'] -and $pending.ElapsedMs -ge 6000))) {
            $FirewallMonitor.PreparePeer()
        }
        # Publish only after the second contract check and a timed receipt.
        # Never enqueue a new B behind A when its own reader is ready.
        $dispatched = !$lane -and $partial -and $FirewallMonitor -and
            $script:GuardVerifiedRuleMap -and $script:GuardVerifiedRuleMap.Contract -ceq $Contract -and
            $FirewallMonitor.PSObject.Methods['TryStartAfterFirst'] -and
            $FirewallMonitor.TryStartAfterFirst($Seed,$Contract,$script:GuardVerifiedRuleMap)
        if ($dispatched -or (!$lane -and $mapped -and !$partial -and $FirewallMonitor -and
            $Protection.CanStartFirewallPeer() -and
            $FirewallMonitor.TryStartPeer($Seed,$Contract,$script:GuardVerifiedRuleMap))) {
            # Each private reader must refresh the policy, route and profiles
            # and prove its own filters. A queued peer gets no extra time.
            $lane = $segment = 1
            $Protection.BindFirewallTrace($lane)
            $pending = $null
            $readLocally = $true
            $Queued = [Diagnostics.Stopwatch]::GetTimestamp()
            # Same runspace only. The 250 ms, proxy, policy and route
            # constraints above apply just as on the next ordinary pass.
            $boundary = $after
            continue
        }
        $Protection.EnterFirewall('Tick')
        $elapsed = 1000.0 * ([Diagnostics.Stopwatch]::GetTimestamp() - $Queued) / $frequency
        # Match the original two alternating one-second ticks per group when
        # healthy. A slow independent reader never sleeps on its next turn.
        $rest = if ($lane) { [int][Math]::Max(0.0,2000.0 - $elapsed) }
                else { [int][Math]::Max(100.0,1000.0 - $elapsed) }
        if ($lane -and $rest -eq 0 -and $after) { $boundary = $after }
        while ($rest -gt 0 -and !$StopRequested.Invoke()) {
            $pause = [Math]::Min(100,$rest)
            [Threading.Thread]::Sleep($pause)
            $rest -= $pause
        }
        if ($StopRequested.Invoke()) { return }
        $Protection.EnterFirewall('QueueRead')
        $Queued = [Diagnostics.Stopwatch]::GetTimestamp()
        if ($lane) { continue }
        # A cold standby may have finished loading during the tick. Check
        # again before submitting another request. Once sent, a request
        # always reaches its consumption and rejection path.
        if ($partial -and $FirewallMonitor -and $script:GuardVerifiedRuleMap -and
            $script:GuardVerifiedRuleMap.Contract -ceq $Contract -and
            $FirewallMonitor.PSObject.Methods['TryStartAfterFirst'] -and
            $FirewallMonitor.TryStartAfterFirst($Seed,$Contract,$script:GuardVerifiedRuleMap)) {
            $lane = $segment = 1
            $Protection.BindFirewallTrace($lane)
            $pending = $boundary = $null
            $readLocally = $true
            continue
        }
        # Choose scope independently from the mechanism used to read it.
        if ($mapped) {
            # Stay serial during preparation, at capacity or with a short reserve.
            # Never wait for a duplicate rebuild or apply a peer's partial proof.
            # Each group retains its own start and its own unmodified limit.
            if (!$partial) { $segment = 1 }
            $readLocally = $true
            $pending = $null
            continue
        }
        $idleLeft = $Protection.FirewallRemainingMs()
        $hasMap = $segment -ne 0 -and $script:GuardVerifiedRuleMap -and
            $script:GuardVerifiedRuleMap.Contract -ceq $Contract
        $slowDirect = $sample.Source -ceq 'Direct' -and $segment -eq 0 -and $idleLeft -le 23000
        $readLocally = ($slowDirect -or $Protection.PreferLocalFirewallRead($segment)) -and
            $script:GuardFirewallReaderProcessId -le 0
        if ($readLocally) {
            # Never queue a full rebuild and wait for it before repeating it.
            # A fresh segment needs a verified map. Without it, start a single
            # complete local read immediately. Replan after preflight above.
            if (!$hasMap) { $segment = 0 }
            $pending = $null
            if (!$segment) { $Protection.RecordPreparedResult('Skipped', 0, 0, 0) }
            if ($script:RecordGuardRun) {
                [ClaudeGuardNative.GuardRunLog]::Write('FirewallPlan', "local group=$segment idleMs=$idleLeft mapped=$hasMap")
            }
        } else {
            $pending = Start-GuardCoverageRead $latest $after $StopRequested $segment -NeedMap:($segment -and !$hasMap)
        }
    }
}


function Get-GuardNativeFirewallVerification {
    if (-not (Test-GuardNativeAdministrator)) { throw 'Reading active firewall rules requires administrator approval.' }
    Assert-GuardNoDailyPolicy
    $state = Read-GuardNativeState -RequireAdministratorFile
    if (-not $state -or -not $state.OwnerSid) { throw 'The saved firewall policy does not identify its Windows user.' }
    $context = Get-GuardNativeContext ([string]$state.VpnGuid) -CoverageOnly
    $membership = Assert-GuardNativeCoverage $state $context -Direct -IncludeEvidence
    $answer = New-GuardResult 'Windows verified the effective blocks.'
    $answer.Firewall = 'Effective blocks verified'
    $answer.FirewallProof = Get-GuardFirewallProof $state $context $membership
    $answer
}

function Read-GuardCensusPolicy($Expected, [string]$ExpectedRules) {
    Assert-GuardNoDailyPolicy
    $observed = Read-GuardNativeState
    if (!$observed -or $observed.OwnerSid -cne $Expected.OwnerSid -or
        [guid]$observed.VpnGuid -ne [guid]$Expected.VpnGuid -or
        (@($observed.Rules) -join '|') -cne $ExpectedRules) {
        throw 'The saved protection policy changed during the process check.'
    }
    $observed
}

function Get-GuardNativeClientProcesses($Inventory, [switch]$DetectNewWorkers, $SessionProof,
        $ProcessReader, [long]$ProcessRound, [switch]$ProcessRefresh, [switch]$ProcessStarted) {
    try {
        if ($ProcessReader) {
            $running = @(Get-GuardRunningProcesses $Inventory -DetectNewWorkers:$DetectNewWorkers -SessionProof $SessionProof -ProcessReader $ProcessReader -ProcessRound $ProcessRound -ProcessRefresh:$ProcessRefresh -ProcessStarted:$ProcessStarted)
        } else {
            $running = @(Get-GuardRunningProcesses $Inventory -DetectNewWorkers:$DetectNewWorkers -SessionProof $SessionProof)
        }
    }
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
    $region = Get-GuardStartupRegion
    $answer.RegionalStatus = $region.Status
    $answer.RegionalMessage = $region.Message
    $answer.WindowsDisplayLanguage = $region.WindowsDisplayLanguage
    $answer.WindowsUiResourceLanguage = $region.WindowsUiResourceLanguage
    $answer.WindowsHomeLocation = $region.WindowsHomeLocation
    $answer.RefreshTaskState = Get-GuardRefreshTaskState
    $answer.DesktopAutoStart = Test-GuardDesktopAutoStart
    $answer.DesktopAutoStartChecked = $true
    try {
        $state = Read-GuardNativeState
        Assert-GuardNoDailyPolicy
        $inventory = Get-GuardInventory
        $runningClients = @(Get-GuardNativeClientProcesses $inventory)
        $answer.RunningClaudeCount = $runningClients.Count
        if ($runningClients.Count -and ('ClaudeGuardNative.ParallelRun' -as [type])) {
            $owner = [ClaudeGuardNative.ParallelRun]::ObserveSessionsForUi([int[]]$runningClients.Id, [long[]]$runningClients.Created)
            $answer.VerifiedStudioOnly = $owner -ceq 'Studio'
            $answer.VerifiedDesktopSession = $owner -ceq 'Desktop'
        }
        $context = Get-GuardNativeContext '' $answer -Cli:$Cli -Overview:$Overview -CachedInventory $inventory -CoverageOnly:($runningClients.Count -gt 0 -and -not $answer.VerifiedStudioOnly)
        if ($runningClients.Count) {
            $answer.Claude = 'Already running'
        }
        $answer.CanConfigure = $runningClients.Count -eq 0
        if (-not $state) {
            $answer.Firewall = 'Setup required'
            $answer.FirewallSetupReason = 'FirstSetup'
            $answer.Message = 'Set up the scoped Windows Firewall rules to enable guarded launch.'
            return $answer
        }
        if ([guid]$state.VpnGuid -ne [guid]$context.Vpn.InterfaceGuid) {
            $answer.Firewall = 'Setup required'
            # Presentation only. Never infer adapter identity from its display name.
            $answer.FirewallSetupReason = 'AdapterChanged'
            $answer.Message = 'The VPN changed. Confirm firewall setup for the new route before launching.'
            return $answer
        }
        try {
            Assert-GuardLiveCoverage $state $context
        } catch {
            $answer.CanRepair = [bool]$state.OwnerSid -and -not $_.Exception.Data['FirewallRepairUnavailable']
            if ($answer.CanRepair) { $answer.Firewall = 'Repair required' }
            throw
        }
        $answer.FirewallReaderProcessId = $script:GuardFirewallReaderProcessId
        $answer.Firewall = 'Effective blocks verified'
        if ($runningClients.Count -and -not $answer.VerifiedStudioOnly -and -not $answer.VerifiedDesktopSession) {
            $answer.Message = 'Claude is running. This status check does not establish active session monitoring.'
            return $answer
        }

        if ($region.Status -ne 'Allowed' -and -not $answer.VerifiedDesktopSession) {
            $answer.Message = $region.Message
            return $answer
        }
        $exitResult = $null
        $exitPolicy = Get-GuardExitPolicy
        if (-not $exitPolicy) {
            $answer.ExitStatus = 'Not configured'
        } elseif ($exitPolicy.Enabled) {
            $localIpv4 = Get-GuardAdapterIpv4 $context.Vpn
            $exitResult = Invoke-GuardExitCheck $exitPolicy $true $localIpv4 ([string]$context.Vpn.InterfaceGuid)
            if (-not $exitResult) {
                throw (New-GuardExitFailure 'The configured exit policy could not be verified.' 'Configuration')
            }
            $answer.ExitFailureStage = [string]$exitResult.FailureStage
            $answer.ExitProbeAttempts = [int]$exitResult.Attempts
            $answer.ExitAttemptHistory = [string]$exitResult.AttemptHistory
            $answer.ExitAttemptTiming = [string]$exitResult.AttemptTiming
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

        $zone = Get-GuardStartupTimeZone $exitResult -ExitVerificationDisabled:($answer.ExitStatus -eq 'Disabled') -ExitPolicyMissing:(-not $exitPolicy)
        $answer.TimeZoneStatus = $zone.TimeZoneStatus
        $answer.WindowsTimeZone = $zone.WindowsTimeZone
        $answer.ExitTimeZone = $zone.ExitTimeZone
        if ($zone.TimeZoneStatus -ne 'Matched') {
            $answer.Message = $zone.Message
            return $answer
        }

        if ($answer.VerifiedDesktopSession) {
            $desktopPaths = [string[]]@($inventory.DesktopProcessPaths | Where-Object {
                $_ -and $answer.DesktopReady -and $context.SelectedDesktop.VerifiedPaths -icontains $_
            })
            $answer | Add-Member -NotePropertyName DesktopWindowPaths -NotePropertyValue $desktopPaths
        }
        $answer.Ready = -not $answer.VerifiedDesktopSession -or ($Cli -and $answer.CliReady -and $region.Status -eq 'Allowed')
        $answer.Message = if ($answer.VerifiedDesktopSession) {
            'The running Claude processes belong to an existing guarded session. This window verified the current route and firewall.'
        } elseif ($answer.ExitStatus -eq 'Verified') {
            'The verified local route, firewall rules, and public IPv4 exit are ready for a guarded launch.'
        } else {
            'The verified local route and rules are ready for a guarded launch.'
        }
    } catch {
        Set-GuardFailureDetails $answer $_.Exception
        if ($answer.Firewall -eq 'Not checked') { $answer.Firewall = 'Unverified' }
        $answer.Message = $_.Exception.Message
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::ScriptError('Get-GuardNativeStatus', $_) }
    }
    $answer
}

function Assert-GuardWritableState {
    if (!$script:ProgramDataRoot -or $script:GuardFolder -cne (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ClaudeGuardNative')) {
        throw 'The Windows firewall store location is invalid.'
    }
}

function Save-GuardNativeState($State) {
    Assert-GuardWritableState
    Assert-GuardNativeFolder
    Initialize-GuardAdministratorDirectory $script:GuardFolder
    if ('ClaudeGuardNative.GuardStateFile' -as [type]) {
        [ClaudeGuardNative.GuardStateFile]::Save(($State | ConvertTo-Json -Depth 5 -Compress))
        return
    }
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

function Enter-GuardNativeMutex([string]$Name, [int]$WaitMilliseconds=0) {
    try { [ClaudeGuardNative.GuardMutex]::TryEnter($Name, $WaitMilliseconds) }
    catch {
        $_.Exception.Data['GuardReason']='capacity'
        throw
    }
}

function Get-GuardFirewallRulePrograms($Rules) {
    $Rules | Get-NetFirewallApplicationFilter -ErrorAction Stop |
        ForEach-Object Program | Where-Object { $_ -match '^[a-z]:\\[^*?]+\.exe$' }
}

function Get-GuardInventoryWithRulePrograms($Inventory, $Rules) {
    if (!$Rules.Count) { return $Inventory }
    # Use previously recorded program paths to check if old rules can be removed.
    $programs = @(Get-GuardFirewallRulePrograms $Rules)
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

function Set-GuardNativeProtection([switch]$Refresh, [switch]$Repair, [switch]$Background) {
    Assert-GuardWritableState
    $keepVpn = $Refresh -or $Repair
    $writer = Enter-GuardNativeMutex $script:GuardFirewallMutexName
    if (!$writer -and $Refresh -and $Background) {
        $busy = New-GuardResult 'Guard is busy. Background maintenance will retry on its next scheduled run.'
        $busy.GuardReason = 'maintenance-deferred'
        return $busy
    }
    if (-not $writer) { throw 'Another firewall setup is in progress.' }
    $session = $null
    try {
        $session = Enter-GuardAllSlots
        # A session can have opened while the elevated runspace was loading.
        # Recheck under the writer lock. A deferral never supplies a coverage proof.
        if ($Refresh -and $Background -and !$session) {
            $deferred = New-GuardResult 'Guard is busy. Background maintenance will retry on its next scheduled run.'
            $deferred.GuardReason = 'maintenance-deferred'
            return $deferred
        }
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
        $previousRules = @(Get-GuardRules)
        $recordedPrograms = if ($keepVpn) {
            # Preserve policies for installed executables a S4U process may not discover
            # on its PATH. Rule names come from the saved policy and the local firewall.
            $retainedRules = @($previousRules | Where-Object Name -CIn $previous.Rules)
            if ($retainedRules.Count) { Get-GuardFirewallRulePrograms $retainedRules | Sort-Object -Unique }
        }
        $contextOptions = @{
            Setup = $true
            CoverageOnly = [bool]$keepVpn
            AllowVpnDown = [bool]$Refresh
            RecordedPrograms = $recordedPrograms
        }
        $context = Get-GuardNativeContext $pin @contextOptions
        $canKeepStateFile = -not $Repair -or -not ('ClaudeGuardNative.GuardStateFile' -as [type]) -or
            (Test-GuardAdministratorStateFile $script:GuardState)
        if ($keepVpn -and $canKeepStateFile -and @($previous.Rules).Count -eq @($context.Rules).Count) {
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
            $current = Get-GuardNativeContext ([string]$context.Vpn.InterfaceGuid) @contextOptions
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
        $current = Get-GuardNativeContext ([string]$state.VpnGuid) @contextOptions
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
                Exit-GuardAllSlots $session
            }
        } finally {
            $writer.ReleaseMutex()
            $writer.Dispose()
        }
    }
}

function Remove-GuardNativeProtection {
    Assert-GuardWritableState
    $session = Enter-GuardAllSlots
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
        Exit-GuardAllSlots $session
    }
}

# Caller holds the writer gate. Active conversation jobs permit additive refresh only.
function Enter-GuardAllSlots {
    if ([ClaudeGuardNative.GuardMutex]::HasConversationGroup($script:GuardSessionMutexName + '-Studio')) { return }
    $legacy = Enter-GuardNativeMutex $script:GuardSessionMutexName
    if (-not $legacy) { return }
    try {
        $studio = Enter-GuardNativeMutex ($script:GuardSessionMutexName + '-Studio')
        if ($studio) { return [pscustomobject]@{ Legacy=$legacy; Studio=$studio } }
    } catch { $legacy.ReleaseMutex(); $legacy.Dispose(); throw }
    $legacy.ReleaseMutex(); $legacy.Dispose()
}
function Exit-GuardAllSlots($Slots) {
    try {$Slots.Studio.ReleaseMutex(); $Slots.Studio.Dispose()}
    finally {$Slots.Legacy.ReleaseMutex(); $Slots.Legacy.Dispose()}
}
function Get-GuardAdmissionFingerprint($State,$Policy,[string]$Zone) {
    $contract=@([string]$State.OwnerSid,([guid]$State.VpnGuid).ToString('D'),$Zone,(ConvertTo-Json -InputObject $Policy -Compress))
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($contract -join [char]10))))).Replace('-','')}
    finally{$sha.Dispose()}
}
function New-ParallelOwnershipError([string]$Message) {
    $e=New-GuardProcessIdentityFailure $Message
    $e.Data['GuardReason']='ownership'; return $e
}
function Get-GuardOwnedObservation($Rows, [switch]$BeforeStart) {
    $rowsArray = @($Rows)
    [bool[]]$peerOwnership = $null
    if ($ParallelOwner -and $rowsArray.Length -gt 0 -and $ParallelOwner.PSObject.Methods['PeersOwn']) {
        try {
            $peerOwnership = $ParallelOwner.PeersOwn([int[]]$rowsArray.Id, [long[]]$rowsArray.Created)
            if ($peerOwnership.Length -ne $rowsArray.Length) { throw 'Incomplete Guard peer observation.' }
        } catch {
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::ScriptError('PeersOwn', $_) }
            # One job may finish mid-snapshot. Retry individual identities below, where
            # a verified exit is distinguished from a still-live process with no owner.
            $peerOwnership = $null
        }
    }
    $index = -1
    foreach($r in $rowsArray) {
        $index++
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Observed('Get-GuardOwnedObservation', [int]$r.Id, [int]$r.ParentId, [long]$r.Created, [int]$r.SessionId, [string]$r.Path) }
        if(-not $ParallelOwner) { $r; continue }
        try {
            if($r.Id -le 0 -or $r.Created -le 0){throw 'Process identity is incomplete.'}
            if(-not (Test-GuardSessionProcessRunning $r)){continue}
            if(-not $BeforeStart -and $ParallelOwner.Mine($r.Id,$r.Created)) {$r;continue}
            if ($null -ne $peerOwnership) {
                if ($peerOwnership[$index]) { continue }
            } elseif ($ParallelOwner.HasPeer -and $ParallelOwner.PeerOwns($r.Id,$r.Created)) { continue }
            # Completed rows are not live unknown processes; an access error is not proof of exit.
            if(-not (Test-GuardSessionProcessRunning $r)){continue}
            if($BeforeStart){$r;continue}
            throw 'A live Claude process does not belong to any verified Guard job.'
        } catch {
            $problem=$_.Exception.Message
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::ScriptError('Get-GuardOwnedObservation', $_) }
            # Peer may complete between our WMI snapshot and its authenticated reply.
            # Only a second check of the *same* PID + birth may turn an RPC error into "gone".
            if($r.Id -gt 0 -and $r.Created -gt 0){
                try {$live=Test-GuardSessionProcessRunning $r} catch {throw (New-ParallelOwnershipError "Cannot recheck process after ownership query: $problem")}
                if(-not $live){continue}
            }
            throw (New-ParallelOwnershipError $problem)
        }
    }
}
function Confirm-GuardSessionExit($Policy, [string]$LocalIpv4, [string]$ExpectedVpnGuid) {
    if (-not $Policy -or -not $Policy.Enabled) { return $null }
    $probe = Invoke-GuardExitCheck $Policy $true $LocalIpv4 $ExpectedVpnGuid
    if (-not $probe) { throw (New-GuardExitFailure 'The configured exit policy could not be verified.' 'Configuration') }
    if (-not $probe.PolicyAllowed) {
        $failure = New-GuardExitFailure ([string]$probe.Message) ([string]$probe.FailureStage) ([int]$probe.Attempts) `
            -Mismatch:([bool]$probe.Ok) -AttemptHistory ([string]$probe.AttemptHistory) -AttemptTiming ([string]$probe.AttemptTiming)
        $failure.Data['ExitCheckedUtc'] = [string]$probe.CheckedUtc
        throw $failure
    }
    $probe
}

function Get-GuardAdmissionRemainingMilliseconds([long]$LocalStarted) {
    $elapsed = [Diagnostics.Stopwatch]::GetTimestamp() - $LocalStarted
    [int][Math]::Max(0, [Math]::Floor(6500 - 1000.0 * $elapsed / [Diagnostics.Stopwatch]::Frequency))
}

function Start-GuardAdmissionExitRefresh($Policy, [string]$LocalIpv4, $Vpn, [long]$LocalStarted) {
    $remaining = Get-GuardAdmissionRemainingMilliseconds $LocalStarted
    if ($remaining -le 0) {
        throw (New-GuardExitFailure 'Local admission verification is too old to safely resume the client. Check again.' 'Deadline' 0)
    }
    $cancel = [Threading.CancellationTokenSource]::new()
    try {
        $cancel.CancelAfter($remaining)
        $startedAt = [Diagnostics.Stopwatch]::GetTimestamp()
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Admission.Exit.Start', "local=$LocalStarted scheduled=$startedAt remainingMs=$remaining") }
        $task = [ClaudeGuardNative.ExitProbe]::CheckMonitorAsync($Policy, $LocalIpv4, [int]$Vpn.ifIndex,
            [string]$Vpn.InterfaceGuid, $cancel.Token)
        [pscustomobject]@{ Task = $task; Cancel = $cancel; StartedAt = $startedAt }
    } catch {
        $cancel.Dispose()
        throw
    }
}

function Complete-GuardAdmissionExitRefresh($Refresh, $Initial, [long]$LocalStarted, [Func[bool]]$StopRequested) {
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Admission.Exit.Join', "local=$LocalStarted scheduled=$($Refresh.StartedAt) state=$($Refresh.Task.Status)") }
    while (-not $Refresh.Task.IsCompleted) {
        Assert-GuardStudioRunActive $StopRequested
        $remaining = Get-GuardAdmissionRemainingMilliseconds $LocalStarted
        if ($remaining -le 0) {
            throw (New-GuardExitFailure 'The final exit request did not finish before its deadline.' 'Deadline' 0)
        }
        try { $null = $Refresh.Task.Wait([Math]::Min(100, $remaining)) } catch { }
    }
    Assert-GuardStudioRunActive $StopRequested
    # A completed task has a real outcome, even if the local work missed its deadline.
    try { $fresh = $Refresh.Task.GetAwaiter().GetResult() }
    catch { throw (New-GuardExitFailure 'The final exit request did not complete.' 'Deadline' 0) }
    if (-not $fresh) { throw (New-GuardExitFailure 'The fresh exit check did not return a result.' 'Trace' 0) }
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Admission.Exit.Result', "local=$LocalStarted started=$($fresh.AttemptStartedTicks) ended=$($fresh.AttemptFinishedTicks) attempts=$($fresh.Attempts) ok=$($fresh.Ok) allowed=$($fresh.PolicyAllowed)") }
    if (-not $fresh.Ok -or -not $fresh.PolicyAllowed) {
        $failure = New-GuardExitFailure ([string]$fresh.Message) ([string]$fresh.FailureStage) ([int]$fresh.Attempts) `
            -Mismatch:([bool]$fresh.Ok) -AttemptHistory ([string]$fresh.AttemptHistory) -AttemptTiming ([string]$fresh.AttemptTiming)
        $failure.Data['ExitCheckedUtc'] = [string]$fresh.CheckedUtc
        throw $failure
    }
    if ($fresh.Ip -cne $Initial.Ip -or $fresh.Country -ine $Initial.Country) {
        throw (New-GuardExitFailure 'The exit changed during admission.' 'Policy' ([int]$fresh.Attempts) -Mismatch)
    }
    $now = [Diagnostics.Stopwatch]::GetTimestamp()
    if ($LocalStarted -le 0 -or $Refresh.StartedAt -lt $LocalStarted -or
        $fresh.AttemptStartedTicks -lt $Refresh.StartedAt -or $fresh.AttemptStartedTicks -gt $now -or
        $fresh.AttemptFinishedTicks -lt $fresh.AttemptStartedTicks -or $fresh.AttemptFinishedTicks -gt $now) {
        throw (New-GuardExitFailure 'The exit proof has invalid timestamps.' 'Deadline' ([int]$fresh.Attempts))
    }
    if ((Get-GuardAdmissionRemainingMilliseconds $LocalStarted) -le 0 -or
        (Get-GuardAdmissionRemainingMilliseconds $fresh.AttemptStartedTicks) -le 0) {
        $failure = [InvalidOperationException]::new('Final local verification took too long. The verified exit cannot be reused.')
        $failure.Data['GuardReason'] = 'admission-local-expired'
        $failure.Data['StartupStage'] = 'Local'
        $failure.Data['ExitStatus'] = 'Verified'
        $failure.Data['ExitProbeAttempts'] = [int]$fresh.Attempts
        $failure.Data['ExitAttemptHistory'] = [string]$fresh.AttemptHistory
        $failure.Data['ExitAttemptTiming'] = [string]$fresh.AttemptTiming
        $failure.Data['ExitCheckedUtc'] = [string]$fresh.CheckedUtc
        throw $failure
    }
    $fresh
}

function Stop-GuardAdmissionExitRefresh($Refresh) {
    if (-not $Refresh) { return }
    try {
        if (-not $Refresh.Task.IsCompleted) {
            try { $Refresh.Cancel.Cancel() } catch [AggregateException] { }
        }
        # Cancellation closes the socket and prevents further attempts. A Windows
        # resolver or certificate provider may still finish asynchronously.
        try { $null = $Refresh.Task.Wait(250) } catch { }
    } finally { $Refresh.Cancel.Dispose() }
}

function Assert-GuardAdmissionProofFresh($Probe, [long]$LocalStarted) {
    $now = [Diagnostics.Stopwatch]::GetTimestamp()
    if ($Probe.AttemptStartedTicks -le 0 -or $Probe.AttemptStartedTicks -gt $now -or $LocalStarted -gt $now -or
        (Get-GuardAdmissionRemainingMilliseconds $LocalStarted) -le 0 -or
        (Get-GuardAdmissionRemainingMilliseconds $Probe.AttemptStartedTicks) -le 0) {
        throw (New-GuardExitFailure 'Prelaunch verification is too old to safely resume the client. Check again.' 'Deadline' ([int]$Probe.Attempts))
    }
}

function New-GuardProcessIdentityFailure([string]$Message) {
    $failure = [InvalidOperationException]::new($Message)
    $failure.Data['ProcessIdentityFailure'] = $true
    $failure
}

function Open-GuardSessionProcess($Client, [string]$OwnerSid, $SessionProof, [bool]$SnapshotChild=$false) {
    if ($Client.Id -le 0 -or $Client.Created -le 0) {
        throw (New-GuardProcessIdentityFailure 'Windows did not provide an exact identity for the Claude process.')
    }
    Initialize-GuardApplicationInterop
    try {
        if ($SessionProof) {
            $stamp = if ($script:GuardSignatureCache) { $script:GuardSignatureCache[$Client.Path] }
            $revision = if ($stamp -and $stamp.Valid) { [string]$stamp.Revision }
            return [ClaudeGuardNative.ApplicationInterop]::OpenVerifiedSessionProcess(
                $Client.Id, $Client.Created, $Client.SessionId, $Client.Path, $OwnerSid,
                $SessionProof, [int]$Client.ParentId, $SnapshotChild, [string]$revision)
        }
        [ClaudeGuardNative.ApplicationInterop]::OpenVerifiedSessionProcess(
            $Client.Id, $Client.Created, $Client.SessionId, $Client.Path, $OwnerSid)
    } catch {
        $_.Exception.Data['ProcessIdentityFailure'] = $true
        throw
    }
}

function Confirm-GuardSessionRoot($Client, [string]$OwnerSid, $SessionProof, [bool]$SnapshotChild=$false) {
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Confirm-GuardSessionRoot', "pid=$($Client.Id)") }
    $handle = Open-GuardSessionProcess $Client $OwnerSid $SessionProof $SnapshotChild
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Open-GuardSessionProcess', "handle=$([bool]$handle)") }
    if (!$handle) { return $false }
    $handle.Dispose()
    $true
}

function Update-GuardSessionScope($Scope, $Running, $Inventory, [string]$OwnerSid, $LaunchedIdentity, [switch]$Attach, $SessionProof) {
    $present = @{}
    $admitted = [Collections.Generic.List[object]]::new()
    $trustedRoots = @($Inventory.DesktopProcessPaths) + @($Inventory.CliProcessPaths) + @($Inventory.DesktopCodePaths)
    $addedRoot = $false
    # Sort-Object on Windows PowerShell can reorder equal creation times.
    # Within a tied group only, visit a listed parent before its children.
    # Ordering grants no trust. Only the checks below can add to $present.
    $ordered = @($Running | Sort-Object Created)
    for ($first = 0; $first -lt $ordered.Length; $first = $end) {
        $end = $first + 1
        while ($end -lt $ordered.Length -and $ordered[$end].Created -eq $ordered[$first].Created) { $end++ }
        if ($end -eq $first + 1) { continue }
        $members = @{}
        $children = @{}
        $queue = [Collections.Generic.Queue[object]]::new()
        for ($i = $first; $i -lt $end; $i++) {
            $member = $ordered[$i]
            if (!$member.Id -or $members.ContainsKey($member.Id)) {
                throw (New-GuardProcessIdentityFailure 'Windows did not provide distinct process identities.')
            }
            $members[$member.Id] = $member
        }
        for ($i = $first; $i -lt $end; $i++) {
            $member = $ordered[$i]
            if (!$member.ParentId -or !$members.ContainsKey($member.ParentId)) {
                $queue.Enqueue($member)
                continue
            }
            if (!$children.ContainsKey($member.ParentId)) {
                $children[$member.ParentId] = [Collections.Generic.List[object]]::new()
            }
            $children[$member.ParentId].Add($member)
        }
        $writeIndex = $first
        while ($queue.Count) {
            $member = $queue.Dequeue()
            $ordered[$writeIndex] = $member
            $writeIndex++
            foreach ($child in $children[$member.Id]) { $queue.Enqueue($child) }
        }
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Scope.Order', "created=$($ordered[$first].Created) members=$($end-$first) ordered=$($writeIndex-$first)") }
        if ($writeIndex -ne $end) {
            throw (New-GuardProcessIdentityFailure 'Windows reported a cycle among processes with the same creation time.')
        }
    }
    foreach ($client in $ordered) {
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Observed('Update-GuardSessionScope', [int]$client.Id, [int]$client.ParentId, [long]$client.Created, [int]$client.SessionId, [string]$client.Path) }
        if ($client.Id -le 0 -or $client.Created -le 0) {
            throw (New-GuardProcessIdentityFailure 'Windows could not identify the running Claude process.')
        }
        if (-not $client.SessionId -or -not $client.Path) {
            if (-not (Test-GuardSessionProcessRunning $client)) { continue }
            throw (New-GuardProcessIdentityFailure 'Windows could not identify the running Claude process.')
        }
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Scope.Inventory', "pid=$($client.Id) covered=$($Inventory.Programs -icontains $client.Path)") }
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
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Update-GuardSessionScope', "known=$knownIdentity launched=$launched") }
        if (-not $knownIdentity -and -not $launched) {
            $parent = $present[$client.ParentId]
            $independent = -not $parent -or $client.Created + 9 -lt $parent.Created -or
                $client.SessionId -ne $parent.SessionId -or -not (Test-GuardSessionProcessRunning $parent)
                if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Update-GuardSessionScope', "pid=$($client.Id) parentPresent=$([bool]$parent) independent=$independent attach=$([bool]$Attach) trustedRoot=$($trustedRoots -icontains $client.Path)") }
            if ($independent -and (-not $Attach -or $trustedRoots -inotcontains $client.Path -or
                    -not (Test-GuardAnthropicSignature $client.Path))) {
                if (-not (Test-GuardSessionProcessRunning $client)) { continue }
                throw (New-GuardProcessIdentityFailure 'A running Claude process could not be tied to a verified Desktop or native CLI process.')
            }
            if ($Adopt -and $Protection) {
                $verifiedHandle = Open-GuardSessionProcess $client $OwnerSid
                if (-not $verifiedHandle) { continue }
                $Protection.TrackAdopted($verifiedHandle)
            } else {
                # A child cannot borrow the parent's image. Require a current OS
                # path from this row, the same signed program and a live parent.
                $snapshotChild = $SessionProof -and !$independent -and
                    $client.PSObject.Properties['FromProcessTable'] -and $client.FromProcessTable -and
                    $client.Path -ieq $parent.Path -and $trustedRoots -icontains $client.Path -and
                    (Test-GuardAnthropicSignature $client.Path)
                if (-not (Confirm-GuardSessionRoot $client $OwnerSid $SessionProof $snapshotChild)) { continue }
            }
            $addedRoot = $addedRoot -or $independent
        }
        # Retain each verified entry for shutdown if a later candidate fails admission.
        $Scope[$client.Id] = $client
        $present[$client.Id] = $client
        $admitted.Add($client)
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Update-GuardSessionScope', "admitted=$($client.Id)") }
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

function Publish-GuardMonitoring($Context, $Running, $Probe, [bool]$Adopted, [bool]$RetryingExit = $false) {
    if (-not $OnMonitoringStarted) { return }
    $answer = New-GuardResult 'Session monitoring is active.'
    if ($Adopted) {
        $answer.RefreshTaskState = $adoptionResult.RefreshTaskState
        $answer.DesktopAutoStart = $adoptionResult.DesktopAutoStart
        $answer.DesktopAutoStartChecked = $adoptionResult.DesktopAutoStartChecked
    }
    $answer.SessionMonitored = $true
    $answer.AdoptedSession = $Adopted
    if ($desktopJob -and $ParallelOwner) {
        $answer.VerifiedDesktopSession = $true
        $answer.DesktopReady = $true
        try { $null = Get-GuardNativeCli $Context.Inventory; $answer.CliReady = $true } catch { $answer.CliReady = $false }
        $answer.CliDiscovery = [string]$Context.Inventory.CliDiscovery
        $zone = Get-GuardStartupTimeZone $Probe
        $answer.TimeZoneStatus = $zone.TimeZoneStatus
        $answer.WindowsTimeZone = $zone.WindowsTimeZone
        $answer.ExitTimeZone = $zone.ExitTimeZone
        $answer.RegionalStatus = $launchRegion.Status
        $answer.RegionalMessage = $launchRegion.Message
        $answer.WindowsDisplayLanguage = $launchRegion.WindowsDisplayLanguage
        $answer.WindowsUiResourceLanguage = $launchRegion.WindowsUiResourceLanguage
        $answer.WindowsHomeLocation = $launchRegion.WindowsHomeLocation
    }
    $answer.RunningClaudeCount = @($Running).Count
    $answer.Route = 'VPN route verified'
    $answer.Firewall = 'Effective blocks verified'
    $answer.Claude = 'Already running'
    $answer.VpnName = [string]$Context.Vpn.Name
    $answer.BlockedAdapterCount = @($Context.Adapters | Where-Object { $_.Ipv4Present -ne $false }).Count
    $answer.ProtectedTargetCount = @($Context.Inventory.Programs).Count + @($Context.Inventory.Packages).Count
    $answer.ExitStatus = if ($RetryingExit) { 'Retrying' } elseif ($Probe) { 'Verified' } else { 'Disabled' }
    if ($Probe) {
        $answer.ExitProbeAttempts = [int]$Probe.Attempts
        $answer.ExitAttemptHistory = [string]$Probe.AttemptHistory
        $answer.ExitAttemptTiming = [string]$Probe.AttemptTiming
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

# AUMID activation can reuse an existing process or let children run before job enrollment.
# No COM fallback: only a root created suspended in our own job may be resumed.
function Assert-GuardSuspendedDesktopRegistration($DesktopJob, $Target, $Identity) {
    if (-not $Identity -or -not $DesktopJob.ContainsObserved($Identity.Id,$Identity.Created)) {
        throw (New-ParallelOwnershipError 'Windows did not pin the newly created Desktop identity inside its job.')
    }
    if ($Target.AppId -and (-not $Target.PackageFullName -or
            -not [ClaudeGuardNative.ParallelRun]::MatchesPackagedProcess($DesktopJob.Root,[string]$Target.AppId,[string]$Target.PackageFullName))) {
        throw 'This packaged Claude Desktop cannot be started with a verified Windows package identity in a private job. It was not resumed; COM activation is intentionally unavailable.'
    }
}

# The two prepared reads are independent. A full fallback or an unverified
# worker never gets the staged path. Keep the original timestamps for handoff.
function New-GuardStartupPair($First, [long]$A, [long]$ADone, $Second, [long]$B, [long]$BDone) {
    if (!$First -or !$Second -or $First.Segment -ne 1 -or $Second.Segment -ne 2 -or
        $First.Outcome -cne 'Verified' -or $Second.Outcome -cne 'Verified') { return $null }
    if ($script:RecordGuardRun) {
        [ClaudeGuardNative.GuardRunLog]::Write('Admission.Prepared', "first=$A firstDone=$ADone second=$B secondDone=$BDone")
    }
    @{ First=$First; A=$A; ADone=$ADone; Second=$Second; B=$B; BDone=$BDone }
}

# A completed, successful check can be too old to hand off. Permit one
# new pass before creating a job. Never catch or retry a policy rejection,
# changed scope, process conflict, cancellation or active-session fault.
function Test-GuardPreparationAge($Pair, [long]$Now) {
    if (!$Pair) { return $false }
    $hz = [Diagnostics.Stopwatch]::Frequency
    $Pair.A -gt 0 -and $Pair.A -le $Pair.ADone -and $Pair.ADone -le $Pair.B -and
        $Pair.B -le $Pair.BDone -and $Pair.BDone -le $Now -and
        $Pair.ADone - $Pair.A -lt 13 * $hz -and $Pair.BDone - $Pair.B -lt 13 * $hz -and
        $Now - $Pair.A -lt 25 * $hz -and $Now - $Pair.B -lt 18 * $hz
}

function Complete-GuardAdmissionGroup($State, $Context, [Func[bool]]$StopRequested, [ref]$Handle, [ref]$Start, [int]$Group) {
    if ($Group -notin 1,2) { throw 'Invalid admission group.' }
    for ($attempt=1; $attempt -le 2; $attempt++) {
        Assert-GuardStudioRunActive $StopRequested
        $current = $Handle.Value
        if (!$current -or $current.Segment -ne $Group) { throw 'Missing or mismatched startup request.' }
        try {
            Assert-GuardLiveCoverage $State $Context $StopRequested $current -AdmissionGroup
            return
        } catch {
            if ($attempt -ne 1 -or $_.Exception.Data['GuardPendingGroup'] -ne $Group -or
                !$current.CanRetryAdmission($StopRequested)) { throw }
            Assert-GuardStudioRunActive $StopRequested
            if ($script:RecordGuardRun) {
                [ClaudeGuardNative.GuardRunLog]::Write('Admission.Retry', "group=$Group reason=$($current.Outcome) ageMs=$($current.ElapsedMs)")
            }
            $Start.Value = [Diagnostics.Stopwatch]::GetTimestamp()
            $Handle.Value = Start-GuardCoverageRead $State $Context $StopRequested $Group -NeedMap
        }
    }
    throw 'Incomplete admission segment.'
}

function Read-GuardFreshStartupPair($State, $Context, $Policy, [string]$LocalIp, [bool]$Cli,
        [string]$ExpectedContract, [Func[bool]]$StopRequested) {
    Assert-GuardStudioRunActive $StopRequested
    Assert-GuardFinalBinding $State $Context $Policy $LocalIp
    if (@(Get-GuardOwnedObservation @(Get-GuardNativeClientProcesses $Context.Inventory -DetectNewWorkers) -BeforeStart).Count) {
        throw (New-ParallelOwnershipError 'A client appeared during the startup checks.')
    }
    $a = [Diagnostics.Stopwatch]::GetTimestamp()
    $one = Start-GuardCoverageRead $State $Context $StopRequested 1 -NeedMap
    Complete-GuardAdmissionGroup $State $Context $StopRequested ([ref]$one) ([ref]$a) 1
    $aDone = [Diagnostics.Stopwatch]::GetTimestamp()
    $a = Get-GuardAdmissionReadStart $one $a
    Assert-GuardStudioRunActive $StopRequested
    $scan = [Diagnostics.Stopwatch]::GetTimestamp()
    $two = Start-GuardCoverageRead $State $Context $StopRequested 2 -NeedMap
    $fresh = Get-GuardNativeContext ([string]$State.VpnGuid) -Cli:$Cli
    $done = [Diagnostics.Stopwatch]::GetTimestamp()
    if ((Get-GuardNativeFingerprint $fresh -ForSession) -cne (Get-GuardNativeFingerprint $Context -ForSession) -or
        (Get-GuardMonitorContract $State $fresh) -cne $ExpectedContract -or
        (Get-GuardLiveAdapterIpv4 $fresh.Vpn) -cne $LocalIp) {
        throw 'The application or network scope changed during startup.'
    }
    $secondAt = $scan
    Complete-GuardAdmissionGroup $State $fresh $StopRequested ([ref]$two) ([ref]$secondAt) 2
    $bDone = [Diagnostics.Stopwatch]::GetTimestamp()
    $b = Get-GuardAdmissionReadStart $two $secondAt
    $pair = New-GuardStartupPair $one $a $aDone $two $b $bDone
    if (!(Test-GuardPreparationAge $pair ([Diagnostics.Stopwatch]::GetTimestamp()))) {
        $failure = [InvalidOperationException]::new('New firewall checks are not fresh enough to start the client.')
        $failure.Data['GuardReason'] = 'admission-firewall-expired'
        $failure.Data['StartupStage'] = 'FirewallAge'
        throw $failure
    }
    @{ Pair=$pair; Context=$fresh; Scan=$scan; ContextDone=$done }
}

function Set-GuardStartupFirewall($Monitor, $Pair, [long]$First, [long]$Second, [long]$Local) {
    try {
        if ($Pair) {
            $Monitor.ArmVerifiedStartup($Pair.First,$Pair.A,$Pair.ADone,$Pair.Second,$Pair.B,$Pair.BDone,$Local)
        } else { $Monitor.ArmFirewallSegments($First,$Second) }
    } catch {
        $_.Exception.Data['GuardReason'] = 'admission-firewall-expired'
        $_.Exception.Data['StartupStage'] = 'FirewallAge'
        throw
    }
}

# Perform a new local observation alongside the final interface-bound probe.
# This is a fresh route calculation, proxy check and live address selection.
# The original inventory and both timed firewall reads remain independently
# bounded. No timestamp is assigned to an old observation.
function Assert-GuardFinalBinding($State, $Context, $Policy, [string]$LocalIp) {
    Assert-GuardNoDailyPolicy
    Assert-GuardNoProxy
    $saved = Read-GuardNativeState
    $currentPolicy = Get-GuardExitPolicy
    if (!$saved -or !$currentPolicy -or
        (Get-GuardAdmissionFingerprint $saved $currentPolicy '') -cne (Get-GuardAdmissionFingerprint $State $Policy '') -or
        (@($saved.Rules) -join '|') -cne (@($State.Rules) -join '|')) {
        throw 'The saved protection policy changed during startup.'
    }
    $vpn = Get-GuardVpnAdapter ([string]$saved.VpnGuid)
    $live = @{ Vpn=$vpn; Adapters=@(Get-GuardBlockedAdapters $vpn) }
    if (!$vpn -or !$live.Adapters.Count -or [int]$vpn.ifIndex -ne [int]$Context.Vpn.ifIndex -or
        [guid]$vpn.InterfaceGuid -ne [guid]$Context.Vpn.InterfaceGuid -or
        (Get-GuardLiveAdapterIpv4 $vpn) -cne $LocalIp -or
        (Get-GuardFirewallTopologyDigest $saved $live) -cne (Get-GuardFirewallTopologyDigest $State $Context)) {
        throw (New-GuardExitFailure 'The live network binding changed during final verification.' 'Bind' 0)
    }
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Admission.Binding', 'Verified') }
}

# The original desktop predicate now serves both kinds of suspended root.
# Only the root held suspended by this instance can enter this one-shot path.
# A delay can request more work. It never grants permission to resume.
function Test-GuardDesktopRenewal($Proof, [long]$Now) {
    $exitStart = [long]$Proof.Probe.AttemptStartedTicks
    if (!$Proof.Probe.Ok -or !$Proof.Probe.PolicyAllowed -or !$Proof.Probe.Ip -or
        $Proof.Local -le 0 -or $exitStart -le 0 -or $Proof.First -le 0 -or
        $Proof.Second -lt $Proof.First -or $Proof.Local -gt $Now -or
        $exitStart -gt $Now -or $Proof.Second -gt $Now) {
        throw 'Incomplete prelaunch evidence.'
    }
    $hz = [Diagnostics.Stopwatch]::Frequency
    if ($Proof.Pair) {
        return ($Now - $Proof.Local -ge 6 * $hz -or $Now - $exitStart -ge 6 * $hz -or
            [ClaudeGuardNative.SessionProtection]::NeedsStartupRefresh($Proof.First,$Proof.Second,$Now))
    }
    ($Now - $Proof.Local -ge 5 * $hz -or $Now - $exitStart -ge 5 * $hz -or
        $Now - $Proof.First -ge 11 * $hz)
}

function Get-GuardAdmissionReadStart($Read, [long]$Queued) {
    $now = [Diagnostics.Stopwatch]::GetTimestamp()
    if ($Queued -le 0 -or $Queued -gt $now) { throw 'Invalid firewall request time.' }
    if ($Read -and $Read.PSObject.Properties['Outcome'] -and $Read.Outcome -in 'Changed','Rejected','Stopped') {
        throw 'The firewall check was rejected or stopped.'
    }
    if ($Read -and $Read.VerifiedStart -gt 0) {
        if ($Read.VerifiedStart -gt $now) { throw 'Invalid firewall response time.' }
        return [Math]::Min($Queued,[long]$Read.VerifiedStart)
    }
    if ($Read -and $Read.PSObject.Properties['Outcome'] -and $Read.Outcome -eq 'Verified') { throw 'Untimed firewall response.' }
    # A successful full local fallback begins no earlier than its request.
    $Queued
}

function Update-GuardSuspendedDesktop($Proof, $Job, $Identity, $State, $Policy, $LocalIp, $Contract,
        [bool]$Split, [string]$ExpectedPolicy, [Func[bool]]$StopRequested, [switch]$Cli) {
    if ($script:RecordGuardRun) {
        [ClaudeGuardNative.GuardRunLog]::Write('Admission.Renew', "first=$($Proof.First) second=$($Proof.Second) at=$([Diagnostics.Stopwatch]::GetTimestamp())")
    }
    $Proof.Stage = 'RenewPolicy'
    Assert-GuardStudioRunActive $StopRequested
    Assert-GuardNoDailyPolicy
    Assert-GuardStartupRegion
    $saved = Read-GuardNativeState
    $currentPolicy = Get-GuardExitPolicy
    $zone = Get-GuardStartupTimeZone $Proof.Probe
    if ($zone.TimeZoneStatus -ne 'Matched') { throw (New-GuardTimeZoneFailure $zone) }
    if (!$saved -or !$currentPolicy.Enabled -or
        (Get-GuardAdmissionFingerprint $saved $currentPolicy $zone.ExitTimeZone) -cne $ExpectedPolicy -or
        (@($saved.Rules) -join '|') -cne (@($State.Rules) -join '|')) {
        throw 'The guarded policy changed during startup.'
    }

    $prior = $Proof.Context
    $Proof.Stage = 'RenewFirewall1'
    if ($Split) {
        # Consume the prefetched first half once. A separate read goes to the live monitor.
        $first = $Proof.Pending
        $Proof.Pending = $null
        $firstStart = $Proof.Queued
        if (!$first) {
            $firstStart = [Diagnostics.Stopwatch]::GetTimestamp()
            $first = Start-GuardCoverageRead $saved $prior $StopRequested 1 -NeedMap
        }
        Complete-GuardAdmissionGroup $saved $prior $StopRequested ([ref]$first) ([ref]$firstStart) 1
        $firstDone = [Diagnostics.Stopwatch]::GetTimestamp()
        $Proof.First = Get-GuardAdmissionReadStart $first $firstStart
    }

    # The inventory and second firewall read share a preparation phase.
    # A successful pair can enter a separate final route and ownership pass.
    $Proof.Stage = 'RenewLocal'
    $Proof.Pair = $null
    $Proof.Scan = $Proof.Local = [Diagnostics.Stopwatch]::GetTimestamp()
    $Proof.ContextDone = $Proof.FirewallDone = $Proof.ProcessesDone = 0L
    $segment = if ($Split) { 2 } else { 0 }
    $read = Start-GuardCoverageRead $saved $prior $StopRequested $segment -NeedMap:$Split
    $Proof.Stage = 'RenewExit'
    $refresh = $null
    try {
        $Proof.Stage = 'RenewLocal'
        $current = Get-GuardNativeContext ([string]$saved.VpnGuid) -Cli:$Cli
        $Proof.ContextDone = [Diagnostics.Stopwatch]::GetTimestamp()
        if ([guid]$current.Vpn.InterfaceGuid -ne [guid]$prior.Vpn.InterfaceGuid -or
            [int]$current.Vpn.ifIndex -ne [int]$prior.Vpn.ifIndex -or
            (Get-GuardAdapterIpv4 $current.Vpn) -cne $LocalIp) {
            throw (New-GuardExitFailure 'VPN binding changed during startup.' 'Bind' 0)
        }
        if ((Get-GuardNativeFingerprint $current -ForSession) -cne (Get-GuardNativeFingerprint $prior -ForSession) -or
            (Get-GuardMonitorContract $saved $current) -cne $Contract) {
            throw 'Application or firewall scope changed during startup.'
        }
        $Proof.Stage = if ($Split) { 'RenewFirewall2' } else { 'RenewFirewall' }
        $secondAt = $Proof.Local
        if ($Split) {
            Complete-GuardAdmissionGroup $saved $current $StopRequested ([ref]$read) ([ref]$secondAt) 2
        } else { Assert-GuardLiveCoverage $saved $current $StopRequested $read }
        $Proof.Second = Get-GuardAdmissionReadStart $read $secondAt
        if (!$Split) { $Proof.First = $Proof.Second }
        $Proof.FirewallDone = [Diagnostics.Stopwatch]::GetTimestamp()
        if ($Split) {
            $Proof.Pair = New-GuardStartupPair $first $Proof.First $firstDone $read $Proof.Second $Proof.FirewallDone
            if (!$Proof.Pair) { throw 'Suspended renewal did not verify both firewall groups.' }
        }
        # Start the next live A during the final binding, ownership and
        # exit checks, as in initial admission. It is not part of this pair.
        # The live reader must still match its snapshot and consume it once.
        if ($Proof.Pair) {
            $Proof.Queued = [Diagnostics.Stopwatch]::GetTimestamp()
            $Proof.Pending = Start-GuardCoverageRead $saved $current $StopRequested 1 -NeedMap
            $Proof.Local = [Diagnostics.Stopwatch]::GetTimestamp()
        }
        $Proof.Stage = 'RenewExit'
        $refresh = Start-GuardAdmissionExitRefresh $Policy $LocalIp $current.Vpn $Proof.Local
        if ($Proof.Pair) {
            $Proof.Stage = 'Binding'
            Assert-GuardFinalBinding $saved $current $Policy $LocalIp
        }
        $Proof.Stage = 'RenewOwnership'
        $owned = @(Get-GuardOwnedObservation @(Get-GuardNativeClientProcesses $current.Inventory -DetectNewWorkers))
        # The census truncates native FILETIME to microseconds. ContainsObserved
        # checks that precision with integer arithmetic and verifies the job.
        # The two native identities below must still match exactly.
        if ($owned.Count -ne 1 -or $owned[0].Id -ne $Identity.Id -or $owned[0].SessionId -ne $Identity.SessionId -or
            $owned[0].Created -le 0 -or $Identity.Created -le 0 -or
            !$Job.ContainsObserved($owned[0].Id,$owned[0].Created) -or $Job.GetActiveProcessCount() -ne 1) {
            throw (New-ParallelOwnershipError 'Cannot confirm the single suspended client process.')
        }
        if ($Cli) {
            # Do not apply Store registration to a signed native CLI. Reopen the
            # pinned root instead and match its exact creation and session.
            $again = Get-GuardStartedProcessIdentity $Job.Root $current.Desktop.Path
            if (!$again -or $again.Id -ne $Identity.Id -or $again.Created -ne $Identity.Created -or
                $again.SessionId -ne $Identity.SessionId) {
                throw (New-ParallelOwnershipError 'Suspended command-line identity changed.')
            }
        } else {
            Assert-GuardSuspendedDesktopRegistration $Job $current.Desktop $Identity
        }
        $Proof.ProcessesDone = [Diagnostics.Stopwatch]::GetTimestamp()
        $Proof.Stage = 'RenewExit'
        $fresh = Complete-GuardAdmissionExitRefresh $refresh $Proof.Probe $Proof.Local $StopRequested
    } finally { Stop-GuardAdmissionExitRefresh $refresh }

    $Proof.Stage = 'RenewTimeZone'
    $finalZone = Get-GuardStartupTimeZone $fresh
    if ($finalZone.TimeZoneStatus -ne 'Matched' -or $finalZone.ExitTimeZone -cne $zone.ExitTimeZone) {
        throw (New-GuardTimeZoneFailure $finalZone)
    }
    $Proof.Context = $current
    $Proof.Probe = $fresh
    if (!$Split) { $Proof.Queued = [Diagnostics.Stopwatch]::GetTimestamp() }
}

# The decision runs after Windows creates the suspended root. The earlier
# preparation gate cannot account for final binding, identity and process work.
# Reuse the queued first request once. Neither a wait nor a retry extends a
# clock. An exhausted replacement stays suspended and must never run a task.
function Complete-GuardSuspendedAdmission($Proof, $Job, $Identity, $State, $Policy, $LocalIp, $Contract,
        [bool]$Split, [string]$ExpectedPolicy, [Func[bool]]$StopRequested, $Monitor, [switch]$Cli) {
    Assert-GuardStudioRunActive $StopRequested
    $at = [Diagnostics.Stopwatch]::GetTimestamp()
    $renew = Test-GuardDesktopRenewal $Proof $at
    if ($script:RecordGuardRun) {
        [ClaudeGuardNative.GuardRunLog]::Write('Admission.Decision', "cli=$Cli first=$($Proof.First) second=$($Proof.Second) at=$at renew=$renew")
    }
    if ($renew) {
        Update-GuardSuspendedDesktop $Proof $Job $Identity $State $Policy $LocalIp $Contract $Split $ExpectedPolicy $StopRequested -Cli:$Cli
    }
    Assert-GuardStudioRunActive $StopRequested
    $Proof.Stage = 'FirewallAge'
    if ($Split -and (!$Proof.Pair -or !$Proof.Pending)) {
        throw 'The suspended client lacks a complete firewall handoff.'
    }
    if ($Proof.Pair) {
        $stamp = [Diagnostics.Stopwatch]::GetTimestamp()
        $tight = [ClaudeGuardNative.SessionProtection]::NeedsStartupRefresh($Proof.First,$Proof.Second,$stamp)
        if ($script:RecordGuardRun) {
            [ClaudeGuardNative.GuardRunLog]::Write('Admission.Handoff', "first=$($Proof.First) second=$($Proof.Second) queued=$($Proof.Queued) at=$stamp tight=$tight cli=$Cli renewed=$renew")
        }
        if ($tight) {
            $failure = [InvalidOperationException]::new('The replacement firewall checks have insufficient dispatch time.')
            $failure.Data['GuardReason'] = 'admission-firewall-expired'
            throw $failure
        }
    }
    Set-GuardStartupFirewall $Monitor $Proof.Pair $Proof.First $Proof.Second $Proof.Local
}

function Invoke-GuardNativeDesktop([switch]$Cli, [string]$Zone, [string[]]$Arguments, [switch]$Adopt, [Func[bool]]$StudioStopRequested) {
    $wait = if ($AdmissionClock) {
        [int][Math]::Max(0L, [ClaudeGuardNative.GuardMutex]::ForegroundWaitMs - $AdmissionClock.ElapsedMilliseconds)
    } elseif ($ParallelOwner) { 30000 } else { 0 }
    $startupLock = Enter-GuardNativeMutex $script:GuardFirewallMutexName $wait
    if (-not $startupLock) {
        $busy = [InvalidOperationException]::new('A guarded session or firewall setup is already running.')
        $busy.Data['GuardReason']='capacity'
        if (!$Adopt) { $busy.Data['StartupStage'] = 'Admission' }
        if ($StudioStopRequested) { $busy.Data['ShutdownStatus'] = 'NotAttempted' }
        throw $busy
    }
    $started = $null
    $cliJob = $null
    $startedIdentity = $null
    $watcher = $null
    $zoneStarted = $false
    $leaseTaken = $false
    $zoneHold=$null
    $desktopJob = $null
    $stageReason = "policy"
    $startupStage = 'Monitor'
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
    $deferDesktop = $Protection -and $ParallelOwner -and !$Cli -and !$Adopt
    $failure = $null
    $monitored = $false
    $scopeArmed = $false
    $externalCliSeen = $false
    $scope = @{}
    $sessionImages = $null
    $inventoryReader = $null
    $processReader = $null
    $desktopImageProof = $null
    $running = @()
    $adoptionResult = if ($Adopt) { New-GuardResult }
    $exitCode = 0
    $studioShutdown = 'NotAttempted'
    $liveCheck = $null
    $proofSequence = 0L
    $cliWaited = $null
    try {
        if ($Protection -and !$FirewallMonitor) { throw 'The independent firewall monitor is unavailable.' }
        if ($AdmissionClock -and -not $Protection) { throw 'The independent protection monitor is unavailable.' }
        if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
        if ($Cli -and $Protection -and $Protection.ManagedAssistant) {
            $startupStage = 'Admission'
            try { $Protection.RequireAssistantRoom($false) }
            catch {
                if ($_.Exception.GetBaseException().Data['GuardReason'] -eq 'capacity') { $_.Exception.Data['GuardReason'] = 'capacity' }
                throw
            }
        }
        $startupStage = 'Region'
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
        if (-not $Adopt) { Assert-GuardStartupRegion }
        if ($Adopt) {
            $adoptionResult.RefreshTaskState = Get-GuardRefreshTaskState
            $adoptionResult.DesktopAutoStart = Test-GuardDesktopAutoStart
            $adoptionResult.DesktopAutoStartChecked = $true
        }
        $startupStage = 'Policy'
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
        Assert-GuardNoDailyPolicy
        $state = Read-GuardNativeState
        if (-not $state) { throw 'The native firewall rules need to be set up first.' }
        $ownerSid = if ($state.OwnerSid) { $state.OwnerSid } else { Get-GuardNativeOwner }
        if ($Protection) { $FirewallMonitor.PreparePrimary() }
        $startupStage = 'Inventory'
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
        $context = Get-GuardNativeContext ([string]$state.VpnGuid) $adoptionResult -Cli:$Cli -CoverageOnly:$Adopt
        if (-not $Cli -and -not $Adopt -and $context.Desktop.AppId -and
            (-not $ParallelOwner -or -not $context.Desktop.PackageFullName -or -not $context.Desktop.PackageFamilyName -or
                -not $context.Desktop.LaunchAlias)) {
            $detail = if ($context.Desktop.AliasIssue) { $context.Desktop.AliasIssue } else {
                'A verified GUI execution alias and an atomic Windows job are required for packaged Claude Desktop.'
            }
            $unsupported = [InvalidOperationException]::new("$detail No application was launched.")
            $unsupported.Data['GuardReason'] = 'unavailable'
            throw $unsupported
        }
        $startupStage = 'Ownership'
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
        $running = @(Get-GuardOwnedObservation @(Get-GuardNativeClientProcesses $context.Inventory) -BeforeStart)
        if (-not $Adopt -and $running.Count) {
            if ($ParallelOwner) {throw (New-ParallelOwnershipError 'An existing Claude process is outside the verified Guard jobs.')}
            throw 'Close the existing Claude session before opening a guarded one.'
        }
        if ($Adopt -and -not $running.Count) { return (Get-GuardNativeStatus -Overview) }
        if ($Protection) {
            $startupStage = 'FirewallReader'
            try {
                $FirewallMonitor.RequirePrimaryReady($StudioStopRequested)
            } catch {
                # PowerShell wraps the managed cancellation. Preserve the user's
                # stop request on the exception inspected by the launch owner.
                if ($StudioStopRequested -and $_.Exception.GetBaseException() -is [OperationCanceledException]) {
                    $_.Exception.Data['StudioStopRequested'] = $true
                }
                throw
            }
        }
        $startupStage = 'Firewall'
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
        try {
            Assert-GuardLiveCoverage $state $context $StudioStopRequested
        } catch {
            if ($_.Exception.Data['GuardReason'] -eq 'firewall-read-denied' -or $_.Exception.Data['FirewallRepairUnavailable'] -or
                $_.Exception.Data['StudioStopRequested']) {
                throw
            }
            if ($Adopt) {
                $adoptionResult.CanRepair = [bool]$state.OwnerSid
                $adoptionResult.Firewall = if ($adoptionResult.CanRepair) { 'Repair required' } else { 'Unverified' }
                throw
            }
            if (-not $state.OwnerSid) { throw }
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::ScriptError('Assert-GuardLiveCoverage', $_) }
            $answer = New-GuardResult $_.Exception.Message
            $answer.Ok = $false
            $answer.CanRepair = $true
            Set-GuardFailureDetails $answer $_.Exception
            $answer.StartupStage = 'Firewall'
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
        if ($Protection -and $watcher) { $Protection.ObserveConnection($watcher) }
        $useSegments = $Protection -and $GuardPreparedFirewall -and @($state.Rules).Count -ge 32
        $segment = 0
        $pendingRead = $null
        if ($useSegments) {
            # A complete, effective verification already passed above. Renew half
            # while verifying the exit. The other half gets its own timer below.
            $firstSegmentStart = [Diagnostics.Stopwatch]::GetTimestamp()
            $firstRead = Start-GuardCoverageRead $state $context $StudioStopRequested 1 -NeedMap
        }
        $startupStage = 'Exit'
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
        $exitPolicy = Get-GuardExitPolicy
        $localIpv4 = if ($exitPolicy -and $exitPolicy.Enabled) { Get-GuardAdapterIpv4 $context.Vpn }
        $probe = Confirm-GuardSessionExit $exitPolicy $localIpv4 ([string]$state.VpnGuid)
        if (-not $Adopt) {
            $startupStage = 'TimeZone'
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
            $zoneCheck = Get-GuardStartupTimeZone $probe -ExitVerificationDisabled:($exitPolicy -and -not $exitPolicy.Enabled) -ExitPolicyMissing:(-not $exitPolicy)
            if ($zoneCheck.TimeZoneStatus -in @('Unknown', 'ExitVerificationRequired', 'ExitPolicyMissing')) {
                throw (New-GuardTimeZoneFailure $zoneCheck)
            }
            $requestedZone = if ($Zone -ieq 'Auto') { $zoneCheck.ExitTimeZone } else { $Zone }
            if ($requestedZone -and $requestedZone -cne $zoneCheck.ExitTimeZone) {
                throw (New-GuardTimeZoneFailure $zoneCheck "The selected session time zone must be '$($zoneCheck.ExitTimeZone)' to match this exit.")
            }
            if (-not $requestedZone -and $zoneCheck.TimeZoneStatus -ne 'Matched') {
                throw (New-GuardTimeZoneFailure $zoneCheck)
            }
            if($ParallelOwner){
                $joining=$ParallelOwner.PeerSharesPolicy
                if($joining -and $zoneCheck.TimeZoneStatus -ne 'Matched'){throw (New-GuardTimeZoneFailure $zoneCheck)}
                $fingerprint=Get-GuardAdmissionFingerprint $state $exitPolicy $zoneCheck.ExitTimeZone
                if($joining -and -not $ParallelOwner.PolicyMatches($fingerprint)){throw 'Peer Guard has a different verified policy contract.'}
                $ParallelOwner.JoinPolicyLease($fingerprint); $leaseTaken=$true
                if(-not $joining){Start-GuardSessionZone $requestedZone}
                $zoneHold=New-GuardZoneHold $ParallelOwner.Role
            }else{$zoneStarted=$true; Start-GuardSessionZone $requestedZone}
        }
        $startupStage = 'Firewall'
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
        if ($useSegments) {
            # A long prelaunch retry cannot supply old evidence to the new job.
            if ([Diagnostics.Stopwatch]::GetTimestamp() - $firstSegmentStart -gt 5 * [Diagnostics.Stopwatch]::Frequency) {
                if ($firstRead) { $firstRead.RetireAdmissionFirst($StudioStopRequested) }
                $firstSegmentStart = [Diagnostics.Stopwatch]::GetTimestamp()
                $firstRead = Start-GuardCoverageRead $state $context $StudioStopRequested 1 -NeedMap
            }
            Complete-GuardAdmissionGroup $state $context $StudioStopRequested ([ref]$firstRead) ([ref]$firstSegmentStart) 1
            $firstSegmentDone = [Diagnostics.Stopwatch]::GetTimestamp()
            if ($firstRead -and $firstRead.VerifiedStart -gt 0) {
                $firstSegmentStart = [Math]::Min([long]$firstSegmentStart,[long]$firstRead.VerifiedStart)
            }
            $segment = 2
        }
        # Timestamp the inventory before issuing either the read or any queries.
        $admissionScan = $verifiedLocalStart = [Diagnostics.Stopwatch]::GetTimestamp()
        $admissionContextDone = $admissionFirewallDone = $admissionProcessesDone = 0L
        $admissionRefresh = $admissionPair = $null
        $refreshEligible = $Protection -and $exitPolicy -and $exitPolicy.Enabled -and $probe
        $prepareFirst = $refreshEligible -and $useSegments -and $ParallelOwner -and !$Adopt
        try {
            if ($refreshEligible) {
                $startupStage = 'Exit'
                $now = [Diagnostics.Stopwatch]::GetTimestamp()
                if ($probe.AttemptStartedTicks -le 0 -or $probe.AttemptStartedTicks -gt $now) {
                    throw (New-GuardExitFailure 'The initial exit proof lacks a verified attempt time.' 'Deadline' ([int]$probe.Attempts))
                }
                Assert-GuardStudioRunActive $StudioStopRequested
                if (!$prepareFirst) {
                    $admissionRefresh = Start-GuardAdmissionExitRefresh $exitPolicy $localIpv4 $context.Vpn $verifiedLocalStart
                }
            }
            $startupStage = 'Firewall'
            $initialRead = Start-GuardCoverageRead $state $context $StudioStopRequested $segment -NeedMap:$useSegments
            $startupStage = 'Local'
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
            $beforeSession = Get-GuardNativeContext ([string]$state.VpnGuid) -Cli:$Cli -CoverageOnly:$Adopt
            $admissionContextDone = [Diagnostics.Stopwatch]::GetTimestamp()
            if ($refreshEligible -and ([guid]$beforeSession.Vpn.InterfaceGuid -ne [guid]$context.Vpn.InterfaceGuid -or
                [int]$beforeSession.Vpn.ifIndex -ne [int]$context.Vpn.ifIndex)) {
                $startupStage = 'Binding'
                throw (New-GuardExitFailure 'The verified VPN binding changed during admission.' 'Bind' ([int]$probe.Attempts))
            }
            # Freeze the expected rule contract while the prepared reader is working.
            if ($Protection) {
                $firewallContract = Get-GuardMonitorContract $state $beforeSession
                $firewallSeed = Get-GuardFirewallSeed $beforeSession.Inventory
                if ($prepareFirst) {
                    # The standby can load during B. No active read or live
                    # credit exists until Start and a verified assignment.
                    $FirewallMonitor.PrepareStartupPeer($firewallSeed,$firewallContract)
                }
            }
            $startupStage = 'Firewall'
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
            $secondAt = $verifiedLocalStart
            if ($useSegments) {
                Complete-GuardAdmissionGroup $state $beforeSession $StudioStopRequested ([ref]$initialRead) ([ref]$secondAt) 2
            } else { Assert-GuardLiveCoverage $state $beforeSession $StudioStopRequested $initialRead }
            $admissionFirewallDone = [Diagnostics.Stopwatch]::GetTimestamp()
            if ($useSegments) {
                $secondSegmentStart = $secondAt
                if ($initialRead -and $initialRead.VerifiedStart -gt 0) {
                    $secondSegmentStart = [Math]::Min([long]$secondAt,[long]$initialRead.VerifiedStart)
                }
                if ($deferDesktop -or $prepareFirst) {
                    $firstSegmentStart = Get-GuardAdmissionReadStart $firstRead $firstSegmentStart
                    $secondSegmentStart = Get-GuardAdmissionReadStart $initialRead $secondSegmentStart
                    if ($prepareFirst) {
                        $admissionPair = New-GuardStartupPair $firstRead $firstSegmentStart $firstSegmentDone $initialRead $secondSegmentStart $admissionFirewallDone
                    }
                } else { $Protection.ArmFirewallSegments($firstSegmentStart,$secondSegmentStart) }
            } elseif ($Protection) {
                $fullStart = $verifiedLocalStart
                if ($initialRead -and $initialRead.VerifiedStart -gt 0) {
                    $fullStart = [Math]::Min([long]$fullStart,[long]$initialRead.VerifiedStart)
                }
                if ($deferDesktop) {
                    $firstSegmentStart = $secondSegmentStart = Get-GuardAdmissionReadStart $initialRead $fullStart
                } else { $Protection.ArmFirewallSegments($fullStart,$fullStart) }
            }
            if ($prepareFirst -and !(Test-GuardPreparationAge $admissionPair ([Diagnostics.Stopwatch]::GetTimestamp()))) {
                $startupStage = 'FirewallAge'
                if ($script:RecordGuardRun) {
                    [ClaudeGuardNative.GuardRunLog]::Write('Admission.NewRead', "first=$firstSegmentStart firstDone=$firstSegmentDone second=$secondSegmentStart secondDone=$admissionFirewallDone")
                }
                $again = Read-GuardFreshStartupPair $state $beforeSession $exitPolicy $localIpv4 ([bool]$Cli) $firewallContract $StudioStopRequested
                $admissionPair = $again.Pair
                $beforeSession = $again.Context
                $admissionScan = $again.Scan
                $admissionContextDone = $again.ContextDone
                $admissionFirewallDone = $admissionPair.BDone
                $firstSegmentStart = $admissionPair.A
                $secondSegmentStart = $admissionPair.B
            }
            if ($Protection) {
                if ($admissionPair -and [Diagnostics.Stopwatch]::GetTimestamp() - $firstSegmentStart -ge 12L * [Diagnostics.Stopwatch]::Frequency) {
                    $FirewallMonitor.PrepareStartupPeer($firewallSeed,$firewallContract)
                }
                $firewallQueued = [Diagnostics.Stopwatch]::GetTimestamp()
                $pendingRead = $null
                if ($useSegments) { $pendingRead = Start-GuardCoverageRead $state $beforeSession $StudioStopRequested 1 -NeedMap }
            }
            if ($prepareFirst) {
                Assert-GuardStudioRunActive $StudioStopRequested
                if ($admissionPair) { $verifiedLocalStart = [Diagnostics.Stopwatch]::GetTimestamp() }
                $startupStage = 'Exit'
                $admissionRefresh = Start-GuardAdmissionExitRefresh $exitPolicy $localIpv4 $beforeSession.Vpn $verifiedLocalStart
            }
            $startupStage = 'Binding'
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
            if ($admissionPair) {
                Assert-GuardFinalBinding $state $beforeSession $exitPolicy $localIpv4
            } elseif ($exitPolicy -and $exitPolicy.Enabled -and (Get-GuardAdapterIpv4 $beforeSession.Vpn) -ne $localIpv4) {
                throw (New-GuardExitFailure 'The verified VPN IPv4 address changed during the exit check.' 'Bind' ([int]$probe.Attempts) `
                    -AttemptHistory ([string]$probe.AttemptHistory))
            }
            $startupStage = 'Ownership'
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
            $running = @(Get-GuardOwnedObservation @(Get-GuardNativeClientProcesses $beforeSession.Inventory -DetectNewWorkers:([bool]$admissionPair)) -BeforeStart)
            $admissionProcessesDone = [Diagnostics.Stopwatch]::GetTimestamp()
            $startupStage = 'Exit'
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
            if ($refreshEligible) {
                $probe = Complete-GuardAdmissionExitRefresh $admissionRefresh $probe $verifiedLocalStart $StudioStopRequested
            }
            # The prepared pair is armed exactly once, after the suspended
            # root is identified. Unprepared paths were armed above.
            if ($script:RecordGuardRun) {
                [ClaudeGuardNative.GuardRunLog]::Write('Admission.Completed', "scan=$admissionScan context=$admissionContextDone firewall=$admissionFirewallDone final=$verifiedLocalStart processes=$admissionProcessesDone")
            }
        } finally {
            Stop-GuardAdmissionExitRefresh $admissionRefresh
        }
        if ($Adopt) {
            if (-not $running.Count) { return (Get-GuardNativeStatus -Overview) }
            $externalCliSeen = $externalCliSeen -or (Test-GuardStandaloneCliPresent $running $beforeSession.Inventory)
            $scopeUpdate = Update-GuardSessionScope $scope $running $beforeSession.Inventory $ownerSid
            if (-not $scopeUpdate.Running.Count) { return (Get-GuardNativeStatus -Overview) }
            if ($Protection) {
                [ClaudeGuardNative.WindowsLocationGate]::RequireDisabled()
                $Protection.Start($null, $exitPolicy, $localIpv4, [int]$beforeSession.Vpn.ifIndex, [string]$beforeSession.Vpn.InterfaceGuid, $probe, $verifiedLocalStart)
                $Protection.EnsureHealthy()
            }
        } else {
            $startupStage = 'Ownership'
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
            if ($ParallelOwner -and $running.Count) {throw (New-ParallelOwnershipError 'An unowned Claude appeared before launch.')}
            if ($running.Count) { throw 'Claude opened while Guard was verifying the session.' }
            $startupStage = 'Inventory'
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
            if ((Get-GuardNativeFingerprint $beforeSession -ForSession) -cne (Get-GuardNativeFingerprint $context -ForSession)) {
                throw 'The verified VPN or Claude application inventory changed before launch.'
            }
            $startupStage = 'Region'
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
            $launchRegion = Get-GuardStartupRegion
            Assert-GuardStartupRegion $launchRegion
            $startupStage = 'TimeZone'
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
            $zoneCheck = Get-GuardStartupTimeZone $probe
            if ($zoneCheck.TimeZoneStatus -ne 'Matched') { throw (New-GuardTimeZoneFailure $zoneCheck) }
            $startupStage = 'Creation'
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
            $stageReason='unavailable'
            if($ParallelOwner -and -not $Cli){
                $desktopJob=[ClaudeGuardNative.CliProcessJob]::new()
                $ParallelOwner.SetJob($desktopJob)
            }
            if ($Cli) {
                if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
                $cliProof = $null
                if ($prepareFirst) {
                    $cliProof = @{
                        Probe=$probe; Local=$verifiedLocalStart; Context=$beforeSession
                        Pair=$admissionPair; Scan=$admissionScan
                        First=$firstSegmentStart; Second=$secondSegmentStart
                        Pending=$pendingRead; Queued=$firewallQueued; Stage='Freshness'
                        ContextDone=$admissionContextDone; FirewallDone=$admissionFirewallDone
                        ProcessesDone=$admissionProcessesDone
                    }
                }
                try {
                    $cliJob = Start-GuardNativeCli $context.Desktop.Path $Arguments $pendingRead $cliProof
                } finally {
                    if ($cliProof) {
                        $admissionScan = $cliProof.Scan
                        $admissionContextDone = $cliProof.ContextDone
                        $admissionFirewallDone = $cliProof.FirewallDone
                        $admissionProcessesDone = $cliProof.ProcessesDone
                        $admissionPair = $cliProof.Pair
                        $verifiedLocalStart = $cliProof.Local
                        $beforeSession = $cliProof.Context
                        $probe = $cliProof.Probe
                        $pendingRead = $cliProof.Pending
                        $firewallQueued = $cliProof.Queued
                    }
                }
                $started = $cliJob.Root
            } elseif($desktopJob) {
                $launchImage = if ($context.Desktop.AppId) {
                    if (-not $context.Desktop.LaunchAlias -or -not (Test-GuardRegisteredExecutionAlias $context.Desktop.LaunchAlias)) {
                        throw 'The verified Windows execution alias disappeared before launch.'
                    }
                    $context.Desktop.LaunchAlias
                } else { $context.Desktop.Path }
                $verifiedRoot = $script:GuardSignatureCache[[string]$context.Desktop.Path]
                $rootRevision = if ($verifiedRoot -and $verifiedRoot.Valid) { [string]$verifiedRoot.Revision }
                if ($context.Desktop.AppId) {
                    $startupStage = 'DesktopImage'
                    $registeredPaths = @($context.Desktop.VerifiedPaths)
                    if ($context.Desktop.PackageFamilyName -cne 'AnthropicPBC.Claude_fnn82j28hfe8t' -or
                        $context.Desktop.AppId -cne 'AnthropicPBC.Claude_fnn82j28hfe8t!Claude' -or
                        !$verifiedRoot -or !$verifiedRoot.Valid -or !$verifiedRoot.Publisher -or !$rootRevision -or
                        !$registeredPaths.Count -or $registeredPaths[0] -ine $context.Desktop.Path -or
                        !(Test-GuardAnthropicSignature $context.Desktop.Path $verifiedRoot.Publisher)) {
                        throw 'Missing signed original Desktop installation evidence.'
                    }
                    $desktopImageProof = [ClaudeGuardNative.ApplicationInterop]::BindDesktopImage(
                        $context.Desktop.Path, $registeredPaths[-1], [string]$rootRevision)
                    $startupStage = 'Creation'
                }
                $desktopJob.StartSuspended($launchImage,'',(Get-Location).ProviderPath,$false)
                $started=$desktopJob.Root
                if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('StartSuspended', "pid=$($started.Id)") }
            } else {
                if ($context.Desktop.AppId) { throw 'Packaged Claude Desktop cannot be launched without an atomic job.' }
                [ClaudeGuardNative.WindowsLocationGate]::RequireDisabled()
                $started = Start-Process -FilePath $context.Desktop.Path -PassThru -ErrorAction Stop
            }
            if (-not $started) { throw 'Windows did not start the guarded process.' }
            if (-not $Cli) {
                $startupStage = 'Identity'
                if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
                $startedIdentity=Get-GuardStartedProcessIdentity $started $context.Desktop.Path
                if($desktopJob){
                    $startupStage = 'Package'
                    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
                    Assert-GuardSuspendedDesktopRegistration $desktopJob $context.Desktop $startedIdentity
                    if ($Protection) {
                        $startupStage = 'Freshness'
                        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('startupStage', [string]$startupStage) }
                        $proof = @{
                            Probe=$probe; Local=$verifiedLocalStart; Context=$beforeSession
                            Pair=$admissionPair; Scan=$admissionScan
                            First=$firstSegmentStart; Second=$secondSegmentStart
                            Pending=$pendingRead; Queued=$firewallQueued; Stage=$startupStage
                            ContextDone=$admissionContextDone; FirewallDone=$admissionFirewallDone
                            ProcessesDone=$admissionProcessesDone
                        }
                        try {
                            Complete-GuardSuspendedAdmission $proof $desktopJob $startedIdentity $state $exitPolicy $localIpv4 $firewallContract $useSegments $fingerprint $StudioStopRequested $Protection
                        } finally {
                            $startupStage = $proof.Stage
                            $verifiedLocalStart = $proof.Local
                            $admissionContextDone = $proof.ContextDone
                            $admissionFirewallDone = $proof.FirewallDone
                            $admissionProcessesDone = $proof.ProcessesDone
                            $admissionScan = $proof.Scan
                            $admissionPair = $proof.Pair
                        }
                        $beforeSession = $proof.Context
                        $probe = $proof.Probe
                        $pendingRead = $proof.Pending
                        $firewallQueued = $proof.Queued
                        $startupStage = 'Freshness'
                        Assert-GuardAdmissionProofFresh $probe $verifiedLocalStart
                        $startupStage = 'Monitor'
                        $Protection.Start($desktopJob, $exitPolicy, $localIpv4, [int]$beforeSession.Vpn.ifIndex, [string]$beforeSession.Vpn.InterfaceGuid, $probe, $verifiedLocalStart)
                        $Protection.EnsureHealthy()
                        $startupStage = 'Freshness'
                        Assert-GuardAdmissionProofFresh $probe $verifiedLocalStart
                    }
                    $startupStage = 'Resume'
                    [ClaudeGuardNative.WindowsLocationGate]::RequireDisabled()
                    if ($desktopImageProof -and $desktopImageProof.Verify($context.Desktop.Path) -cne $rootRevision) {
                        throw 'The Desktop image changed before resume.'
                    }
                    if ($Protection) {
                        $Protection.WatchPendingFirst($pendingRead)
                        $Protection.RequireFreshResume()
                    }
                    $desktopJob.Resume()
                } elseif ($context.Desktop.AppId) {
                    # The guarded preflight already refuses packaged launch without an atomic job.
                    throw 'Packaged Claude Desktop cannot be launched without an atomic job.'
                }
            }
        }
        # Only a resumed job or successfully attached session can report a live cutoff.
        $scopeArmed = -not $Cli
        if ($Protection) {
            $Protection.MarkLive()
            $liveCheck = 'FirewallCoverage'
            $FirewallMonitor.Start($firewallSeed,$firewallContract,[bool]$useSegments,$pendingRead,[long]$firewallQueued)
            $pendingRead = $null
        }
        $liveCheck = 'LocalCheckFailed'
        $context = $beforeSession
        $startupLock.ReleaseMutex()
        $startupLock.Dispose()
        $startupLock = $null

        $clock = [Diagnostics.Stopwatch]::StartNew()
        # Trace the completed handoff only after both monitors have started and the lock is free.
        # No logging between the final proof checks, resume, MarkLive and the firewall start.
        if ($script:RecordGuardRun) {
            if ($cliJob) {
                [ClaudeGuardNative.GuardRunLog]::Write('Cli.StartSuspended', "pid=$($started.Id)")
                [ClaudeGuardNative.GuardRunLog]::Write('Cli.Get-GuardStartedProcessIdentity', 'present=True')
            }
            if ($Protection -and ($Adopt -or $desktopJob -or $cliJob)) {
                [ClaudeGuardNative.GuardRunLog]::Write('SessionProtection.Start', 'returned')
            }
            if ($desktopJob -or $cliJob) { [ClaudeGuardNative.GuardRunLog]::Write('Resume', 'returned') }
            if ($Protection) {
                [ClaudeGuardNative.GuardRunLog]::Write('MarkLive', 'returned')
                [ClaudeGuardNative.GuardRunLog]::Write('FirewallMonitor.Start', 'returned')
            }
        }
        if ($desktopJob -and $Protection -and !$Adopt -and $startedIdentity) {
            $sessionImages = [ClaudeGuardNative.ApplicationInterop]::NewSessionImages($ownerSid, $desktopJob.MembershipProbe)
            $sessionImages.BindRoot($startedIdentity.Id, $startedIdentity.Created, $startedIdentity.SessionId,
                [string]$context.Desktop.Path, [string]$rootRevision)
        }
        $inventoryClock = [Diagnostics.Stopwatch]::StartNew()
        $initialInventoryTime = if ($admissionPair) { $admissionScan } else { 0L }
        $exitClock = [Diagnostics.Stopwatch]::StartNew()
        $inventoryRefreshSec = if ($script:GuardInventoryRefreshSeconds -gt 0) { [int]$script:GuardInventoryRefreshSeconds } else { 10 }
        $stageReason='policy'
        $rules = @($state.Rules) -join '|'
        $seen = $false
        $retryShown = $false
        $wokeByEvent = $false
        $traceLocal = $Protection -and $Protection.PSObject.Methods['EnterLocal']
        if ($Protection -and $firewallContract -and ('ClaudeGuardNative.InventoryRound' -as [type])) {
            $inventoryReader = [ClaudeGuardNative.InventoryRound]::new()
        }
        if ($Protection) {
            $processReader = [ClaudeGuardNative.ProcessCensus]::new()
        }
        do {
            $localPollStart = [Diagnostics.Stopwatch]::GetTimestamp()
            if ($traceLocal) { $Protection.EnterLocal('Job') }
            if ($Protection) { $Protection.EnsureHealthy() }
            if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
            if ($Cli) {
                $activeCli = $cliJob.GetActiveProcessCount()
                if ($activeCli -eq 0) {
                    if ($Protection) { $Protection.MarkEnded() }
                    $cliJob.StopAndConfirm(1000 * $script:GuardShutdownConfirmSeconds)
                    $cliWaited = $started.WaitForExit(1000)
                    if (-not $cliWaited) { throw 'Windows did not confirm the guarded CLI root exited.' }
                    $exitCode = $started.ExitCode
                    if ($script:RecordGuardRun) {
                        [ClaudeGuardNative.GuardRunLog]::Write('Cli.GetActiveProcessCount', "count=$activeCli")
                        [ClaudeGuardNative.GuardRunLog]::Write('Cli.StopAndConfirm', 'returned')
                        [ClaudeGuardNative.GuardRunLog]::Write('Cli.WaitForExit', "returned=$cliWaited exitCode=$exitCode")
                    }
                    break
                }
                # The verified root may have exited while its helpers are still running.
                $seen = $true
                if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Cli.GetActiveProcessCount', "count=$activeCli") }
            }
            # Start periodic discovery before the live process and route queries.
            # Only this poll can consume the result. A later change requires a fresh scan.
            $queuedInventory = $null
            $periodic = ($initialInventoryTime -gt 0 -and
                $localPollStart - $initialInventoryTime -ge $inventoryRefreshSec * [Diagnostics.Stopwatch]::Frequency) -or
                $inventoryClock.Elapsed.TotalSeconds -ge $inventoryRefreshSec
            if ($inventoryReader -and ($periodic -or $wokeByEvent)) {
                $inventoryReader.Begin($localPollStart, $script:GuardSignatureCache)
                $queuedInventory = $inventoryReader
            }
            # The firewall runspace never waits for the process census or vice versa.
            # Read saved policy before deciding which inventory the process table must match.
            $liveCheck = 'LocalCheckFailed'
            if ($traceLocal) { $Protection.EnterLocal('Rules') }
            try { Assert-GuardNoDailyPolicy }
            catch { $liveCheck = 'PolicyChanged'; throw }
            $currentState = Read-GuardNativeState
            if (-not $currentState -or $currentState.OwnerSid -cne $state.OwnerSid -or
                [guid]$currentState.VpnGuid -ne [guid]$state.VpnGuid) {
                $liveCheck = 'PolicyChanged'
                throw 'The saved firewall policy changed its Windows user or pinned VPN during this session.'
            }
            $liveCheck = 'LocalCheckFailed'
            $currentRules = @($currentState.Rules) -join '|'
            $deferCensus = $periodic -or $wokeByEvent -or ($currentRules -cne $rules) -or
                ($inventoryClock.Elapsed.TotalSeconds -ge $inventoryRefreshSec) -or
                ($initialInventoryTime -gt 0 -and
                    ([Diagnostics.Stopwatch]::GetTimestamp() - $initialInventoryTime -ge $inventoryRefreshSec * [Diagnostics.Stopwatch]::Frequency))
            # An adopted desktop without a job must latch an external CLI even if
            # discovery or the second observation later fails.
            $uncontained = !$Cli -and !$desktopJob
            if ($uncontained) { $deferCensus = $false }
            # Scope this handoff to one poll in a managed job. A route result
            # cannot cross a policy, network, inventory or ownership change.
            $earlyContext = $null
            $routeRevision = -1L
            $processArgs = @{}
            # One bounded exit observation for both process scans in this poll.
            # A later inventory refresh cannot reset the remaining time.
            if ($sessionImages -and $Protection -and $Protection.PSObject.Properties['ExitObservationDeadline']) {
                $sessionImages.BeginExitObservation($localPollStart, $Protection.ExitObservationDeadline, $StudioStopRequested)
            }
            $canOverlap = !$uncontained -and $firewallContract -and $Protection -and $processReader -and
                $Protection.PSObject.Methods['CurrentLocalDeadline'] -and $processReader.PSObject.Methods['BeginBefore']
            if ($canOverlap) {
                $readDue = $Protection.CurrentLocalDeadline()
                if ($script:RecordGuardRun) {
                    $available = [long](($readDue - [Diagnostics.Stopwatch]::GetTimestamp()) * 1000.0 / [Diagnostics.Stopwatch]::Frequency)
                    [ClaudeGuardNative.GuardRunLog]::Write('LocalBudget', "round=$localPollStart due=$readDue remainingMs=$available deferred=$deferCensus")
                }
            }
            $running = @()
            if (!$deferCensus) {
                if ($canOverlap) { $routeRevision = $Protection.LocalNetworkRevision() }
                if ($routeRevision -ge 0) {
                    $Protection.EnsureHealthy()
                    try { $processReader.BeginBefore($localPollStart, $false, $readDue) }
                    catch { $Protection.EnsureHealthy(); throw }
                    $processArgs.ProcessStarted = $true
                    if ($traceLocal) { $Protection.EnterLocal('Route') }
                    $earlyContext = Get-GuardNativeContext ([string]$state.VpnGuid) -CachedInventory $context.Inventory -CoverageOnly -InventoryRound $localPollStart
                    $Protection.EnsureHealthy()
                    if ((Get-GuardMonitorContract $currentState $earlyContext) -cne $firewallContract) {
                        $liveCheck = 'FirewallCoverage'
                        throw 'The firewall requirements changed during the protected session.'
                    }
                }
                if ($traceLocal) { $Protection.EnterLocal('Processes') }
                $running = @(Get-GuardOwnedObservation @(Get-GuardNativeClientProcesses $context.Inventory -DetectNewWorkers -SessionProof $sessionImages -ProcessReader $processReader -ProcessRound $localPollStart @processArgs))
                if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Get-GuardOwnedObservation', "count=$($running.Count)") }
                if ($uncontained) {
                    if (!$externalCliSeen) { $externalCliSeen = Test-GuardStandaloneCliPresent $running $context.Inventory }
                    if ($running.Count) { $seen = $true }
                    if (!$running.Count -and ($Adopt -or ($started.HasExited -and $seen))) {
                        Assert-GuardSessionProcessesGone $scope
                        if ($Protection) { $Protection.MarkEnded() }
                        break
                    }
                }
            }
            $initialReviewDue = $initialInventoryTime -gt 0 -and
                ([Diagnostics.Stopwatch]::GetTimestamp() - $initialInventoryTime -ge $inventoryRefreshSec * [Diagnostics.Stopwatch]::Frequency)
            $changedScope = $currentRules -cne $rules -or
                @($running | Where-Object { $_.Path -and $context.Inventory.Programs -inotcontains $_.Path }).Count -gt 0
            $needFullInventory = $periodic -or $initialReviewDue -or $wokeByEvent -or $changedScope -or
                ($inventoryClock.Elapsed.TotalSeconds -ge $inventoryRefreshSec)
            $repeatInventory = $null -ne $queuedInventory -and $changedScope
            if ($needFullInventory) {
                $initialInventoryTime = 0L
                if ($inventoryReader -and !$queuedInventory) {
                    $inventoryReader.Begin($localPollStart, $script:GuardSignatureCache)
                    $queuedInventory = $inventoryReader
                }
            }
            $cached = if (-not $needFullInventory) { $context.Inventory }
            if ($script:RecordGuardRun) {
                [ClaudeGuardNative.GuardRunLog]::Write('Inventory.Plan', "start=$localPollStart full=$needFullInventory periodic=$periodic initial=$initialReviewDue event=$wokeByEvent changed=$changedScope repeat=$repeatInventory")
            }
            $contextArgs = @{}
            $handoff = $null
            if ($canOverlap -and $needFullInventory -and $queuedInventory -and $deferCensus -and !$repeatInventory) {
                $handoff = [pscustomobject]@{Reader=$processReader; Started=$false; Basis=0L}
                $contextArgs.CensusHandoff = $handoff
            }
            $useEarly = $false
            if ($earlyContext -and !$needFullInventory -and $routeRevision -ge 0 -and
                $routeRevision -eq $Protection.LocalNetworkRevision()) {
                # No cross-round cache. The same route was sampled while the
                # same process reader was in flight. Check the proxy again.
                Assert-GuardNoProxy
                $useEarly = $routeRevision -eq $Protection.LocalNetworkRevision()
            }
            if ($useEarly) {
                $current = $earlyContext
            } else {
                if ($traceLocal) { if ($needFullInventory) { $Protection.EnterLocal('Inventory') } else { $Protection.EnterLocal('Route') } }
                $current = Get-GuardNativeContext ([string]$state.VpnGuid) -CachedInventory $cached -CoverageOnly -PendingInventory $queuedInventory -InventoryRound $localPollStart -RepeatInventory:$repeatInventory @contextArgs
            }
            $earlyContext = $null
            if ($script:RecordGuardRun -and $canOverlap) {
                $remaining = [long](($readDue - [Diagnostics.Stopwatch]::GetTimestamp()) * 1000.0 / [Diagnostics.Stopwatch]::Frequency)
                [ClaudeGuardNative.GuardRunLog]::Write('LocalSchedule', "round=$localPollStart route=$useEarly refresh=$([bool]($handoff -and $handoff.Started)) remainingMs=$remaining")
            }
            if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
            if (!$useEarly -and $Protection -and $firewallContract -and (Get-GuardMonitorContract $currentState $current) -cne $firewallContract) {
                $liveCheck = 'FirewallCoverage'
                throw 'The firewall requirements changed during the protected session.'
            }
            # Gather process identity evidence against the freshly verified inventory. Never
            # pass a pre-refresh observation to scope admission. A changed scope or a timer
            # crossing during an ordinary census needs a new observation after discovery.
            # The replacement census must not buy any extra checkpoint time.
            $creditBasis = if ($handoff -and $handoff.Started) { $handoff.Basis } else { [Diagnostics.Stopwatch]::GetTimestamp() }

            $earlyCheckpoint = $needFullInventory -and !$deferCensus -and $Protection -and $firewallContract -and
                $Protection.PSObject.Methods['CheckLocalProgress']
            if ($earlyCheckpoint) {
                # A late change or an uncontained client needs a second observation.
                # The first is complete, so keep the original pre-refresh checkpoint.
                try { $currentState = Read-GuardCensusPolicy $currentState $currentRules }
                catch { $liveCheck = 'PolicyChanged'; throw }
                if ($traceLocal) { $Protection.EnterLocal('Binding') }
                $binding = Get-GuardLiveAdapterIpv4 $current.Vpn
                $Protection.CheckLocalProgressLimited($localPollStart, [string]$binding, [int]$current.Vpn.ifIndex, [string]$current.Vpn.InterfaceGuid, $creditBasis)
            }
            if ($needFullInventory) {
                if ($traceLocal) { $Protection.EnterLocal('ProcessRefresh') }
                if ($script:RecordGuardRun) {
                    [ClaudeGuardNative.GuardRunLog]::Write('Inventory.CensusPlan', "round=$localPollStart deferred=$deferCensus changed=$changedScope event=$wokeByEvent periodic=$periodic")
                }
                $refreshArgs = @{}
                if ($handoff -and $handoff.Started) { $refreshArgs.ProcessStarted = $true }
                $running = @(Get-GuardOwnedObservation @(Get-GuardNativeClientProcesses $current.Inventory -DetectNewWorkers -SessionProof $sessionImages -ProcessReader $processReader -ProcessRound $localPollStart -ProcessRefresh @refreshArgs))
                if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Get-GuardOwnedObservation', "count=$($running.Count)") }
            }
            if ($Protection) { $Protection.EnsureHealthy() }
            # With a Desktop job, every returned process has verified membership, including CLI children.
            if (-not $Cli -and -not $desktopJob -and -not $externalCliSeen) { $externalCliSeen = Test-GuardStandaloneCliPresent $running $current.Inventory }
            if ($running.Count) { $seen = $true }
            if ($traceLocal -and $desktopJob) { $Protection.EnterLocal('DesktopJob') }
            if (-not $Cli -and (-not $desktopJob -or $desktopJob.GetActiveProcessCount() -eq 0) -and -not $running.Count -and ($Adopt -or ($started.HasExited -and $seen))) {
                # A formerly covered path might have disappeared from discovery, while its process is still open.
                Assert-GuardSessionProcessesGone $scope
                if ($Protection) { $Protection.MarkEnded() }
                if ($desktopJob) {
                    $desktopJob.StopAndConfirm(1000*$script:GuardShutdownConfirmSeconds)
                    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Desktop.StopAndConfirm', 'returned') }
                }
                break
            }
            if (-not $seen -and $clock.Elapsed.TotalSeconds -gt 15) {
                throw 'The Claude process could not be confirmed after startup.'
            }
            # A policy edit while waiting for either reader invalidates this poll.
            if ($traceLocal) { $Protection.EnterLocal('Rules') }
            try { $currentState = Read-GuardCensusPolicy $currentState $currentRules }
            catch { $liveCheck = 'PolicyChanged'; throw }
            # A completed binding and process check are both necessary before a checkpoint.
            if (!$earlyCheckpoint -and $Protection -and $firewallContract -and $Protection.PSObject.Methods['CheckLocalProgress']) {
                if ($traceLocal) { $Protection.EnterLocal('Binding') }
                $binding = Get-GuardLiveAdapterIpv4 $current.Vpn
                if ($Protection.PSObject.Methods['CheckLocalProgressLimited']) {
                    $Protection.CheckLocalProgressLimited($localPollStart, [string]$binding, [int]$current.Vpn.ifIndex, [string]$current.Vpn.InterfaceGuid, $creditBasis)
                } else {
                    $Protection.CheckLocalProgress($localPollStart, [string]$binding, [int]$current.Vpn.ifIndex, [string]$current.Vpn.InterfaceGuid)
                }
            }
            if (!$Protection) {
                # Standalone script fixtures without a protected job still need full coverage.
                Assert-GuardLiveCoverage $currentState $current $StudioStopRequested
            }
            if ($traceLocal) { $Protection.EnterLocal('Scope') }
            $state = $currentState
            $rules = $currentRules
            if ($needFullInventory) {
                $inventoryClock.Restart()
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
                $scopeUpdate = Update-GuardSessionScope $scope $running $current.Inventory $ownerSid $startedIdentity -Attach -SessionProof $sessionImages
                if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Update-GuardSessionScope', "count=$($scopeUpdate.Running.Count) addedRoot=$($scopeUpdate.AddedRoot)") }
                $running = $scopeUpdate.Running
                $addedRoot = $scopeUpdate.AddedRoot
            }
            # Entering a check is not a verdict. The watchdog may already have cut off the job.
            $liveCheck = 'LocalCheckFailed'
            if ($traceLocal) { $Protection.EnterLocal('Policy') }
            $currentPolicy = Get-GuardExitPolicy
            $policyChanged = (ConvertTo-Json -InputObject $currentPolicy -Compress) -cne (ConvertTo-Json -InputObject $exitPolicy -Compress)
            $exitChecked = $false
            if ($Protection) {
                $Protection.EnsureHealthy()
                if ($policyChanged -or -not $currentPolicy -or -not $currentPolicy.Enabled) {
                    $liveCheck = 'PolicyChanged'
                    throw 'The live exit policy changed. Start a new session to verify it.'
                }
                if ($traceLocal) { $Protection.EnterLocal('ConfirmBinding') }
                $uniqueBinding = $false
                $currentIpv4 = Get-GuardLiveAdapterIpv4 $current.Vpn ([ref]$uniqueBinding)
                $newSequence = $Protection.Sequence
                $probe = $Protection.LastVerified
                $exitChecked = $proofSequence -ne $newSequence
                $proofSequence = $newSequence
                if ($script:RecordGuardRun -and $exitChecked) {
                    [ClaudeGuardNative.GuardRunLog]::Write('LastVerified', "sequence=$newSequence present=$([bool]$probe)")
                }
            } elseif ($currentPolicy -and $currentPolicy.Enabled) {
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
            if($ParallelOwner -and $fingerprint -cne (Get-GuardAdmissionFingerprint $currentState $currentPolicy $zoneCheck.ExitTimeZone)){
                $liveCheck = 'PolicyChanged'
                throw 'Guard admission policy changed while a job was active.'
            }
            $liveCheck = 'TimeZoneChanged'
            if($ParallelOwner -and (Get-GuardStartupTimeZone $probe).TimeZoneStatus -ne 'Matched'){
                throw 'The machine time zone no longer matches the verified exit.'
            }
            $liveCheck = 'LocalCheckFailed'
            if ($Protection) {
                $Protection.ConfirmObservedLocal($localPollStart, [string]$currentIpv4, [int]$current.Vpn.ifIndex, [string]$current.Vpn.InterfaceGuid, [bool]($wokeByEvent -or $addedRoot), [bool]$uniqueBinding)
                if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('ConfirmLocal', "sample=$localPollStart") }
            }
            $exitPolicy = $currentPolicy
            $retryNow = $Protection -and $Protection.ExitRetryActive
            if (($Cli -or $running.Count) -and (-not $monitored -or $needFullInventory -or $exitChecked -or $policyChanged -or $addedRoot -or $retryShown -ne $retryNow)) {
                $monitored = $true
                $retryShown = $retryNow
                Publish-GuardMonitoring $current $running $probe $Adopt $retryNow
            }
            $context = $current
            if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
            # Slow Windows reads already occupy the poll interval. Do not add
            # another full second of idle time to a completed multi-second read.
            $tickWait = 1000
            if ($Protection) {
                $busyMs = 1000.0 * ([Diagnostics.Stopwatch]::GetTimestamp() - $localPollStart) / [Diagnostics.Stopwatch]::Frequency
                $tickWait = [int][Math]::Max(100.0,1000.0 - $busyMs)
            }
            if ($traceLocal) { $Protection.EnterLocal('Tick') }
            $wokeByEvent = Wait-GuardMonitorTick $watcher $tickWait
            if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::Write('Wait-GuardMonitorTick', "waitMs=$tickWait signalled=$wokeByEvent") }
        } while ($true)
        if ($Protection) { $Protection.EnsureHealthy() }
    } catch {
        $detectedAt = [Diagnostics.Stopwatch]::GetTimestamp()
        $cause = $_.Exception
        $guardOperationError = $_
        # Suppress advisory reports while a requested stop is being confirmed.
        # MarkEnded only updates the notification flag. Cutoff stays armed.
        if ($Protection -and $cause.Data['StudioStopRequested']) { $Protection.MarkEnded() }
        if ($Protection -and $Protection.Failure) {
            $rejected = $Protection.Rejected
            if ($liveCheck) {
                # Live exit evidence and the reason for cutoff come from the monitor.
                # An unrelated local failure does not create a failed exit probe.
                $cause = [InvalidOperationException]::new([string]$Protection.Failure)
                $cause.Data['GuardReason'] = $Protection.TripCauseName
            } elseif ($rejected) {
                $stage = if ($rejected.FailureStage) { [string]$rejected.FailureStage } elseif ($rejected.Ok) { 'Policy' } else { 'Deadline' }
                $cause = New-GuardExitFailure ([string]$Protection.Failure) $stage ([int]$rejected.Attempts) -Mismatch:([bool]$rejected.Ok) -AttemptHistory ([string]$rejected.AttemptHistory) -AttemptTiming ([string]$rejected.AttemptTiming)
                $cause.Data['ExitCheckedUtc'] = [string]$rejected.CheckedUtc
            } else {
                $cause = New-GuardExitFailure ([string]$Protection.Failure) 'Deadline'
            }
            if ($Protection.FirewallScopeMissing) { $cause.Data['NewProgramCoverageMissing'] = $true }
            $cause.Data['ProtectionTrip'] = [string]$Protection.ProtectionTrip
            if (!$liveCheck) {
                if ($cause.Data['ProtectionTrip'] -match '^(Local|Firewall|Binding|Monitor)') { $cause.Data['ExitStatus'] = 'Not checked' }
                $cause.Data['GuardReason'] = 'policy'
            }
        }
        if(-not $cause.Data.Contains('GuardReason')){$cause.Data['GuardReason']=$stageReason}
        $reason = $cause.Message
        $stopFailures = @()
        $guardStopError = $null
        $guardRootError = $guardScopeError = $null
        $handledRoot = $null
        if ($Protection -and $Protection.CutoffFailed) { $stopFailures += 'Emergency cutoff could not be verified.' }
        if ($cliJob) {
            try { $cliJob.StopAndConfirm(1000 * $script:GuardShutdownConfirmSeconds) }
            catch { $stopFailures += $_.Exception.Message; $guardStopError = $_ }
        } elseif ($desktopJob -and ($desktopJob.CreatedRoot -or $started)) {
            try {$desktopJob.StopAndConfirm(1000*$script:GuardShutdownConfirmSeconds)}
            catch { $stopFailures += $_.Exception.Message; $guardStopError = $_ }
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
            } catch { $stopFailures += $_.Exception.Message; $guardRootError = $_ }
        }
        if (-not $desktopJob -and $scopeArmed -and $scope.Count) {
            try { Stop-GuardSessionProcesses $scope $handledRoot }
            catch { $stopFailures += $_.Exception.Message; $guardScopeError = $_ }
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
        # Record the untouched caught error and actual shutdown return after enforcement.
        if ($script:RecordGuardRun) {
            if ($startupLock) {
                if ($cliJob -or ($desktopJob -and $scopeArmed)) { [ClaudeGuardNative.GuardRunLog]::Write('Resume', 'returned') }
                if ($Protection -and $liveCheck) { [ClaudeGuardNative.GuardRunLog]::Write('MarkLive', 'returned') }
                if ($Protection -and $liveCheck -eq 'LocalCheckFailed') { [ClaudeGuardNative.GuardRunLog]::Write('FirewallMonitor.Start', 'returned') }
            }
            if ($null -ne $cliWaited -and !$cliWaited) { [ClaudeGuardNative.GuardRunLog]::Write('Cli.WaitForExit', "returned=$cliWaited") }
            [ClaudeGuardNative.GuardRunLog]::ScriptErrorAt('Invoke-GuardNativeDesktop', $guardOperationError, [long]$detectedAt)
            if ($guardRootError) { [ClaudeGuardNative.GuardRunLog]::ScriptError('Stop-GuardRunningProcesses', $guardRootError) }
            if ($guardScopeError) { [ClaudeGuardNative.GuardRunLog]::ScriptError('Stop-GuardSessionProcesses', $guardScopeError) }
            if ($guardStopError) { [ClaudeGuardNative.GuardRunLog]::ScriptError('StopAndConfirm', $guardStopError) }
            elseif ($cliJob -or ($desktopJob -and ($desktopJob.CreatedRoot -or $started))) {
                [ClaudeGuardNative.GuardRunLog]::Write('StopAndConfirm', 'returned')
            }
            [ClaudeGuardNative.GuardRunLog]::Write('ShutdownStatus', [string]$shutdown)
        }
        if (!$Adopt -and !$liveCheck -and !$cause.Data['StudioStopRequested'] -and !$cause.Data['StartupStage']) {
            $cause.Data['StartupStage'] = $startupStage
        }
        if (!$liveCheck -and $admissionScan -gt 0 -and !$cause.Data['StudioStopRequested']) {
            # Cumulative checkpoints measured against the original scan start, never added together.
            $stamps = @($admissionContextDone, $admissionFirewallDone, $admissionProcessesDone, $detectedAt)
            $elapsed = foreach ($stamp in $stamps) {
                if ([long]$stamp -lt $admissionScan) { '-' } else {
                    [int][Math]::Min(999999.0, 1000.0 * ([long]$stamp - $admissionScan) / [Diagnostics.Stopwatch]::Frequency)
                }
            }
            $cause.Data['AdmissionTiming'] = $elapsed -join '/'
        }
        if ($Protection -and $liveCheck -and !$cause.Data['StudioStopRequested']) {
            # Keep all diagnostics after shutdown. Classify only structured indicators.
            if ($cause.Data['ProcessIdentityFailure']) { $liveCheck = 'ProcessIdentity' }
            elseif ($cause.Data['ProxyIssue'] -and $cause.Data['ProxyIssue'] -ne 'None') { $liveCheck = 'ProxyChanged' }
            elseif ($cause.Data['GuardReason'] -in 'firewall-coverage','firewall-read-denied') { $liveCheck = 'FirewallCoverage' }
            elseif ($cause.Data['Route'] -in 'Unverified','Disconnected') { $liveCheck = 'RouteChanged' }
            $Protection.ReportShutdown($shutdown, $liveCheck, $detectedAt, [string]$cause.Data['ProxyIssue'])
            if ($Protection.ProtectionTrip) { $cause.Data['ProtectionTrip'] = [string]$Protection.ProtectionTrip }
        }
        if ($cause.Data['StudioStopRequested'] -and -not $stopFailures.Count) {
            $answer = New-GuardResult $reason
            $answer.ExitCode = 130
            $answer.ShutdownStatus = $shutdown
            return $answer
        }
        $failure = Add-GuardFailureContext $reason $cause
        $failure.Data['ShutdownStatus'] = $shutdown
        if (-not $Adopt -and $state -and $state.OwnerSid -and $cause.Data['NewProgramCoverageMissing'] -and
            -not $cause.Data['ProcessIdentityFailure'] -and $shutdown -ne 'Unconfirmed') {
            $failure.Data['CanRepair'] = $true
            # Repeat only an admission that has not been handed over to the user. A CLI
            # may already have emitted output, so never replay a CLI that actually ran.
            $failure.Data['RetryAfterRepair'] = $shutdown -eq 'NotAttempted' -or
                (-not $Cli -and -not $monitored -and $desktopJob -and $shutdown -eq 'Confirmed')
        }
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
            if ($Protection) { $Protection.Dispose() }
            if ($watcher) { $watcher.Dispose() }
        } finally {
            try {
                if ($desktopImageProof) { $desktopImageProof.Dispose() }
                if ($processReader) { $processReader.Dispose() }
                if ($inventoryReader) { $inventoryReader.Dispose() }
                if ($sessionImages) { $sessionImages.Dispose() }
                if($ParallelOwner){$ParallelOwner.ClearJob()}
                # Close the kill-on-close handle before retiring a policy or touching a machine setting.
                if ($desktopJob) { $desktopJob.Dispose() }
                if ($cliJob) { $cliJob.Dispose() }
                elseif ($started) { $started.Dispose() }
                if($leaseTaken){
                    $end=Enter-GuardNativeMutex $script:GuardFirewallMutexName 45000
                    if(-not $end){throw 'Timed out acquiring shared time-zone cleanup lock; journal retained.'}
                    try {
                        if($zoneHold -and $studioShutdown -ne 'Unconfirmed'){[IO.File]::Delete($zoneHold)}
                        $ParallelOwner.LeavePolicyLease()
                        if($studioShutdown -ne 'Unconfirmed' -and -not $ParallelOwner.PeerSharesPolicy){Restore-GuardSessionZone}
                    }
                    finally {$end.ReleaseMutex();$end.Dispose()}
                } elseif($zoneStarted){Restore-GuardSessionZone}
            }
            catch {
                if ($StudioStopRequested) { $_.Exception.Data['ShutdownStatus'] = $studioShutdown }
                if (-not $failure) { throw }
                $message = $failure.Message + ' Windows time zone recovery failed. ' + $_.Exception.Message
                throw (Add-GuardFailureContext $message $failure)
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

function Start-GuardNativeCli([string]$Path, [string[]]$Arguments, $PendingFirst, $Handoff) {
    $command = Get-GuardNativeCliCommandLine $Arguments
    $job = [ClaudeGuardNative.CliProcessJob]::new()
    $jobPublished = $false
    try {
        # Sibling monitors can observe the suspended root as soon as Windows creates it.
        # Publish the empty job first so they can prove its membership before it resumes.
        if ($ParallelOwner) {
            $ParallelOwner.SetJob($job)
            $jobPublished = $true
        }
        $workingDirectory = if ($CliDirectory -or ($Protection -and $Protection.WorkspaceRequested)) {
            if (-not $Protection) { throw 'The requested CLI workspace cannot be verified.' }
            $Protection.ResolveWorkspace($CliDirectory)
        } else { (Get-Location).ProviderPath }
        $cliStage = 'Creation'
        $job.StartSuspended($Path, $command, $workingDirectory)
        $cliStage = 'Identity'
        $cliIdentity = Get-GuardStartedProcessIdentity $job.Root $Path
        if (-not $cliIdentity) {
            throw 'Windows did not verify the guarded CLI before startup.'
        }
        if ($Protection) {
            if ($Handoff) {
                try {
                    Complete-GuardSuspendedAdmission $Handoff $job $cliIdentity $state $exitPolicy $localIpv4 $firewallContract $true $fingerprint $StudioStopRequested $Protection -Cli
                } finally { $cliStage = $Handoff.Stage }
                $probe = $Handoff.Probe
                $verifiedLocalStart = $Handoff.Local
                $beforeSession = $Handoff.Context
                $PendingFirst = $Handoff.Pending
            }
            $cliStage = 'Freshness'
            Assert-GuardAdmissionProofFresh $probe $verifiedLocalStart
            $cliStage = 'Monitor'
            $Protection.Start($job, $exitPolicy, $localIpv4, [int]$beforeSession.Vpn.ifIndex, [string]$beforeSession.Vpn.InterfaceGuid, $probe, $verifiedLocalStart)
            $cliStage = 'Freshness'
            Assert-GuardAdmissionProofFresh $probe $verifiedLocalStart
            $Protection.EnsureHealthy()
        }
        $cliStage = 'Resume'
        if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
        [ClaudeGuardNative.WindowsLocationGate]::RequireDisabled()
        if ($Protection) {
            $Protection.WatchPendingFirst($PendingFirst)
            if ($Protection.ManagedAssistant) {
                try { $Protection.RequireAssistantRoom($true) }
                catch {
                    if ($_.Exception.GetBaseException().Data['GuardReason'] -eq 'assistant-capacity') {
                        $_.Exception.Data['GuardReason'] = 'assistant-capacity'
                    }
                    throw
                }
            }
            # Location and the handoff may have taken time. Check the owner's
            # stop request before the last monotonic gate, never after release.
            if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
            $Protection.RequireFreshResume()
        }
        elseif ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
        $job.Resume()
        return $job
    } catch {
        $failure = $_.Exception
        $cliStartError = $_
        $cliStopError = $null
        $cliStopped = $false
        if ($cliStage -and !$failure.Data['StudioStopRequested']) { $failure.Data['StartupStage'] = $cliStage }
        try {
            if ($job.CreatedRoot) {
                try {
                    $job.StopAndConfirm(1000 * $script:GuardShutdownConfirmSeconds)
                    $failure.Data['ShutdownStatus'] = 'Confirmed'
                    $cliStopped = $true
                } catch {
                    $cliStopError = $_
                    $failure = Add-GuardFailureContext ($failure.Message + ' ' + $_.Exception.Message) $failure
                    $failure.Data['ShutdownStatus'] = 'Unconfirmed'
                }
            }
        } finally {
            try { if ($jobPublished) { $ParallelOwner.ClearJob() } }
            finally { $job.Dispose() }
        }
        if ($script:RecordGuardRun) {
            if ($cliStage) { [ClaudeGuardNative.GuardRunLog]::Write('Cli.startupStage', $cliStage) }
            [ClaudeGuardNative.GuardRunLog]::ScriptError('Start-GuardNativeCli', $cliStartError)
            if ($cliStopError) { [ClaudeGuardNative.GuardRunLog]::ScriptError('Cli.StopAndConfirm', $cliStopError) }
            elseif ($cliStopped) { [ClaudeGuardNative.GuardRunLog]::Write('Cli.StopAndConfirm', 'returned') }
        }
        throw $failure
    }
}

# Read-only end-to-end timing of the installed authenticated Windows reader.
# Do not launch, contact an exit host, change time zones, or adopt a process.
function Test-GuardLocalMonitor {
    if (!$GuardPreparedFirewall -or !$Protection) { throw 'Use the installed ordinary-user console.' }
    if ([ClaudeGuardNative.ParallelRun]::DesktopPresentForUi() -or [ClaudeGuardNative.ParallelRun]::StudioPresentForUi()) {
        throw 'Wait for active Guard jobs to finish before the diagnostic.'
    }
    $saved = Read-GuardNativeState
    if (!$saved -or @($saved.Rules).Count -lt 32) { throw 'The installed rule inventory is too small for this measurement.' }
    $context = Get-GuardNativeContext ([string]$saved.VpnGuid) -CoverageOnly
    if (@(Get-GuardNativeClientProcesses $context.Inventory).Count) { throw 'The local measurement requires idle clients.' }
    $specs = @($context.Rules)
    if (![ClaudeGuardNative.PreparedFirewallReader]::TryCoverage([string[]]$saved.Rules,[string[]]$specs.Alias,
        [string[]]$specs.Program,[string[]]$specs.Package,[string[]]$specs.RemoteAddress,[bool[]]$specs.RequireEnforced)) {
        throw 'The full authenticated firewall verification did not pass.'
    }
    $last = @{}
    $times = @()
    $worst = 0
    $freq = [double][Diagnostics.Stopwatch]::Frequency
    $pending = $null
    foreach ($i in 0..7) {
        if ([ClaudeGuardNative.ParallelRun]::DesktopPresentForUi() -or [ClaudeGuardNative.ParallelRun]::StudioPresentForUi()) {
            throw 'A session started during measurement.'
        }
        $segmentNo = 1 + ($i % 2)
        $began = [Diagnostics.Stopwatch]::GetTimestamp()
        if ($i -eq 0) { $pending = Start-GuardCoverageRead $saved $context $null $segmentNo }
        if (!$pending) { throw 'The authenticated query could not be queued.' }
        $updated = Read-GuardNativeState
        if ($updated.OwnerSid -cne $saved.OwnerSid -or $updated.VpnGuid -ne $saved.VpnGuid -or
            (@($saved.Rules) -join '|') -cne (@($updated.Rules) -join '|')) { throw 'The firewall policy changed.' }
        if (@(Get-GuardNativeClientProcesses $context.Inventory -DetectNewWorkers).Count) { throw 'Client detected during measurement.' }
        $cached = if ($i % 3 -ne 1) { $context.Inventory }
        $live = Get-GuardNativeContext ([string]$updated.VpnGuid) -CoverageOnly -CachedInventory $cached
        if (!$cached -and @(Get-GuardNativeClientProcesses $live.Inventory -DetectNewWorkers).Count) { throw 'Application state changed.' }
        Assert-GuardLiveCoverage $updated $live $null $pending
        if ($pending.VerifiedStart -le 0) { throw "No authenticated segment response for pass $i." }
        $began = [Math]::Min([long]$began,[long]$pending.VerifiedStart)
        $now = [Diagnostics.Stopwatch]::GetTimestamp()
        $times += [int][Math]::Ceiling(1000*($now-$began)/$freq)
        if ($last.ContainsKey($segmentNo)) {
            $age = [int][Math]::Ceiling(1000*($now-$last[$segmentNo])/$freq)
            if ($age -gt $worst) { $worst = $age }
            if ($age -ge [ClaudeGuardNative.SessionProtection]::FirewallEvidenceMilliseconds) {
                throw "Local firewall group $segmentNo reached $age ms on pass $($i+1). Read times in ms: $($times -join ', ')."
            }
        }
        $last[$segmentNo] = $began
        $context = $live
        if ($i -lt 7) {
            $pending = Start-GuardCoverageRead $updated $live $null (3 - $segmentNo)
            Start-Sleep -Milliseconds 100
        }
    }
    $answer = New-GuardResult ("Eight authenticated checks in ms: " + ($times -join ', ') + ". Longest previous-start to next confirmation: $worst ms.")
    $answer.Firewall = 'Effective blocks verified'
    $answer
}

# Idle diagnostic. The observation owner cannot adopt or stop a process.
# This mode is never an admission result, a repair request or a login.
function Get-GuardDesktopEpoch {
    $earliest = [long]::MaxValue
    $sessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
    foreach ($item in [Diagnostics.Process]::GetProcessesByName('ChatGPT')) {
        try {
            if ($item.SessionId -ne $sessionId) { continue }
            if ($item.MainModule.FileName -notmatch '\\OpenAI\.(Codex|ChatGPT-Desktop)_[^\\]+\\app\\ChatGPT\.exe$') { continue }
            $earliest = [Math]::Min($earliest, $item.StartTime.ToUniversalTime().Ticks)
        } catch { continue } finally { $item.Dispose() }
    }
    if ($earliest -ne [long]::MaxValue) { return $earliest }
    return 0L
}

function Test-GuardStartupObservation([switch]$Sustained) {
    $step = 'Idle'
    $watcher = $null
    try {
        if (!$GuardPreparedFirewall -or !$Protection -or !$FirewallMonitor -or
            [ClaudeGuardNative.ParallelRun]::DesktopPresentForUi() -or [ClaudeGuardNative.ParallelRun]::StudioPresentForUi()) {
            throw 'The diagnostic only runs with idle clients.'
        }
        [Console]::WriteLine('BEGIN ' + [datetime]::UtcNow.ToString('o'))
        if (!$Sustained) {
            $epoch = Get-GuardDesktopEpoch
            if (!$epoch) { throw 'Open the desktop before arming the observer.' }
        }
        $FirewallMonitor.PreparePrimary()
        $step = 'Inventory'
        Assert-GuardNoDailyPolicy
        $saved = Read-GuardNativeState
        if (!$saved -or @($saved.Rules).Count -lt 32) { throw 'The segmented rule inventory is unavailable.' }
        $ctx = Get-GuardNativeContext ([string]$saved.VpnGuid) -CoverageOnly
        if (@(Get-GuardNativeClientProcesses $ctx.Inventory -DetectNewWorkers).Count) { throw 'Client detected.' }
        $seed = Get-GuardFirewallSeed $ctx.Inventory
        $contract = Get-GuardMonitorContract $saved $ctx
        $policy = Get-GuardExitPolicy
        $watcher = New-GuardNetworkWatcher
        if ($Protection -and $watcher) { $Protection.ObserveConnection($watcher) }
        $step = 'FirewallReader'
        $FirewallMonitor.RequirePrimaryReady($null)
        $step = 'InitialFirewall'
        $full = Start-GuardCoverageRead $saved $ctx $null 0
        if (!$full) { throw 'No prepared reader.' }
        $specs = @($ctx.Rules)
        $full.ReserveFallback(15000)
        if (!$full.Complete([string[]]$saved.Rules,[string[]]$specs.Alias,[string[]]$specs.Program,
            [string[]]$specs.Package,[string[]]$specs.RemoteAddress,[bool[]]$specs.RequireEnforced,$null) -or $full.VerifiedStart -le 0) {
            throw 'The initial authenticated proof was unavailable.'
        }
        # Repeat the two real reader stages used at admission before observing
        # a running monitor. The diagnostic has no client or shutdown handle.
        if ($Sustained) {
            $step = 'FirstGroup'
            $firstCheck = Start-GuardCoverageRead $saved $ctx $null 1
            if (!$firstCheck) { throw 'Initial reader unavailable.' }
            Assert-GuardLiveCoverage $saved $ctx $null $firstCheck
            if ($firstCheck.VerifiedStart -le 0) { throw 'First authenticated group unavailable.' }
            $step = 'SecondGroup'
            $secondCheck = Start-GuardCoverageRead $saved $ctx $null 2
            if (!$secondCheck) { throw 'Second reader unavailable.' }
        }
        $step = 'InitialExit'
        $localStart = [Diagnostics.Stopwatch]::GetTimestamp()
        $ip = Get-GuardAdapterIpv4 $ctx.Vpn
        $initial = Confirm-GuardSessionExit $policy $ip ([string]$saved.VpnGuid)
        $step = 'Arm'
        if ($Sustained) {
            $step = 'FinalGroup'
            Assert-GuardLiveCoverage $saved $ctx $null $secondCheck
            if ($secondCheck.VerifiedStart -le 0) { throw 'Second authenticated group unavailable.' }
            $Protection.ArmFirewallSegments($firstCheck.VerifiedStart,$secondCheck.VerifiedStart)
        } else {
            $Protection.ArmFirewallSegments($full.VerifiedStart,$full.VerifiedStart)
        }
        $Protection.Start($null,$policy,$ip,[int]$ctx.Vpn.ifIndex,[string]$ctx.Vpn.InterfaceGuid,$initial,$localStart)
        $queued = [Diagnostics.Stopwatch]::GetTimestamp()
        $first = Start-GuardCoverageRead $saved $ctx $null 1
        $Protection.MarkLive()
        $FirewallMonitor.Start($seed,$contract,$true,$first,$queued)
        $inventoryClock = [Diagnostics.Stopwatch]::StartNew()
        $duration = [Diagnostics.Stopwatch]::StartNew()
        $armed = $false
        $gone = $false
        $window = $null
        $changed = $false
        $confirmed = $false
        while ($duration.Elapsed.TotalMinutes -lt 20) {
            $step = 'Processes'
            $poll = [Diagnostics.Stopwatch]::GetTimestamp()
            $Protection.EnsureHealthy()
            $Protection.EnterLocal('Processes')
            if (@(Get-GuardNativeClientProcesses $ctx.Inventory -DetectNewWorkers).Count) { throw 'Client detected.' }
            $step = 'Rules'
            $Protection.EnterLocal('Rules')
            Assert-GuardNoDailyPolicy
            $updated = Read-GuardNativeState
            if (!$updated -or $updated.OwnerSid -cne $saved.OwnerSid -or $updated.VpnGuid -ne $saved.VpnGuid) { throw 'Binding changed.' }
            $refresh = $changed -or $inventoryClock.Elapsed.TotalSeconds -ge $script:GuardInventoryRefreshSeconds
            $cached = if (!$refresh) { $ctx.Inventory }
            $step = if ($refresh) { 'Inventory' } else { 'Route' }
            $Protection.EnterLocal($step)
            $ctx = Get-GuardNativeContext ([string]$updated.VpnGuid) -CoverageOnly -CachedInventory $cached
            if ($refresh) {
                if (@(Get-GuardNativeClientProcesses $ctx.Inventory -DetectNewWorkers).Count) { throw 'Client detected.' }
                $inventoryClock.Restart()
            }
            if ((Get-GuardMonitorContract $updated $ctx) -cne $contract) { throw 'Firewall requirements changed.' }
            $step = 'Policy'
            $Protection.EnterLocal('Policy')
            if ((ConvertTo-Json -InputObject (Get-GuardExitPolicy) -Compress) -cne (ConvertTo-Json -InputObject $policy -Compress)) { throw 'Policy changed.' }
            if ((Get-GuardStartupTimeZone $Protection.LastVerified).TimeZoneStatus -ne 'Matched') { throw 'Time zone changed.' }
            $Protection.ConfirmLocal($poll, (Get-GuardAdapterIpv4 $ctx.Vpn), [int]$ctx.Vpn.ifIndex, [string]$ctx.Vpn.InterfaceGuid, $changed)
            $step = 'Observe'
            $values = $Protection.ObservationCounters()
            $stamp = [datetime]::UtcNow
            $last = [string]$Protection.PreparedResult
            [Console]::WriteLine('SAMPLE ' + $stamp.ToString('o') + ' ' + ($values -join ',') + ' ' + $last)
            if ($Sustained) {
                if ([ClaudeGuardNative.ParallelRun]::DesktopPresentForUi() -or [ClaudeGuardNative.ParallelRun]::StudioPresentForUi()) { throw 'Session requested.' }
                if ($duration.Elapsed.TotalSeconds -ge 390) {
                    foreach ($index in 0,1,4,5) {
                        if ($values[$index] -lt 10) { throw 'Insufficient fresh observations.' }
                    }
                    $confirmed = $true
                    break
                }
            } elseif (!$armed -and $values[0] -gt 0 -and $values[1] -gt 0 -and $values[5] -gt 0) {
                if ((Get-GuardDesktopEpoch) -ne $epoch) { throw 'Desktop changed during warmup.' }
                $armed = $true
                $armedAt = $stamp.Ticks
                [Console]::WriteLine('ARMED ' + $stamp.ToString('o'))
            }
            if ($armed -and !$window) {
                $current = Get-GuardDesktopEpoch
                if (!$gone -and $current -ne $epoch) {
                    $gone = $true
                    [Console]::WriteLine('ORIGINAL_EXIT ' + $stamp.ToString('o'))
                }
                if ($gone -and $current -gt $armedAt) {
                    $atLaunch = $values
                    $replacement = $current
                    $window = [Diagnostics.Stopwatch]::StartNew()
                    [Console]::WriteLine('RESTART ' + [datetime]::new($current,[DateTimeKind]::Utc).ToString('o'))
                }
            }
            if ($window -and $window.Elapsed.TotalSeconds -ge 120) {
                $Protection.EnsureHealthy()
                if ((Get-GuardDesktopEpoch) -ne $replacement) { throw 'The replacement did not persist.' }
                foreach ($i in 0,1,4,5) {
                    if ($values[$i] -le $atLaunch[$i]) { throw 'Missing renewed evidence.' }
                }
                $confirmed = $true
                break
            }
            $Protection.EnterLocal('Tick')
            $spent = 1000.0 * ([Diagnostics.Stopwatch]::GetTimestamp() - $poll) / [Diagnostics.Stopwatch]::Frequency
            $changed = Wait-GuardMonitorTick $watcher ([int][Math]::Max(100.0,1000.0 - $spent))
        }
        if (!$confirmed) { throw 'Incomplete observation window.' }
        $Protection.FinishObservation()
        [Console]::WriteLine('SURVIVED ' + [datetime]::UtcNow.ToString('o'))
        New-GuardResult 'The idle observation completed.'
    } catch {
        [Console]::WriteLine('STOP ' + $step + ' ' + [datetime]::UtcNow.ToString('o') + ' ' + $_.Exception.GetBaseException().GetType().Name)
        throw
    } finally {
        if ($watcher) { $watcher.Dispose() }
    }
}

# This entry is bound only by the internal, isolated reader. No command-line dispatch.
if ($Mode -eq 'WatchFirewall') {
    try {
        if ([ClaudeGuardNative.MonitorPolicyReader]::Supports($script:GuardFolder, $script:GuardState)) {
            $script:GuardPolicyReader = [ClaudeGuardNative.MonitorPolicyReader]::new()
            $script:GuardMonitorModuleReady = $false
        }
        Invoke-GuardFirewallMonitor $FirewallSeed $FirewallContract $FirewallSegmented $FirewallFirst $FirewallQueued $StudioStopRequested
    } catch {
        if ((!$FirewallStandby -or $Protection.FirewallLanesActive) -and
            !$Protection.FirewallStopping -and !$StudioStopRequested.Invoke()) {
            $Protection.RejectFirewall([bool]$_.Exception.Data['NewProgramCoverageMissing'])
        }
        if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::ScriptError('WatchFirewall', $_) }
        throw
    } finally {
        $script:GuardPolicyReader = $null
        $script:GuardMonitorModuleReady = $false
        # The current reader alone owns the last set of live association handles.
        $script:GuardScopeBuilder = $null
        Clear-GuardVerifiedRuleMap
    }
    return
}

try {
    switch ($Mode) {
        'StatusMonitor' { Test-GuardLocalMonitor }
        'StatusStartup' { Test-GuardStartupObservation }
        'StatusEndurance' { Test-GuardStartupObservation -Sustained }
        'Status' { Get-GuardNativeStatus }
        'StatusCli' { Get-GuardNativeStatus -Cli }
        'StatusOverview' { Get-GuardNativeStatus -Overview }
        'Configure' { Set-GuardNativeProtection }
        'Repair' { Set-GuardNativeProtection -Repair }
        'Launch' { Invoke-GuardNativeDesktop -Zone $TimeZoneId }
        'LaunchCli' { Invoke-GuardNativeDesktop -Cli -Zone $TimeZoneId -Arguments $CliArguments -StudioStopRequested $StudioStopRequested }
        'Adopt' { Invoke-GuardNativeDesktop -Adopt }
        'Refresh' { Set-GuardNativeProtection -Refresh -Background:$ScheduledMaintenance }
        'RequestRefresh' { Request-GuardImmediateRefresh $RefreshConsolePath $StudioStopRequested }
        'RemoveRules' { Remove-GuardNativeProtection }
        'StopClaude' { Stop-GuardClaudeSessions }
        'VerifyFirewall' { Get-GuardNativeFirewallVerification }
    }
} catch {
    if ($script:RecordGuardRun) { [ClaudeGuardNative.GuardRunLog]::ScriptError('NativeGuard', $_) }
    $answer = New-GuardResult $_.Exception.Message
    $answer.Ok = $false
    if ($Mode -ne 'RequestRefresh') { $answer.Firewall = 'Unverified' }
    Set-GuardFailureDetails $answer $_.Exception
    $answer
}
