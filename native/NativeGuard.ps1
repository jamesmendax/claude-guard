param(
    [ValidateSet('Status','StatusCli','StatusOverview','Configure','Repair','Launch','LaunchCli','Adopt','Refresh','RequestRefresh','RemoveRules','StopClaude','VerifyFirewall')][string]$Mode,
    [string]$TimeZoneId,
    [string[]]$CliArguments,
    [Action[System.Management.Automation.PSObject]]$OnMonitoringStarted,
    [Func[bool]]$StudioStopRequested,
    $ParallelOwner,
    [Diagnostics.Stopwatch]$AdmissionClock,
    [string]$RefreshConsolePath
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
                return (New-GuardResult 'The scheduled firewall refresh completed.')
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
    if ($loaded.Found) { $loaded.Policy }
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
    foreach ($field in @('ProxyIssue', 'ExitStatus', 'ExitFailureStage', 'ExitProbeAttempts', 'ExitAttemptHistory', 'ExitAttemptTiming', 'ProcessIdentityFailure', 'ShutdownStatus',
            'TimeZoneStatus', 'WindowsTimeZone', 'ExitTimeZone', 'ExitCheckedUtc', 'GuardReason',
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
    } catch {}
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

function Read-GuardNativeState([switch]$RequireAdministratorFile) {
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

function Get-GuardNativeDesktop($Inventory) {
    $paths = @($Inventory.DesktopPaths | Where-Object { (Split-Path -Leaf $_) -ieq 'Claude.exe' })
    foreach ($path in $paths) {
        if (-not (Test-GuardAnthropicSignature $path)) { continue }
        $registered = @($Inventory.Packages | Where-Object {
            $path.StartsWith($_.Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
        })
        if ($registered.Count -gt 1) { throw 'More than one Windows package matched Claude Desktop.' }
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
            $entry = @($apps | Where-Object {
                $_.GetAttribute('Id') -and
                    (Resolve-GuardManifestAppImage $package[0].InstallLocation ($_.GetAttribute('Executable'))) -ieq $path
            })
            if ($entry.Count -ne 1 -or @($apps | Where-Object { $_.GetAttribute('Id') -ceq $entry[0].GetAttribute('Id') }).Count -ne 1) {
                throw 'Windows did not expose a unique registered Claude Desktop application for this executable.'
            }
            $appId = "$family!$($entry[0].GetAttribute('Id'))"
            $packageFullName = [string]$package[0].PackageFullName
            try {
                $aliasName = Get-GuardManifestDesktopAlias $entry[0] $package[0].InstallLocation $path
                $launchAlias = Resolve-GuardDesktopExecutionAlias $family $aliasName
            } catch { $aliasIssue = $_.Exception.Message }
        }
        [pscustomobject]@{ Path = $path; AppId = $appId; PackageFullName = $packageFullName;
            PackageFamilyName = $family; LaunchAlias = $launchAlias; AliasIssue = $aliasIssue }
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
        [switch]$CoverageOnly, [switch]$Overview, [string[]]$RecordedPrograms) {
    if ($AllowVpnDown) {
        if (-not $Pin) { throw 'A saved VPN is required for background refresh.' }
        $vpn = Get-GuardPinnedVpnAdapter $Pin
    } else {
        Assert-GuardNoProxy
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
        try {
            $verifiedDesktop = Get-GuardNativeDesktop $inventory
            $Status.DesktopReady = -not $verifiedDesktop.AppId -or [bool]$verifiedDesktop.LaunchAlias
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
    if (-not $specifications.Count) { throw 'No Claude firewall coverage could be determined.' }
    [pscustomobject]@{ Vpn = $vpn; Adapters = $adapters; Inventory = $inventory; Desktop = $desktop; Rules = $specifications }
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
    [string[]]$names = @($State.Rules | ForEach-Object { ([string]$_).ToUpperInvariant() })
    [string[]]$knownAdapters = @($State.Adapters | ForEach-Object {
        ConvertTo-Json -Compress -InputObject @(([guid]$_.Guid).ToString('D'), ([string]$_.Alias).ToUpperInvariant())
    })
    [string[]]$currentAdapters = @($Context.Adapters | ForEach-Object {
        ConvertTo-Json -Compress -InputObject @(([guid]$_.InterfaceGuid).ToString('D'), ([string]$_.Name).ToUpperInvariant(),
            ([string]$_.Status).ToUpperInvariant(), [int]$_.ifIndex, ($_.Ipv4Present -ne $false))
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

function Assert-GuardNativeCoverage($State, $Context, [switch]$Direct, [switch]$IncludeEvidence, [Func[bool]]$MonitorStopRequested) {
    $script:GuardFirewallReaderProcessId = 0
    foreach ($adapter in $Context.Adapters) {
        if ($adapter.Ipv4Present -eq $false) { continue }
        if (-not @($State.Adapters | Where-Object { $_.Guid -eq "$($adapter.InterfaceGuid)" -and $_.Alias -eq $adapter.Name }).Count) {
            throw 'A network interface changed since the native rules were applied.'
        }
    }
    $checkingProfiles = $true
    try {
        if ($GuardPreparedFirewall) {
            if (-not $Direct -and -not $IncludeEvidence) {
                $specs = @($Context.Rules)
                # Typed columns preserve empty program/package scopes. A fresh worker reply
                # covers only this call. Any failure repeats the original checks locally.
                $accepted = [ClaudeGuardNative.PreparedFirewallReader]::TryCoverage([string[]]$State.Rules,
                    [string[]]$specs.Alias, [string[]]$specs.Program, [string[]]$specs.Package,
                    [string[]]$specs.RemoteAddress, [bool[]]$specs.RequireEnforced, $MonitorStopRequested)
                # A Studio stop during the read goes through the owning job's confirmed shutdown.
                # A lost or incomplete reply still requires the full local check.
                if ($MonitorStopRequested) { Assert-GuardStudioRunActive $MonitorStopRequested }
                if ($accepted) { return }
            }
            if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
                $module = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\Modules\NetSecurity\NetSecurity.psd1')
                Import-Module -Name $module -Global -ErrorAction Stop
            }
        }
        Assert-GuardProfiles
        $checkingProfiles = $false
        if ($IncludeEvidence) { return (Assert-GuardCoverage $Context.Rules @($State.Rules) -IncludeEvidence) }
        Assert-GuardCoverage $Context.Rules @($State.Rules) -MonitorStopRequested $MonitorStopRequested
    } catch {
        $readDenied = Test-GuardFirewallReadDenied $_
        if ($checkingProfiles) { $_.Exception.Data['FirewallRepairUnavailable'] = $true }
        if ($Direct -or $IncludeEvidence -or -not $readDenied -or (Test-GuardNativeAdministrator)) { throw }
        try {
            if (-not $State.OwnerSid) { throw 'The saved firewall policy does not identify its Windows user.' }
            if ('ClaudeGuardNative.FirewallVerification' -as [type]) {
                $membership = Get-GuardFirewallRequirements $Context.Rules
                if ([ClaudeGuardNative.FirewallVerification]::TryCheck((Get-GuardFirewallProof $State $Context $membership))) {
                    $script:GuardFirewallReaderProcessId = [ClaudeGuardNative.FirewallVerification]::LastApprovedReaderProcessId
                    return
                }
            }
        } catch {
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

function Assert-GuardLiveCoverage($State, $Context, [Func[bool]]$StopRequested) {
    try {
        Assert-GuardNativeCoverage $State $Context -MonitorStopRequested $StopRequested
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
            $desktopPaths = [string[]]@($inventory.DesktopProcessPaths | Where-Object { $_ })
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
    }
    $answer
}

function Save-GuardNativeState($State) {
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

function Set-GuardNativeProtection([switch]$Refresh, [switch]$Repair) {
    $keepVpn = $Refresh -or $Repair
    $writer = Enter-GuardNativeMutex $script:GuardFirewallMutexName
    if (-not $writer) { throw 'Another firewall setup is in progress.' }
    $session = $null
    try {
        $session = Enter-GuardAllSlots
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
            # One job may finish mid-snapshot. Retry individual identities below, where
            # a verified exit is distinguished from a still-live process with no owner.
            $peerOwnership = $null
        }
    }
    $index = -1
    foreach($r in $rowsArray) {
        $index++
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
    $answer.ExitStatus = if ($Probe) { 'Verified' } else { 'Disabled' }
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

function Invoke-GuardNativeDesktop([switch]$Cli, [string]$Zone, [string[]]$Arguments, [switch]$Adopt, [Func[bool]]$StudioStopRequested) {
    $wait = if ($AdmissionClock) {
        [int][Math]::Max(0L, [ClaudeGuardNative.GuardMutex]::ForegroundWaitMs - $AdmissionClock.ElapsedMilliseconds)
    } elseif ($ParallelOwner) { 30000 } else { 0 }
    $startupLock = Enter-GuardNativeMutex $script:GuardFirewallMutexName $wait
    if (-not $startupLock) {
        $busy = [InvalidOperationException]::new('A guarded session or firewall setup is already running.')
        $busy.Data['GuardReason']='capacity'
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
        if (-not $Adopt) { Assert-GuardStartupRegion }
        if ($Adopt) {
            $adoptionResult.RefreshTaskState = Get-GuardRefreshTaskState
            $adoptionResult.DesktopAutoStart = Test-GuardDesktopAutoStart
            $adoptionResult.DesktopAutoStartChecked = $true
        }
        Assert-GuardNoDailyPolicy
        $state = Read-GuardNativeState
        if (-not $state) { throw 'The native firewall rules need to be set up first.' }
        $ownerSid = if ($state.OwnerSid) { $state.OwnerSid } else { Get-GuardNativeOwner }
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
        $running = @(Get-GuardOwnedObservation @(Get-GuardNativeClientProcesses $context.Inventory) -BeforeStart)
        if (-not $Adopt -and $running.Count) {
            if ($ParallelOwner) {throw (New-ParallelOwnershipError 'An existing Claude process is outside the verified Guard jobs.')}
            throw 'Close the existing Claude session before opening a guarded one.'
        }
        if ($Adopt -and -not $running.Count) { return (Get-GuardNativeStatus -Overview) }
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
            $answer = New-GuardResult $_.Exception.Message
            $answer.Ok = $false
            $answer.CanRepair = $true
            Set-GuardFailureDetails $answer $_.Exception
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
        $beforeSession = Get-GuardNativeContext ([string]$state.VpnGuid) -Cli:$Cli -CoverageOnly:$Adopt
        Assert-GuardLiveCoverage $state $beforeSession $StudioStopRequested
        if ($exitPolicy -and $exitPolicy.Enabled -and (Get-GuardAdapterIpv4 $beforeSession.Vpn) -ne $localIpv4) {
            throw (New-GuardExitFailure 'The verified VPN IPv4 address changed during the exit check.' 'Bind' ([int]$probe.Attempts) `
                -AttemptHistory ([string]$probe.AttemptHistory))
        }
        $running = @(Get-GuardOwnedObservation @(Get-GuardNativeClientProcesses $beforeSession.Inventory) -BeforeStart)
        if ($Adopt) {
            if (-not $running.Count) { return (Get-GuardNativeStatus -Overview) }
            $externalCliSeen = $externalCliSeen -or (Test-GuardStandaloneCliPresent $running $beforeSession.Inventory)
            $scopeUpdate = Update-GuardSessionScope $scope $running $beforeSession.Inventory $ownerSid
            if (-not $scopeUpdate.Running.Count) { return (Get-GuardNativeStatus -Overview) }
        } else {
            if ($ParallelOwner -and $running.Count) {throw (New-ParallelOwnershipError 'An unowned Claude appeared before launch.')}
            if ($running.Count) { throw 'Claude opened while Guard was verifying the session.' }
            if ((Get-GuardNativeFingerprint $beforeSession -ForSession) -cne (Get-GuardNativeFingerprint $context -ForSession)) {
                throw 'The verified VPN or Claude application inventory changed before launch.'
            }
            $launchRegion = Get-GuardStartupRegion
            Assert-GuardStartupRegion $launchRegion
            $zoneCheck = Get-GuardStartupTimeZone $probe
            if ($zoneCheck.TimeZoneStatus -ne 'Matched') { throw (New-GuardTimeZoneFailure $zoneCheck) }
            $stageReason='unavailable'
            if($ParallelOwner -and -not $Cli){
                $desktopJob=[ClaudeGuardNative.CliProcessJob]::new()
                $ParallelOwner.SetJob($desktopJob)
            }
            if ($Cli) {
                if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
                $cliJob = Start-GuardNativeCli $context.Desktop.Path $Arguments
                $started = $cliJob.Root
            } elseif($desktopJob) {
                $launchImage = if ($context.Desktop.AppId) {
                    if (-not $context.Desktop.LaunchAlias -or -not (Test-GuardRegisteredExecutionAlias $context.Desktop.LaunchAlias)) {
                        throw 'The verified Windows execution alias disappeared before launch.'
                    }
                    $context.Desktop.LaunchAlias
                } else { $context.Desktop.Path }
                $desktopJob.StartSuspended($launchImage,'',(Get-Location).ProviderPath,$false)
                $started=$desktopJob.Root
            } else {
                if ($context.Desktop.AppId) { throw 'Packaged Claude Desktop cannot be launched without an atomic job.' }
                $started = Start-Process -FilePath $context.Desktop.Path -PassThru -ErrorAction Stop
            }
            if (-not $started) { throw 'Windows did not start the guarded process.' }
            if (-not $Cli) {
                $startedIdentity=Get-GuardStartedProcessIdentity $started $context.Desktop.Path
                if($desktopJob){
                    Assert-GuardSuspendedDesktopRegistration $desktopJob $context.Desktop $startedIdentity
                    $desktopJob.Resume()
                } elseif ($context.Desktop.AppId) {
                    # The guarded preflight already refuses packaged launch without an atomic job.
                    throw 'Packaged Claude Desktop cannot be launched without an atomic job.'
                }
            }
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
        $stageReason='policy'
        $rules = @($state.Rules) -join '|'
        $seen = $false
        $wokeByEvent = $false
        do {
            if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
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
            $running = @(Get-GuardOwnedObservation @(Get-GuardNativeClientProcesses $context.Inventory -DetectNewWorkers))
            # With a Desktop job, every returned process has verified membership, including CLI children.
            if (-not $Cli -and -not $desktopJob -and -not $externalCliSeen) { $externalCliSeen = Test-GuardStandaloneCliPresent $running $context.Inventory }
            if ($running.Count) { $seen = $true }
            if (-not $Cli -and (-not $desktopJob -or $desktopJob.GetActiveProcessCount() -eq 0) -and -not $running.Count -and ($Adopt -or ($started.HasExited -and $seen))) {
                # A formerly covered path might have disappeared from discovery, while its process is still open.
                Assert-GuardSessionProcessesGone $scope
                if($desktopJob){$desktopJob.StopAndConfirm(1000*$script:GuardShutdownConfirmSeconds)}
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
            if ($StudioStopRequested) { Assert-GuardStudioRunActive $StudioStopRequested }
            Assert-GuardLiveCoverage $currentState $current $StudioStopRequested
            $rules = $currentRules
            if ($needFullInventory) {
                $inventoryClock.Restart()
                $running = @(Get-GuardOwnedObservation @(Get-GuardNativeClientProcesses $current.Inventory -DetectNewWorkers))
                if (-not $Cli -and -not $desktopJob -and -not $externalCliSeen) { $externalCliSeen = Test-GuardStandaloneCliPresent $running $current.Inventory }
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
            if($ParallelOwner -and $fingerprint -cne (Get-GuardAdmissionFingerprint $currentState $currentPolicy $zoneCheck.ExitTimeZone)){throw 'Guard admission policy changed while a job was active.'}
            if($ParallelOwner -and (Get-GuardStartupTimeZone $probe).TimeZoneStatus -ne 'Matched'){
                throw 'The machine time zone no longer matches the verified exit.'
            }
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
        if(-not $cause.Data.Contains('GuardReason')){$cause.Data['GuardReason']=$stageReason}
        $reason = $cause.Message
        $stopFailures = @()
        $handledRoot = $null
        if ($cliJob) {
            try { $cliJob.StopAndConfirm(1000 * $script:GuardShutdownConfirmSeconds) }
            catch { $stopFailures += $_.Exception.Message }
        } elseif ($desktopJob -and ($desktopJob.CreatedRoot -or $started)) {
            try {$desktopJob.StopAndConfirm(1000*$script:GuardShutdownConfirmSeconds)}
            catch {$stopFailures += $_.Exception.Message}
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
        if (-not $desktopJob -and $scopeArmed -and $scope.Count) {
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
            if ($watcher) { $watcher.Dispose() }
        } finally {
            try {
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

function Start-GuardNativeCli([string]$Path, [string[]]$Arguments) {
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
        } finally {
            try { if ($jobPublished) { $ParallelOwner.ClearJob() } }
            finally { $job.Dispose() }
        }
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
        'RequestRefresh' { Request-GuardImmediateRefresh $RefreshConsolePath $StudioStopRequested }
        'RemoveRules' { Remove-GuardNativeProtection }
        'StopClaude' { Stop-GuardClaudeSessions }
        'VerifyFirewall' { Get-GuardNativeFirewallVerification }
    }
} catch {
    $answer = New-GuardResult $_.Exception.Message
    $answer.Ok = $false
    if ($Mode -ne 'RequestRefresh') { $answer.Firewall = 'Unverified' }
    Set-GuardFailureDetails $answer $_.Exception
    $answer
}
