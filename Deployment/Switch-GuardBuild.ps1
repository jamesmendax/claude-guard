# Requires the pinned x64 installer host and embedded Windows PowerShell 5.1.
[CmdletBinding()]
param(
    [switch]$ElevatedStep,
    [switch]$VerifyOnly,
    [switch]$FinishUpgrade,
    [switch]$ReadinessOnly,
    [ValidatePattern('^[A-F0-9]{64}$')][string]$ExpectedScriptHash,
    [ValidatePattern('^S-1-[0-9-]+$')][string]$ExpectedSid,
    [int]$ExpectedSession = -1,
    [ValidatePattern('^[a-f0-9]{32}$')][string]$RequestId
)

$ErrorActionPreference = 'Stop'
if (!('GuardInstall.InstallHost' -as [type])) { throw 'Use Install-Guard.cmd to start the verified host.' }
$package = 'D:\GuardLab\Projects\Workspace\Guard-2.1.2.18'
$deployment = Join-Path $package 'Deployment'
$installer = Join-Path $deployment 'Switch-GuardBuild.ps1'
$programFiles = 'D:\Program Files'
$appRoot = Join-Path $programFiles 'Claude Guard Native'
$destination = Join-Path $appRoot '2.1.2.18'
$previousInstall = Join-Path $appRoot '2.1.2.17'
$state = Join-Path $appRoot 'State'
$tempPath = 'D:\GuardLab\Projects\temp'
$env:TEMP = $env:TMP = $env:TMPDIR = $env:DOTNET_CLI_HOME = $tempPath
$env:PSModuleAnalysisCachePath = 'NUL'
$env:POWERSHELL_TELEMETRY_OPTOUT = '1'
$version = '2.1.2.18'
$built = [ordered]@{
    'ClaudeGuardNative.exe' = 'ClaudeGuardNative-2.1.2-x64.exe'
    'ClaudeGuardNativeConsole.exe' = 'ClaudeGuardNativeConsole-2.1.2-x64.exe'
}
$pins = @{
    'ClaudeGuardNative.exe' = 'CEEC87B05093AD801B5914F15E7667216CD15B5C5148DB48FA8F6C2549A056C8'
    'ClaudeGuardNativeConsole.exe' = 'A43D19368466CDF7705854FD76C6594499E9D36F70559B7165A3C6592965C8BE'
}
$priorPins = @{
    'ClaudeGuardNative.exe' = '033F961541C7722364641003406003D36E35A6DC3BD569EB98A2E4FB9BA3C48D'
    'ClaudeGuardNativeConsole.exe' = 'E57AF1815393F027349BB152F380AE59CCA6C3E6433A40FF193E2A8341A92CE9'
}
$retirePins = @{
    'ClaudeGuardNative.exe' = 'D93BCCC5AD70535BC421F0DF175AA05C300CF3929DA341B08000EB6546790ABB'
    'ClaudeGuardNativeConsole.exe' = 'F344E5A43EC38F497B673F48A3F2B40A4AC27D586D4A98CC8654F73FF458180D'
}
$admins = 'S-1-5-32-544'
$trustedOwners = @('S-1-5-18', $admins)
$installerService = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$corePermissions = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'
$filePermissions = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)'

function Assert-LocalPath([string]$Path, [bool]$Directory) {
    if ($Path -cnotmatch '^D:\\' -or [IO.Path]::GetFullPath($Path) -cne $Path) {
        throw 'Expected an absolute local D: path.'
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.FullName -ine $Path -or $item.PSIsContainer -ne $Directory) {
        throw 'The installation path has an unexpected type.'
    }
    while ($item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'A path component is a junction or link.'
        }
        $item = if ($item -is [IO.FileInfo]) { $item.Directory } else { $item.Parent }
    }
}

function Assert-TrustedAcl([string]$Path, [bool]$Directory, [switch]$DriveRoot, [switch]$ProgramRoot) {
    Assert-LocalPath $Path $Directory
    $acl = Get-Acl -LiteralPath $Path
    $owners = $trustedOwners
    if ($ProgramRoot) { $owners += $installerService }
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $owners) {
        throw 'A protected path has an unexpected owner.'
    }
    $readRights = ([Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::Synchronize)
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $owners) { continue }
        $inheritOnly = $rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly
        if (($DriveRoot -or $ProgramRoot) -and $inheritOnly) { continue }
        if ($DriveRoot) {
            if ($rule.FileSystemRights -band (
                [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
                [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
                [Security.AccessControl.FileSystemRights]::TakeOwnership)) {
                throw 'The D: root ACL permits changing or removing protected children.'
            }
        } elseif ($rule.FileSystemRights -band (-bnot $readRights)) {
            throw 'A protected path allows unexpected write access.'
        }
    }
}

function Assert-InstallRoots {
    $volume = [IO.DriveInfo]::new('D:\')
    if (!$volume.IsReady -or $volume.DriveType -ne 'Fixed' -or $volume.DriveFormat -cne 'NTFS') {
        throw 'Expected a fixed local NTFS D: volume.'
    }
    Assert-TrustedAcl 'D:\' $true -DriveRoot
    Assert-TrustedAcl $programFiles $true -ProgramRoot
    Assert-TrustedAcl $appRoot $true
    Assert-TrustedAcl $state $true
    Assert-VerifiedPair $previousInstall $priorPins '2.1.2.17'
}

function Get-Digest([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Read-VerifiedBuild {
    $build = Join-Path $package 'Build'
    $manifest = Join-Path $build 'SHA256SUMS.txt'
    Assert-LocalPath $manifest $false
    if ((Get-Item -LiteralPath $manifest).Length -gt 4096) { throw 'Unexpected manifest size.' }
    $entries = [IO.File]::ReadAllLines($manifest)
    if ($entries.Count -ne $built.Count) { throw 'Expected exactly two executable checksums.' }
    $images = @{}
    foreach ($name in $built.Keys) {
        $pin = $pins[$name]
        if ($pin -cnotmatch '^[A-F0-9]{64}$' -or $entries -cnotcontains ($pin + '  ' + $built[$name])) {
            throw 'The build manifest does not match the pinned release.'
        }
        $path = Join-Path $build $built[$name]
        Assert-LocalPath $path $false
        if ((Get-Item -LiteralPath $path).Length -gt 3MB) { throw 'Unexpected executable size.' }
        $image = [IO.File]::ReadAllBytes($path)
        if ((Get-Digest $image) -cne $pin) { throw 'The executable does not match its pinned hash.' }
        Assert-FileVersion $path
        $images.Add($name, $image)
    }
    return $images
}

function Assert-FileVersion([string]$Path, [string]$ExpectedVersion = $version) {
    $metadata = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    $actual = '{0}.{1}.{2}.{3}' -f $metadata.FileMajorPart, $metadata.FileMinorPart,
        $metadata.FileBuildPart, $metadata.FilePrivatePart
    if ($actual -cne $ExpectedVersion) { throw 'The executable version does not match the pinned release.' }
}

function Assert-VerifiedPair([string]$Directory, [hashtable]$ExpectedPins = $pins, [string]$ExpectedVersion = $version) {
    Assert-TrustedAcl $Directory $true
    $items = @(Get-ChildItem -LiteralPath $Directory -Force)
    if ($items.Count -ne $built.Count) { throw 'The version directory contains unexpected files.' }
    foreach ($name in $built.Keys) {
        $path = Join-Path $Directory $name
        Assert-TrustedAcl $path $false
        if ((Get-Item -LiteralPath $path).Length -gt 3MB -or
            (Get-Digest ([IO.File]::ReadAllBytes($path))) -cne $ExpectedPins[$name]) {
            throw 'The existing executable pair differs from the pinned release.'
        }
        Assert-FileVersion $path $ExpectedVersion
    }
}

function Assert-Idle {
    $currentGui = Join-Path $previousInstall 'ClaudeGuardNative.exe'
    $currentHelper = Join-Path $previousInstall 'ClaudeGuardNativeConsole.exe'
    $legacyHelper = 'C:\Program Files\Claude Guard Native\2.1.2\ClaudeGuardNativeConsole.exe'
    $filter = "Name='Claude.exe' OR Name='ClaudeCode.exe' OR Name='Claude-Desktop.exe' OR Name='ClaudeDesktop.exe' OR Name='claude-code.exe' OR Name='cowork-svc.exe' OR Name='ClaudeGuardNative.exe' OR Name='ClaudeGuardNativeConsole.exe'"
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($process in @(Get-CimInstance -ClassName Win32_Process -Filter $filter)) {
        if ($process.Name -ieq 'cowork-svc.exe' -and $process.SessionId -eq 0) { continue }
        if ($process.Name -notin @('ClaudeGuardNative.exe', 'ClaudeGuardNativeConsole.exe')) {
            throw 'An active Claude process was found.'
        }
        if ($process.SessionId -ne $session -or !$process.ExecutablePath -or !$process.CommandLine) {
            throw 'A Guard process is active outside the expected desktop context.'
        }

        $path = $process.ExecutablePath
        $command = $process.CommandLine.Trim()
        $quoted = '"' + $path + '"'
        $acceptedGui = $path -ieq $currentGui -and $command -iin @($path, $quoted)
        $acceptedHelper = $path -iin @($currentHelper, $legacyHelper, (Join-Path $destination 'ClaudeGuardNativeConsole.exe')) -and
            $command -iin @("$path --prewarm-worker", "$quoted --prewarm-worker")
        if (!$acceptedGui -and !$acceptedHelper) {
            throw 'A Guard process other than the existing GUI or explicitly allowed idle helpers is active.'
        }
        if (!$seen.Add($path)) { throw 'More than one allowed Guard process is running from the same path.' }
    }
}

function Enter-InstallGates {
    $owned = [Collections.Generic.List[Threading.Mutex]]::new()
    try {
        foreach ($suffix in 'Installation', 'FirewallSetup', 'Session', 'Session-Studio') {
            $gate = [Threading.Mutex]::new($false, ('Global\ClaudeGuardNative' + $suffix))
            try {
                try { $held = $gate.WaitOne(0) }
                catch [Threading.AbandonedMutexException] {
                    $gate.ReleaseMutex()
                    throw 'A Guard lock was abandoned and requires review.'
                }
                if (!$held) { throw 'A Guard lock is held by another operation.' }
                $owned.Add($gate)
            } catch {
                $gate.Dispose()
                throw
            }
        }
        return ,$owned
    } catch {
        Exit-InstallGates $owned
        throw
    }
}

function Exit-InstallGates($Gates) {
    for ($index = $Gates.Count - 1; $index -ge 0; $index--) {
        try { $Gates[$index].ReleaseMutex() }
        finally { $Gates[$index].Dispose() }
    }
}

function New-ProtectedDirectory([string]$Path) {
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetSecurityDescriptorSddlForm($corePermissions)
    [void][IO.Directory]::CreateDirectory($Path, $security)
    Assert-TrustedAcl $Path $true
}

function Write-ProtectedPair([string]$Directory, $Images) {
    $security = [Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm($filePermissions)
    foreach ($name in $built.Keys) {
        $path = Join-Path $Directory $name
        $file = [IO.FileStream]::new($path, [IO.FileMode]::CreateNew,
            [Security.AccessControl.FileSystemRights]::FullControl, [IO.FileShare]::None,
            4096, [IO.FileOptions]::WriteThrough, $security)
        try {
            $bytes = $Images[$name]
            $file.Write($bytes, 0, $bytes.Length)
            $file.Flush($true)
        } finally { $file.Dispose() }
    }
    Assert-VerifiedPair $Directory
}

function Get-GuardMaintenanceTask {
    $service = New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $folder = $service.GetFolder('\')
    $task = $folder.GetTask('Claude Guard Native Refresh')
    $definition = $task.Definition
    if (!$task.Enabled -or $task.State -ne 3 -or $definition.Actions.Count -ne 1 -or
        $definition.Principal.RunLevel -ne 1 -or $definition.Principal.LogonType -ne 2 -or
        $definition.Triggers.Count -ne 2 -or $definition.Actions.Item(1).Type -ne 0) {
        throw 'Unexpected maintenance task or task is busy.'
    }
    $triggerSet = @(1,2 | ForEach-Object { $definition.Triggers.Item($_).Type } | Sort-Object)
    if (($triggerSet -join ',') -ne '1,9' -or !$definition.Triggers.Item(1).Enabled -or
        !$definition.Triggers.Item(2).Enabled) { throw 'Unexpected maintenance triggers.' }
    $account = $definition.Principal.UserId
    $owner = if ($account -match '^S-1-') { $account }
             else { ([Security.Principal.NTAccount]::new($account)).Translate([Security.Principal.SecurityIdentifier]).Value }
    if ($owner -cne $sid) { throw 'Unexpected task owner.' }
    $action = $definition.Actions.Item(1)
    if ($action.Arguments -cne '--refresh' -or $action.WorkingDirectory -notin @($previousInstall, $destination) -or
        $action.Path.Trim('"') -ine (Join-Path $action.WorkingDirectory 'ClaudeGuardNativeConsole.exe')) {
        throw 'Unexpected maintenance action.'
    }
    return [pscustomobject]@{ Service=$service; Folder=$folder; Definition=$definition; Task=$task; Directory=$action.WorkingDirectory }
}

function Complete-GuardDeployment {
    Assert-InstallRoots
    Assert-VerifiedPair $destination
    $oldest = Join-Path $appRoot '2.1.2.16'
    $hasOldest = Test-Path -LiteralPath $oldest -ErrorAction Stop
    if ($hasOldest) { Assert-VerifiedPair $oldest $retirePins '2.1.2.16' }
    Assert-Idle
    $current = Get-GuardMaintenanceTask
    if ($current.Directory -ine $destination) {
        $task = $current.Definition
        $action = $task.Actions.Item(1)
        $action.Path = Join-Path $destination 'ClaudeGuardNativeConsole.exe'
        $action.WorkingDirectory = $destination
        $user = $task.Principal.UserId
        # Update only the named existing task. Preserve its triggers, owner and settings.
        $null = $current.Folder.RegisterTaskDefinition('Claude Guard Native Refresh', $task, 36, $user, $null, 2, $null)
    }
    $reopened = Get-GuardMaintenanceTask
    if ($reopened.Directory -ine $destination) { throw 'Maintenance readback failed.' }
    Assert-Idle
    Assert-InstallRoots
    Assert-VerifiedPair $destination
    [GuardInstall.InstallHost]::VerifyDesktopUpdates()
    if ($hasOldest) {
        Assert-VerifiedPair $oldest $retirePins '2.1.2.16'
        foreach ($name in $built.Keys) {
            $expired = Join-Path $oldest $name
            Assert-TrustedAcl $expired $false
            if ((Get-Digest ([IO.File]::ReadAllBytes($expired))) -cne $retirePins[$name]) { throw 'Changed old executable.' }
        }
        Assert-Idle
        foreach ($name in $built.Keys) {
            $expired = Join-Path $oldest $name
            [IO.File]::Delete($expired)
        }
        [IO.Directory]::Delete($oldest,$false)
    }
    return 0
}

function Install-SideBySide($Images) {
    Assert-InstallRoots
    if (Test-Path -LiteralPath $destination -ErrorAction Stop) { Assert-VerifiedPair $destination; return 0 }
    $stage = Join-Path $appRoot ('InstallStage-' + $RequestId)
    if (Test-Path -LiteralPath $stage -ErrorAction Stop) { throw 'The installation staging name already exists.' }
    New-ProtectedDirectory $stage
    try {
        Write-ProtectedPair $stage $Images
        Assert-InstallRoots
        Assert-Idle
        [IO.Directory]::Move($stage, $destination)
        Assert-InstallRoots
        Assert-VerifiedPair $destination
        Assert-Idle
        [GuardInstall.InstallHost]::VerifyDesktopUpdates()
        return 11
    } finally {
        if ([IO.Directory]::Exists($stage)) {
            Assert-TrustedAcl $stage $true
            foreach ($name in $built.Keys) {
                $path = Join-Path $stage $name
                if ([IO.File]::Exists($path)) {
                    Assert-TrustedAcl $path $false
                    if ((Get-Digest ([IO.File]::ReadAllBytes($path))) -cne $pins[$name]) { throw 'Unrecognised staged file.' }
                    [IO.File]::Delete($path)
                }
            }
            [IO.Directory]::Delete($stage, $false)
        }
    }
}

function Request-Approval([string]$Id) {
    return [GuardInstall.InstallHost]::RequestApproval($Id)
}

if (![Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Use the x64 Guard installer host with Windows PowerShell 5.1 automation.'
}
Assert-LocalPath $tempPath $true
$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    $sid = $identity.User.Value
} finally { $identity.Dispose() }

if ($ElevatedStep) {
    if ($VerifyOnly -or $ReadinessOnly) { return 21 }
    if (!$isAdmin -or $session -le 0 -or $session -ne $ExpectedSession -or
        $sid -cne $ExpectedSid -or !$RequestId) { return 21 }
    try {
        Assert-Idle
        $gates = Enter-InstallGates
        try { Assert-Idle } catch { Exit-InstallGates $gates; throw }
    } catch { return 22 }
    try {
        [GuardInstall.InstallHost]::VerifyDesktopUpdates()
        $images = Read-VerifiedBuild
        if ($FinishUpgrade) { $workerResult = Complete-GuardDeployment }
        else { $workerResult = Install-SideBySide $images }
        if ($workerResult -in @(0,11)) {
            try { [GuardInstall.InstallHost]::VerifyDesktopUpdates() } catch { $workerResult = 24 }
        }
    } catch { $workerResult = 23 }
    finally { Exit-InstallGates $gates }
    return $workerResult
}

if ($isAdmin -or $session -le 0 -or !$ExpectedScriptHash -or $RequestId) {
    throw 'Run Install-Guard.cmd from the ordinary signed-in Windows desktop.'
}
Assert-LocalPath $installer $false
if ((Get-Digest ([IO.File]::ReadAllBytes($installer))) -cne $ExpectedScriptHash) {
    throw 'The installer does not match the launcher pin.'
}
Assert-InstallRoots
$null = Read-VerifiedBuild
[GuardInstall.InstallHost]::VerifyDesktopUpdates()
if ($ReadinessOnly) {
    Assert-Idle
    $null = Get-GuardMaintenanceTask
    Write-Host 'Ready. Verified D drive build, maintenance action, ACLs, prior installation, policy and idle state.'
    return 0
}
if ($VerifyOnly) {
    Assert-VerifiedPair $destination
    [GuardInstall.InstallHost]::VerifyVersionFolders($pins['ClaudeGuardNativeConsole.exe'])
    Write-Host "Verified the installed pair, prior version, build, permanent policy and worker protection."
    return 0
}
if (Test-Path -LiteralPath $destination -ErrorAction Stop) { Assert-VerifiedPair $destination }
if ($FinishUpgrade) {
    Assert-VerifiedPair $destination
    [GuardInstall.InstallHost]::VerifyVersionFolders($pins['ClaudeGuardNativeConsole.exe'])
    $null = Get-GuardMaintenanceTask
}
if (Test-Path -LiteralPath $state -ErrorAction Stop) { Assert-TrustedAcl $state $true }
Assert-Idle
$gates = Enter-InstallGates
try { Assert-Idle } finally { Exit-InstallGates $gates }
$id = [guid]::NewGuid().ToString('N')

if ($FinishUpgrade) { Write-Host 'Approve the Guard maintenance switch and retirement of the verified 2.1.2.16 pair.' }
else { Write-Host 'Approve the Guard installer to stage the pinned build on D.' }
$code = Request-Approval $id
$result = switch ($code) {
    0 { if ($FinishUpgrade) { 'Maintenance updated, immediate fallback kept' } else { 'Pinned pair already present' } }
    11 { 'Installed pinned pair' }
    20 { 'Administrator approval declined' }
    22 { 'Guard or Claude is active, or idle state could not be verified' }
    24 { 'Desktop policy readback failed. No policy was changed. Do not switch clients.' }
    23 { 'Installation stopped during path, build or write verification' }
    default { 'Administrator verification failed' }
}
$success = $code -in @(0, 11)
if ($success) {
    try {
        Assert-InstallRoots
        Assert-VerifiedPair $destination
        Assert-TrustedAcl $state $true
        if ($FinishUpgrade -and (Get-GuardMaintenanceTask).Directory -ine $destination) { throw 'Maintenance readback failed.' }
        Assert-Idle
        [GuardInstall.InstallHost]::VerifyVersionFolders($pins['ClaudeGuardNativeConsole.exe'])
    } catch {
        $success = $false
        $result = 'Independent readback failed. Review the installation and update protection before use'
    }
}
$record = [ordered]@{
    Version = $version
    MaintenanceSwitch = [bool]$FinishUpgrade
    Result = $result
    Target = $destination
    ProtectedStateVerified = $success
    PriorVersionVerified = $success
    Utc = [datetime]::UtcNow.ToString('o')
}
Assert-LocalPath $deployment $true
$receipt = Join-Path $deployment ('Install-' + $id + '.json')
$output = [IO.File]::Open($receipt, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try {
    $payload = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $record))
    $output.Write($payload, 0, $payload.Length)
    $output.Flush($true)
} finally { $output.Dispose() }
Write-Host ($result + '. Receipt at ' + $receipt)
if (!$success) { return 1 }
return 0
