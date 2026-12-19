# A timezone change is a choice for an individual guarded session.
function Get-GuardExitWindowsTimeZone($Probe) {
    if (-not $Probe.Ok -or -not $Probe.PolicyAllowed) { return }
    # A country code is sufficient only where it identifies a single Windows time zone.
    $id = switch -CaseSensitive ([string]$Probe.Country) {
        'JP' { 'Tokyo Standard Time' }
        'SG' { 'Singapore Standard Time' }
        'KR' { 'Korea Standard Time' }
        'TW' { 'Taipei Standard Time' }
        'HK' { 'China Standard Time' }
        'GB' { 'GMT Standard Time' }
        'DE' { 'W. Europe Standard Time' }
        'FR' { 'Romance Standard Time' }
    }
    if ($id -and (Test-GuardSessionZoneInstalled $id)) { $id }
}

function Get-GuardSessionZone {
    $tool = Join-Path ([Environment]::SystemDirectory) 'tzutil.exe'
    $value = (& $tool /g | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $value) { throw 'Windows could not read the current time zone.' }
    $value
}

function Test-GuardSessionZoneInstalled([string]$Id) {
    $baseId = $Id -replace '_dstoff$', ''
    return @([TimeZoneInfo]::GetSystemTimeZones() | Where-Object Id -ceq $baseId).Count -gt 0
}

function Assert-GuardSessionZone([string]$Id) {
    if (-not (Test-GuardSessionZoneInstalled $Id)) {
        throw 'Select a Windows time zone from the installed list.'
    }
}

function Set-GuardSessionZone([string]$Id) {
    Assert-GuardSessionZone $Id
    $tool = Join-Path ([Environment]::SystemDirectory) 'tzutil.exe'
    & $tool /s $Id | Out-Null
    if ($LASTEXITCODE -ne 0 -or (Get-GuardSessionZone) -cne $Id) {
        throw 'The time-zone change could not be verified.'
    }
}

function Get-GuardSessionZoneJournal {
    $oldJournal = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ClaudeGuardNative\session-zone.json'
    if ([IO.File]::Exists($oldJournal)) { throw 'A previous Guard session still has a pending time-zone journal.' }
    'D:\GuardProfile\ClaudeGuardNative\session-zone.json'
}

# Only created when the first owner actually borrowed a machine time zone. A crash or
# inconclusive shutdown retains this fence until a different Windows boot proves no old job survived.
function Get-GuardZoneBootId {
    $os=Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime -ErrorAction Stop
    $n=([datetime]$os.LastBootUpTime).ToUniversalTime().Ticks
    if($n -le 0){throw 'Windows boot could not be identified for time-zone recovery.'}
    return $n
}
function Get-GuardZoneHoldName([Alias('IsStudio')][object]$Role) {
    if ($Role -is [bool]) {
        $Role = if ($Role) { 'Studio' } else { 'Desktop' }
    }
    if ($Role -isnot [string] -or $Role -cnotmatch '\A(?:Desktop|Studio(?:[1-9]|[12][0-9]|3[01])?)\z') {
        throw 'Unknown guarded time-zone owner.'
    }
    return "$(Get-GuardSessionZoneJournal).$($Role.ToLowerInvariant()).lifetime"
}
function New-GuardZoneHold([Alias('IsStudio')][object]$Role){
    $journal=Get-GuardSessionZoneJournal
    if(-not [IO.File]::Exists($journal)){return $null}
    $parent=Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($journal)) -Force -ErrorAction Stop
    if($parent.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe time-zone journal directory.'}
    $name=Get-GuardZoneHoldName $Role
    $boot=Get-GuardZoneBootId
    $bytes=[Text.Encoding]::ASCII.GetBytes([string]$boot)
    $stream=[IO.File]::Open($name,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
    return $name
}
function Assert-GuardZoneRecoverable {
    $roles = @('Desktop'; 'Studio'; foreach ($slot in 1..31) { 'Studio' + $slot.ToString([Globalization.CultureInfo]::InvariantCulture) })
    $boot = $null
    foreach ($role in $roles) {
        $name=Get-GuardZoneHoldName $role
        if(-not [IO.File]::Exists($name)){continue}
        $f=Get-Item -LiteralPath $name -Force -ErrorAction Stop
        if($f.Length -gt 40 -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unsafe time-zone recovery fence.'}
        $raw=[IO.File]::ReadAllText($name)
        [long]$old=0
        if ($null -eq $boot) { $boot = Get-GuardZoneBootId }
        if(-not [long]::TryParse($raw,[ref]$old) -or $old -le 0 -or $boot -le $old){
            throw 'A prior job closure is unconfirmed. Time-zone recovery is deferred until a fresh Windows boot.'
        }
        [IO.File]::Delete($name)
    }
}
function Restore-GuardSessionZone {
    $path = Get-GuardSessionZoneJournal
    if (-not [IO.File]::Exists($path)) { return }
    Assert-GuardZoneRecoverable
    $file = Get-Item -LiteralPath $path -Force
    if ($file.Length -gt 4096 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The pending time-zone recovery file could not be read safely.'
    }
    $saved = [IO.File]::ReadAllText($path) | ConvertFrom-Json
    if ($saved.Version -ne 1 -or -not $saved.Previous -or -not $saved.Applied) {
        throw 'The pending time-zone recovery file is incomplete.'
    }
    Assert-GuardSessionZone ([string]$saved.Previous)
    Assert-GuardSessionZone ([string]$saved.Applied)
    if ((Get-GuardSessionZone) -ceq [string]$saved.Applied) {
        Set-GuardSessionZone ([string]$saved.Previous)
    }
    [IO.File]::Delete($path)
}

function Start-GuardSessionZone([string]$Id) {
    Restore-GuardSessionZone
    if (-not $Id) { return }
    Assert-GuardSessionZone $Id
    $previous = Get-GuardSessionZone
    if ($previous -ceq $Id) { return }
    $path = Get-GuardSessionZoneJournal
    $folder = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
    if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'The session time-zone folder could not be used.'
    }
    $record = [pscustomobject]@{ Version = 1; Previous = $previous; Applied = $Id }
    $serialized = $record | ConvertTo-Json -Compress
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($serialized)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    Set-GuardSessionZone $Id
}
