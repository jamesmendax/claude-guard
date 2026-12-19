#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'NativeSession.ps1')

$root = Join-Path ([IO.Path]::GetTempPath()) ('guard-zone-fixture-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$script:boot = 42L
$script:zone = 'Original'
function Get-GuardZoneBootId { $script:boot }
function Get-GuardSessionZoneJournal { Join-Path $root 'zone.json' }
function Get-GuardSessionZone { $script:zone }
function Assert-GuardSessionZone([string]$Id) {
    if ($Id -cnotin 'Original','Borrowed','Manual') { throw 'Unexpected test time zone.' }
}
function Set-GuardSessionZone([string]$Id) { $script:zone = $Id }
function Assert-RecoveryDeferred {
    try {
        Restore-GuardSessionZone
        throw 'Restored with an unconfirmed owner.'
    } catch {
        if ($_.Exception.Message -notlike '*deferred until*') { throw }
    }
    if ($script:zone -cne 'Borrowed') { throw 'Changed zone with an unconfirmed owner.' }
}

try {
    if (New-GuardZoneHold 'Studio31') { throw 'Created a hold without a journal.' }
    Start-GuardSessionZone 'Borrowed'
    try {
        New-GuardZoneHold 'Studio32'
        throw 'Accepted an invalid slot.'
    } catch {
        if ($_.Exception.Message -cne 'Unknown guarded time-zone owner.') { throw }
    }

    $desktop = New-GuardZoneHold -IsStudio $false
    $cli = New-GuardZoneHold -IsStudio $true
    if ($desktop -cne (Get-GuardZoneHoldName 'Desktop') -or $cli -cne (Get-GuardZoneHoldName 'Studio')) {
        throw 'The pre-upgrade Desktop or Studio fence name changed.'
    }
    $cliHolds = @(foreach ($slot in 1..31) { New-GuardZoneHold "Studio$slot" })
    $holds = @($desktop,$cli) + $cliHolds
    if (@($holds | Select-Object -Unique).Count -ne 33) { throw 'Guard owners share a time-zone fence.' }
    foreach ($hold in $holds) {
        if (-not [IO.File]::Exists($hold)) { throw "Missing owner fence $hold." }
    }

    # Owners confirm in a different order from their arrival. Studio31 did not report closure.
    [IO.File]::Delete($cli)
    [IO.File]::Delete($desktop)
    foreach ($hold in $cliHolds[0..29]) { [IO.File]::Delete($hold) }
    Assert-RecoveryDeferred
    $last = $cliHolds[30]
    if (-not [IO.File]::Exists($last)) { throw 'Discarded an unconfirmed owner fence.' }

    # A later boot also understands a legacy Studio fence left by an earlier build.
    $legacy = New-GuardZoneHold $true
    $script:boot = 43L
    Restore-GuardSessionZone
    if ($script:zone -cne 'Original' -or [IO.File]::Exists($legacy) -or [IO.File]::Exists($last) -or
        [IO.File]::Exists((Get-GuardSessionZoneJournal))) { throw 'Fresh-boot recovery failed.' }

    Start-GuardSessionZone 'Borrowed'
    $cli = New-GuardZoneHold 'Studio7'
    [IO.File]::Delete($cli)
    $script:zone = 'Manual'
    Restore-GuardSessionZone
    if ($script:zone -cne 'Manual' -or [IO.File]::Exists((Get-GuardSessionZoneJournal))) {
        throw 'Last-owner recovery overwrote a manual change or retained the journal.'
    }
    'PASS: 33 distinct holds, legacy fence compatibility, restart recovery, and manual time-zone preservation'
} finally {
    foreach ($file in [IO.Directory]::EnumerateFiles($root)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($root)
}
