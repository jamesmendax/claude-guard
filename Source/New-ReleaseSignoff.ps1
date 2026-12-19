#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory)][string]$ReportPath,
    [ValidateSet('Pass', 'Fail', 'NotRun')][string]$WindowsPowerShell = 'NotRun',
    [ValidateSet('Pass', 'Fail', 'NotRun')][string]$PowerShell7 = 'NotRun',
    [ValidateSet('Pass', 'Fail', 'NotRun')][string]$VpnDisconnect = 'NotRun',
    [ValidateSet('Pass', 'Fail', 'NotRun')][string]$VpnReconnect = 'NotRun',
    [ValidateSet('Pass', 'Fail', 'NotRun')][string]$ClaudeUpdate = 'NotRun',
    [ValidateSet('Pass', 'Fail', 'NotRun')][string]$TimeZoneRecovery = 'NotRun',
    [ValidateSet('Pass', 'Fail', 'NotRun')][string]$ProxyDiagnostics = 'NotRun',
    [string]$Evidence = ''
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$commit = git -C $repo rev-parse --verify HEAD
if ($LASTEXITCODE -ne 0) { throw 'Could not identify the release source commit.' }
$changes = git -C $repo status --porcelain
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the release source checkout.' }
$sourceStatus = if ($changes) { 'Fail' } else { 'Pass' }

$package = Join-Path $PSScriptRoot '.build'
$manifest = Join-Path $package 'SHA256SUMS.txt'
$packageEvidence = @()
try {
    $manifestLines = @(Get-Content -LiteralPath $manifest)
    foreach ($name in @("ClaudeGuardNative-$Version-x64.exe", "ClaudeGuardNativeConsole-$Version-x64.exe")) {
        $file = Get-Item -LiteralPath (Join-Path $package $name)
        $expected = @($manifestLines | Where-Object { $_ -match ('^[0-9a-f]{64}\s+' + [regex]::Escape($name) + '$') })
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        if ($file.VersionInfo.FileVersion -ne "$Version.0" -or $expected.Count -ne 1 -or $hash -ne ($expected[0] -split '\s+', 2)[0]) {
            throw "Version or checksum mismatch for $name."
        }
        $packageEvidence += "$hash  $name"
    }
    $packageStatus = 'Pass'
} catch {
    $packageStatus = 'Fail'
    $packageEvidence += $_.Exception.Message
}

$checks = [ordered]@{
    'Clean source checkout' = $sourceStatus
    'Portable package checksums and versions' = $packageStatus
    'Offline tests (Windows PowerShell 5.1)' = $WindowsPowerShell
    'Offline tests (PowerShell 7)' = $PowerShell7
    'Live VPN disconnect' = $VpnDisconnect
    'Live VPN reconnect' = $VpnReconnect
    'Live Claude update' = $ClaudeUpdate
    'Live time-zone recovery' = $TimeZoneRecovery
    'Live proxy diagnostics' = $ProxyDiagnostics
}
$recordedResults = @($checks.Values | Select-Object -Skip 2 | Where-Object { $_ -ne 'NotRun' })
$hasEvidence = -not [string]::IsNullOrWhiteSpace($Evidence)
$decision = if (($checks.Values -contains 'Fail') -or ($checks.Values -contains 'NotRun') -or -not $hasEvidence) {
    'HOLD'
} else {
    'READY'
}

$report = @(
    'Claude Guard Native Release Sign-off'
    "Version: $Version"
    "Source commit: $commit"
    "Timestamp (UTC): $([DateTime]::UtcNow.ToString('o'))"
    "Decision: $decision"
    ''
)
$report += @($checks.GetEnumerator() | ForEach-Object { '{0}: {1}' -f $_.Key, $_.Value })
$report += @('', 'Package evidence:') + $packageEvidence
if ($hasEvidence) {
    $report += @('', 'Test evidence references:', $Evidence)
} elseif ($recordedResults.Count -gt 0) {
    $report += @('', 'Test evidence references are required for recorded results.')
}
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportPath)
[IO.File]::WriteAllLines($path, [string[]]$report, [Text.UTF8Encoding]::new($false))
Write-Output "$decision - $path"
if ($decision -eq 'HOLD') { exit 1 }
