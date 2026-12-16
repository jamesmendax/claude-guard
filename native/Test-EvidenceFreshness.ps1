#Requires -Version 5.1
[CmdletBinding()]
param([string]$ConsoleExe)

$ErrorActionPreference = 'Stop'
if (-not $ConsoleExe) { $ConsoleExe = Join-Path $PSScriptRoot '.build\ClaudeGuardNativeConsole-2.1.2.16-x64.exe' }
if ($PSVersionTable.PSEdition -ne 'Desktop') {
    $windowsPowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    & $windowsPowerShell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $PSCommandPath -ConsoleExe $ConsoleExe
    if ($LASTEXITCODE -ne 0) { throw "The Windows PowerShell tests exited with code $LASTEXITCODE." }
    return
}

$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $ConsoleExe).Path)
$resultType = $assembly.GetType('ClaudeGuardNative.GuardResult', $true)
$diagnosticsType = $assembly.GetType('ClaudeGuardNative.GuardDiagnostics', $true)
$export = $diagnosticsType.GetMethod('Export', [Reflection.BindingFlags]'Static, NonPublic')

function Assert-EvidenceCase([bool]$Condition, [string]$Description) {
    if (-not $Condition) { throw "FAIL: $Description" }
    Write-Output "PASS: $Description"
}

function Read-EvidenceReport($Result) {
    $report = Join-Path ([IO.Path]::GetTempPath()) ('guard-evidence-' + [guid]::NewGuid().ToString('N') + '.txt')
    try {
        $arguments = [object[]]::new(2)
        $arguments[0] = $report.PSObject.BaseObject
        if ($null -ne $Result) { $arguments[1] = $Result.PSObject.BaseObject }
        $null = $export.Invoke($null, $arguments)
        [IO.File]::ReadAllLines($report) | Select-Object -First 4
    } finally {
        [IO.File]::Delete($report)
    }
}

$result = [Activator]::CreateInstance($resultType, $true)
$result.CheckedUtc = '2025-01-03T10:32:59.5555555Z'
$result.ExitCheckedUtc = '2025-01-03T10:32:10.2222222Z'
$before = [DateTime]::UtcNow
$lines = @(Read-EvidenceReport $result)
$created = [DateTime]::ParseExact($lines[1].Substring('Created '.Length), 'O',
    [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
Assert-EvidenceCase ($created.Kind -eq [DateTimeKind]::Utc -and $created -ge $before -and $created -le [DateTime]::UtcNow) `
    'An exported report is dated at generation time.'
Assert-EvidenceCase ($lines[2] -ceq "Status checked UTC: $($result.CheckedUtc)" -and
    $lines[3] -ceq "Exit probe UTC: $($result.ExitCheckedUtc)") `
    'The exported report preserves the original status and older exit probe timestamps.'

$result.ExitCheckedUtc = $null
$lines = @(Read-EvidenceReport $result)
Assert-EvidenceCase ($lines[2] -ceq "Status checked UTC: $($result.CheckedUtc)" -and $lines[3] -ceq 'Exit probe UTC: Unknown') `
    'A missing exit probe time does not inherit the status timestamp.'

$result.CheckedUtc = 'Invalid timestamp'
$lines = @(Read-EvidenceReport $result)
Assert-EvidenceCase ($lines[2] -ceq 'Status checked UTC: Unknown' -and $lines[3] -ceq 'Exit probe UTC: Unknown') `
    'Malformed timestamps do not appear as verified evidence.'

$lines = @(Read-EvidenceReport $null)
Assert-EvidenceCase ($lines[2] -ceq 'Status checked UTC: Unknown' -and $lines[3] -ceq 'Exit probe UTC: Unknown') `
    'A report with no status snapshot records both timestamps as unknown.'
