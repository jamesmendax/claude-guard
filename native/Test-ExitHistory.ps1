#Requires -Version 5.1
[CmdletBinding()]
param([string]$ConsoleExe = (Join-Path $PSScriptRoot '.build\ClaudeGuardNativeConsole-2.0.16-x64.exe'))

$ErrorActionPreference = 'Stop'

if ($PSVersionTable.PSEdition -ne 'Desktop') {
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    & $windowsPowerShell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $PSCommandPath -ConsoleExe $ConsoleExe
    if ($LASTEXITCODE -ne 0) { throw "Windows PowerShell tests exited with code $LASTEXITCODE." }
    return
}

if (-not (Test-Path -LiteralPath $consoleExe -PathType Leaf)) {
    throw "Build Native Guard first (missing $consoleExe)."
}

$assembly = [Reflection.Assembly]::LoadFrom($consoleExe)
$methods = [Reflection.BindingFlags]'Static,NonPublic'
$readResult = $assembly.GetType('ClaudeGuardNative.GuardEngine').GetMethod('ReadResult', $methods)
$formatEvent = $assembly.GetType('ClaudeGuardNative.GuardDiagnostics').GetMethod('FormatEvent', $methods)

# Load only data-conversion functions. The probe is supplied entirely by the fixture.
$nativeScript = Join-Path $PSScriptRoot 'NativeGuard.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($nativeScript, [ref]$null, [ref]$null)
$names = 'New-GuardResult', 'New-GuardExitFailure', 'Set-GuardFailureDetails', 'Add-GuardFailureContext', 'Confirm-GuardSessionExit'
$functions = $ast.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $names
}, $false)
. ([scriptblock]::Create(($functions.Extent.Text -join [Environment]::NewLine)))

$history = 'DNS.Timeout,TCP.Reset,TLS.Transport,TLS.Authentication,Policy.Rejected'
$timing = '0/0:6000/-1/-1/-1/-1/6000,1/2:4/5/-1/-1/-1/9,2/2:5/15/5980/-1/5980/6000,1/2:5/8/20/-1/5987/33,2/2:5/8/20/10/5987/43'
function Invoke-GuardExitCheck {
    [pscustomobject]@{
        PolicyAllowed = $false
        Ok = $true
        Message = 'Fixture error 192.0.2.42'
        FailureStage = 'Policy'
        Attempts = 5
        AttemptHistory = $history
        AttemptTiming = $timing
        CheckedUtc = '2026-12-06T14:14:02.0000000Z'
    }
}

$answer = New-GuardResult 'Fixture monitor failure'
$answer.Ok = $false
try {
    $null = Confirm-GuardSessionExit @{ Enabled = $true } '192.0.2.10' 'fixture'
    throw 'Expected the fixture policy to reject the exit.'
} catch {
    $wrapped = Add-GuardFailureContext 'Fixture monitor failure' $_.Exception
    Set-GuardFailureDetails $answer $wrapped
}

function Format-FixtureEvent($Answer) {
    $result = $readResult.Invoke($null, [object[]]@($Answer))
    $formatEvent.Invoke($null, [object[]]@('Launch', $result))
}

$eventLine = Format-FixtureEvent $answer
if (-not $eventLine.Contains("exitStage=Policy exitAttempts=5 exitHistory=$history exitTiming=$timing") -or
    $eventLine.Contains('192.0.2.42')) {
    throw 'The diagnostic event did not preserve the complete allowlisted history from the wrapped probe failure.'
}

foreach ($invalid in @(
    'TLS.Unknown'
    'invalid.Timeout'
    "TLS.Timeout$([Environment]::NewLine)"
    "$history,HTTP.Timeout"
    'TLS.Timeout,192.0.2.42'
)) {
    $answer.ExitAttemptHistory = $invalid
    $eventLine = Format-FixtureEvent $answer
    if ($eventLine.Contains('exitHistory=') -or -not $eventLine.Contains('exitAttempts=5')) {
        throw 'An invalid history was logged or removed the existing attempt count.'
    }
}

$answer.ExitAttemptHistory = $history
foreach ($invalid in @(
    "$timing,0/0:6000/-1/-1/-1/-1/6000"
    '1/1:1/2/3/4/6000/1000000'
    '1/1:1/2/3/4/6000/192.0.2.42'
    "1/1:1/2/3/4/6000/6007$([Environment]::NewLine)"
)) {
    $answer.ExitAttemptTiming = $invalid
    $eventLine = Format-FixtureEvent $answer
    if ($eventLine.Contains('exitTiming=') -or -not $eventLine.Contains("exitHistory=$history")) {
        throw 'An invalid timing was logged or removed the existing attempt history.'
    }
}

$answer.ExitAttemptTiming = $timing
$answer.Ok = $true
if ((Format-FixtureEvent $answer).Contains('exitTiming=')) { throw 'A successful check logged detailed attempt timings.' }
$answer.Ok = $false
$answer.PSObject.Properties.Remove('ExitAttemptHistory')
$answer.PSObject.Properties.Remove('ExitAttemptTiming')
$eventLine = Format-FixtureEvent $answer
if ($eventLine.Contains('exitHistory=') -or $eventLine.Contains('exitTiming=') -or -not $eventLine.Contains('exitAttempts=5')) {
    throw 'The formatter changed existing diagnostic fields when history was absent.'
}

'Exit attempt history checks passed.'
