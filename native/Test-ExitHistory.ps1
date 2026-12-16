# Documentation addresses in the fixtures are synthetic and do not identify a live exit.
#Requires -Version 5.1
[CmdletBinding()]
param([string]$ConsoleExe = (Join-Path $PSScriptRoot '.build\ClaudeGuardNativeConsole-2.1.2.16-x64.exe'))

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
        CheckedUtc = '2020-01-02T03:04:05.0000000Z'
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

$trip = 'Firewall1Expired exitAgeMs=900 localAgeMs=900 firewall1AgeMs=13000 firewall2AgeMs=900'
$failed = New-GuardExitFailure 'Simulated deadline' 'Deadline'
$failed.Data['ProtectionTrip'] = $trip
$failed.Data['ShutdownStatus'] = 'Confirmed'
$failed.Data['ExitStatus'] = 'Not checked'
$answer = New-GuardResult 'Simulated session'
$answer.Ok = $false
Set-GuardFailureDetails $answer (Add-GuardFailureContext 'Fixture' $failed)
$eventLine = Format-FixtureEvent $answer
if (!$eventLine.Contains("exitStage=Deadline exitAttempts=0 trip=$trip shutdown=Confirmed") -or
    $eventLine.Contains('exit=Probe failed')) {
    throw 'An expired firewall check did not retain its clock and ages.'
}
$answer.ProtectionTrip = 'ExitExpired exitAgeMs=13000 localAgeMs=25 firewall1AgeMs=-1 firewall2AgeMs=-1'
if (!(Format-FixtureEvent $answer).Contains("trip=$($answer.ProtectionTrip)")) { throw 'Unarmed segment clocks were lost.' }
foreach ($invalid in @(
    "$trip$([Environment]::NewLine)"
    "$trip 192.0.2.42"
    $trip.Replace('Firewall1Expired', 'Unexpected')
    $trip.Replace('13000', '1000000')
    $trip.Replace('900', 'C:\private')
)) {
    $answer.ProtectionTrip = $invalid
    $eventLine = Format-FixtureEvent $answer
    if ($eventLine.Contains('trip=') -or !$eventLine.Contains('shutdown=Confirmed')) { throw 'Invalid trip fields were logged.' }
}
$answer.Ok = $true
$answer.ProtectionTrip = $trip
if ((Format-FixtureEvent $answer).Contains('trip=')) { throw 'A successful event acquired an old cutoff.' }

# Only a real monitor supplies an ID. The result adapter cannot manufacture one.
$answer.Ok = $false
$answer.ExitStatus = "Private$([Environment]::NewLine)text"
$answer.ProxyIssue = 'C:\private'
$id = [guid]::NewGuid().ToString('N')
$answer | Add-Member NoteProperty TripId $id
$fixture = $readResult.Invoke($null, [object[]]@($answer))
$idField = $fixture.GetType().GetField('TripId', [Reflection.BindingFlags]'NonPublic,Instance')
$refusal = $formatEvent.Invoke($null, [object[]]@('LaunchCli', $fixture))
if ($refusal.Contains('live=') -or $refusal.Contains('tripId=') -or $refusal -match 'private') {
    throw 'A refusal forged a live identifier or logged untrusted text.'
}
$idField.SetValue($fixture, $id)
foreach ($origin in 'LaunchCli','Launch','Adopt') {
    foreach ($shutdown in 'Pending','Confirmed','Unconfirmed') {
        foreach ($code in 'FirewallCoverage','RouteChanged','ProxyChanged','ProcessIdentity','PolicyChanged','TimeZoneChanged','LocalCheckFailed','ExitUnverified') {
            $fixture.ProtectionTrip = $trip.Replace('Firewall1Expired',$code)
            $fixture.ShutdownStatus = $shutdown
            $line = $formatEvent.Invoke($null,[object[]]@($origin,$fixture))
            if (!$line.Contains(" $origin failed ") -or !$line.Contains(" trip=$code ") -or
                !$line.Contains(" live=1 tripId=$id shutdown=$shutdown") -or $line -match 'private') {
                throw 'Missing or unsafe live event fields.'
            }
        }
    }
}
$fixture.ShutdownStatus = 'NotAttempted'
if ($formatEvent.Invoke($null,[object[]]@('Launch',$fixture)).Contains('live=')) { throw 'Unattempted shutdown marked live.' }
$fixture.ShutdownStatus = 'Confirmed'
$fixture.Ok = $true
if ($formatEvent.Invoke($null,[object[]]@('Adopt',$fixture)).Contains('live=')) { throw 'Success marked live.' }

'Exit attempt history and cutoff diagnostics checks passed.'
