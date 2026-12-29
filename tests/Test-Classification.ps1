#Requires -Version 5.1
param([Parameter(Mandatory=$true)][string]$ImageFile)
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
$assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes([IO.Path]::GetFullPath($ImageFile)))
$static = [Reflection.BindingFlags]'Static, Public, NonPublic'
$instance = [Reflection.BindingFlags]'Instance, Public, NonPublic'
$monitorType = $assembly.GetType('ClaudeGuardNative.SessionProtection', $true)
$causeType = $monitorType.GetNestedType('Cause', [Reflection.BindingFlags]::NonPublic)
$resultType = $assembly.GetType('ClaudeGuardNative.GuardResult', $true)
$probeType = $assembly.GetType('ClaudeGuardNative.ExitProbeResult', $true)
$diagnostics = $assembly.GetType('ClaudeGuardNative.GuardDiagnostics', $true)
$window = $assembly.GetType('ClaudeGuardNative.GuardMainWindow', $true)
$create = $monitorType.GetMethod('CreateObservation', $static)
$apply = $diagnostics.GetMethod('ApplyMonitorTrip', $static)
$describe = $diagnostics.GetMethod('LiveTripDescription', $static)
$format = $diagnostics.GetMethod('FormatTripFields', $static)
$formatHistory = $diagnostics.GetMethod('FormatTripLog', $static)
$issue = $window.GetMethod('OrbitTripIssue', $static)
$frequency = [Diagnostics.Stopwatch]::Frequency
$id = '00112233445566778899aabbccddeeff'

function Equal($actual, $expected, [string]$field) {
    if ($actual -cne $expected) { throw "$cause $shutdown $field expected=[$expected] actual=[$actual]" }
}
function Set-Field($target, [string]$name, $value) {
    $field = $target.GetType().GetField($name, $instance)
    $field.SetValue($target, [Management.Automation.LanguagePrimitives]::ConvertTo($value, $field.FieldType))
}
function Check-InterruptedStages($monitor, $result, [long]$cutoff) {
    $interrupted = $monitorType.GetProperty('InterruptedProbe', $instance)
    $stepField = $resultType.GetField('InterruptedStep', $instance)
    $frame = [Activator]::CreateInstance($interrupted.PropertyType, $true)
    Set-Field $frame 'Start' ($cutoff - $frequency)
    $interrupted.GetSetMethod($true).Invoke($monitor, [object[]]@($frame))
    $prefix = '2001-01-02T03:04:05.0000000Z Launch failed'
    $pending = $format.Invoke($null, [object[]]@($result))
    $result.ShutdownStatus = 'Confirmed'

    $stages = @(
        'Queue','Start','Bind','DNS','TCP','TLS','HTTP','Trace','Retry','Result',
        'Job','Processes','DesktopJob','Rules','Inventory','Route','Binding','ProcessRefresh',
        'Scope','Policy','ConfirmBinding','Tick','Dispatch','WaitTurn','QueueRead','Firewall','Approved',
        'DirectImport','DirectProfiles','DirectRules','DirectApplication','DirectAddress',
        'DirectInterface','DirectInterfaceType','DirectPort','DirectSecurity','DirectService','DirectValidate'
    )
    foreach ($stage in $stages) {
        Set-Field $frame 'Stage' $stage
        $apply.Invoke($null, [object[]]@($result, $monitor))
        $token = "0/$stage/1000"
        Equal ($stepField.GetValue($result)) $token 'raw stage token'
        $fields = $format.Invoke($null, [object[]]@($result))
        Equal ($fields.Contains(" interrupted=$token ")) $true 'compact stage token'
        $lines = [string[]]@(
            ($prefix + $pending),
            ('2001-01-02T03:04:06.0000000Z Launch failed' + $fields)
        )
        $history = $formatHistory.Invoke($null, [object[]]@($lines, $false))
        Equal ($history.Contains("In progress at cutoff    $stage   1.000 s")) $true 'retained stage'
        Equal ($history.Contains('Shutdown confirmed')) $true 'retained final shutdown'
        Equal ([regex]::Matches($history, 'In progress at cutoff').Count) 1 'merged history'
    }

    foreach ($token in '12/TLS/999999','0/ProcessRefresh/0') {
        $stepField.SetValue($result, $token)
        $fields = $format.Invoke($null, [object[]]@($result))
        Equal ($fields.Contains(" interrupted=$token ")) $true 'bounded stage token'
    }
    foreach ($token in '13/Processes/1000','00/Processes/1000','0/ProcessRefresh/-1',
            '0/ProcessRefresh/1000000','0/ProcessRefresh/1/2','0/ProcessRefreshExtra/1000',
            '0/processrefresh/1000','0/Unknown/1', ('0/Processes/1000' + [char]9), ('0/Processes/1000' + [char]10)) {
        $stepField.SetValue($result, $token)
        $fields = $format.Invoke($null, [object[]]@($result))
        Equal ($fields.Contains(' interrupted=')) $false 'malformed compact stage'
        $lines = [string[]]@("$prefix$pending interrupted=$token")
        $history = $formatHistory.Invoke($null, [object[]]@($lines, $false))
        Equal ($history.Contains('In progress at cutoff')) $false 'malformed retained stage'
    }
}
function Check-Trip([string]$cause, [string]$reason, [string]$ui, [string]$english, [string]$stage, [string]$shutdown) {
    $monitor = $create.Invoke($null, $null)
    $cutoff = [long](100 * $frequency)
    Set-Field $monitor 'tripCause' ([Enum]::Parse($causeType, $cause))
    Set-Field $monitor 'failure' 'Controlled offline observation'
    Set-Field $monitor 'tripTime' $cutoff
    Set-Field $monitor 'lastRemote' ($cutoff - $frequency)
    Set-Field $monitor 'lastLocal' ($cutoff - 2 * $frequency)
    Set-Field $monitor 'lastFirewallFirst' ($cutoff - 3 * $frequency)
    Set-Field $monitor 'lastFirewallSecond' ($cutoff - 4 * $frequency)
    $monitorType.GetProperty('TripId', $instance).GetSetMethod($true).Invoke($monitor, [object[]]@($id))
    $result = [Activator]::CreateInstance($resultType, $true)
    $result.ShutdownStatus = $shutdown
    $result.GuardReason = 'policy'
    $result.ExitStatus = 'Verified'
    $result.ExitFailureStage = 'Deadline'
    $result.ExitCheckedUtc = 'previous-admission'
    $result.ExitProbeAttempts = 3
    $result.ExitAttemptHistory = 'DNS.Timeout,DNS.Timeout,TLS.Verified'
    $result.ExitAttemptTiming = 'previous-attempts'
    $rejected = $cause -ceq 'ExitRejected'
    if ($rejected) {
        # A real product ExitProbeResult object with a synthetic policy rejection.
        $response = [Activator]::CreateInstance($probeType, $true)
        $response.Ok = $true
        $response.PolicyAllowed = $false
        $response.Attempts = 1
        $response.FailureStage = 'Policy'
        $response.AttemptHistory = 'Policy.Rejected'
        $response.AttemptTiming = '1/1:1/2/3/4/5/10'
        $response.CheckedUtc = '2001-01-02T03:04:05Z'
        $denial = $monitorType.GetMethod('CompanionDenial', $instance).Invoke($monitor, [object[]]@($response))
        Equal ($denial.ToString()) 'ExitRejected' 'native policy decision'
        Set-Field $monitor 'tripCause' $denial
        Set-Field $monitor 'rejected' $response
    }
    $apply.Invoke($null, [object[]]@($result, $monitor))
    $trip = "$cause exitAgeMs=1000 localAgeMs=2000 firewall1AgeMs=3000 firewall2AgeMs=4000"
    Equal $result.ProtectionTrip $trip 'ProtectionTrip'
    Equal ($resultType.GetField('TripId', $instance).GetValue($result)) $id 'TripId'
    Equal $result.GuardReason $reason 'GuardReason'
    Equal $result.ShutdownStatus $shutdown 'ShutdownStatus'
    Equal ([string]$result.ExitFailureStage) $stage 'ExitFailureStage'
    if ($rejected) {
        Equal $result.ExitStatus 'Policy mismatch' 'ExitStatus'
        Equal $result.ExitProbeAttempts $response.Attempts 'ExitProbeAttempts'
        Equal $result.ExitAttemptHistory $response.AttemptHistory 'ExitAttemptHistory'
        Equal $result.ExitAttemptTiming $response.AttemptTiming 'ExitAttemptTiming'
        Equal $result.ExitCheckedUtc $response.CheckedUtc 'ExitCheckedUtc'
    } else {
        $expectedStatus = if ($cause -ceq 'ExitExpired') { 'Probe failed' } else { 'Not checked' }
        Equal $result.ExitStatus $expectedStatus 'ExitStatus'
        Equal $result.ExitProbeAttempts 0 'ExitProbeAttempts'
        foreach ($key in 'ExitCheckedUtc','ExitAttemptHistory','ExitAttemptTiming') {
            Equal ([string]$result.$key) '' $key
        }
    }
    Equal ($issue.Invoke($null, [object[]]@($result.ProtectionTrip)).ToString()) $ui 'UI issue'
    Equal ($describe.Invoke($null, [object[]]@($result, $false))) $english 'English'
    $translated = $describe.Invoke($null, [object[]]@($result, $true))
    Equal ($translated -match '[\u3400-\u9fff]') $true 'Chinese description'
    $fields = $format.Invoke($null, [object[]]@($result))
    foreach ($required in " trip=$trip", " live=1 tripId=$id", " shutdown=$shutdown") {
        Equal ($fields.Contains($required)) $true $required
    }
    Equal ($fields.Contains(' exitStage=')) ($stage.Length -gt 0) 'logged exit stage'
    if ($cause -ceq 'LocalExpired' -and $shutdown -ceq 'Pending') {
        Check-InterruptedStages $monitor $result $cutoff
    }
    # Without the ID assigned by the native monitor, the same text cannot
    # qualify as a live incident in either language.
    $resultType.GetField('TripId', $instance).SetValue($result, $null)
    Equal ($describe.Invoke($null, [object[]]@($result, $false))) '' 'unbound description'
    Equal ($describe.Invoke($null, [object[]]@($result, $true))) '' 'unbound localized description'
}

$rows = @(
    @('LocalExpired','local-expired','LocalExpired','The local protection check did not finish in time.',''),
    @('Firewall1Expired','firewall1-expired','RuleExpired','Firewall check 1 did not finish in time.',''),
    @('Firewall2Expired','firewall2-expired','RuleExpired','Firewall check 2 did not finish in time.',''),
    @('ExitExpired','exit-expired','ExitExpired','The last verified exit was too old.','Deadline'),
    @('ExitRejected','exit-rejected','ExitMismatch','The exit changed or did not match the approved policy.','Policy')
)
$errors = [Collections.Generic.List[string]]::new()
foreach ($row in $rows) {
    foreach ($shutdown in 'Pending','Confirmed','Unconfirmed') {
        try { Check-Trip @row $shutdown }
        catch { $errors.Add($_.Exception.Message) }
    }
}
if ($errors.Count -gt 0) { throw ($errors -join [Environment]::NewLine) }
'PASS TripClassification causes=5 shutdownStates=3 cases=15'
