#Requires -Version 5.1
param([Parameter(Mandatory=$true)][string]$ImageFile)
$ErrorActionPreference='Stop'
$asm=[Reflection.Assembly]::Load([IO.File]::ReadAllBytes([IO.Path]::GetFullPath($ImageFile)))
$sr=[IO.StreamReader]::new($asm.GetManifestResourceStream('NativeGuard.ps1'))
try { $body=$sr.ReadToEnd() } finally { $sr.Dispose() }
$tokens=$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($body,[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw 'Parse'}
$names=@('Read-GuardFreshStartupPair','Test-GuardPreparationAge','Complete-GuardAdmissionGroup','New-GuardStartupPair','Assert-GuardStudioRunActive','Get-GuardAdmissionReadStart')
foreach($name in $names) {
    $node=@($ast.FindAll({param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -ceq $name},$true))
    if($node.Count -ne 1){throw 'Missing function'}
    . ([scriptblock]::Create($node[0].Extent.Text))
}
if ([regex]::Matches($body,'= Read-GuardFreshStartupPair ').Count -ne 1) {throw 'Expected one renewal site'}
$script:RecordGuardRun=$false
function Require($ok,$why) {if (!$ok) {throw $why}}
function T([long]$ms) {100000L + [long]($ms * [Diagnostics.Stopwatch]::Frequency / 1000)}
function Assert-GuardFinalBinding { if ($script:bad -eq 'binding') {throw 'binding'} }
function Get-GuardNativeClientProcesses($inventory,[switch]$DetectNewWorkers) { if ($script:bad -eq 'client') {throw 'client'} }
function Get-GuardOwnedObservation($rows,[switch]$BeforeStart) {$rows}
function Start-GuardCoverageRead($s,$ctx,$stop,$segment) {
    $script:orders+=[string]$segment
    $stamp=[Diagnostics.Stopwatch]::GetTimestamp()
    if ($script:bad -eq 'stale') { $stamp-=22*[Diagnostics.Stopwatch]::Frequency }
    [pscustomobject]@{VerifiedStart=$stamp;Segment=$segment;Outcome='Verified'}
}
function Assert-GuardLiveCoverage($s,$ctx,$stop,$read) {
    if ($script:bad -eq 'denied'+$read.Segment) {throw $script:bad}
    if ($script:bad -eq 'stopped') { $read.Outcome='Stopped' }
}
function Get-GuardNativeContext([string]$vpn,[switch]$Cli) {
    $script:scans++
    @{Vpn='fixture';Cli=$Cli.IsPresent;Fingerprint=if ($script:bad -eq 'image') {'different'} else {'same'}}
}
function Get-GuardNativeFingerprint($ctx,[switch]$ForSession) {$ctx.Fingerprint}
function Get-GuardMonitorContract {if ($script:bad -eq 'scope') {'other'} else {'scope'}}
function Get-GuardLiveAdapterIpv4 {if ($script:bad -eq 'address') {'other'} else {'local'}}
$pair=@{A=(T 0); ADone=(T 4134); B=(T 4135); BDone=(T 26186)}
Require (!(Test-GuardPreparationAge $pair (T 26187))) 'Accepted 22051 ms'
$pair=@{A=(T 0); ADone=(T 10076); B=(T 10077); BDone=(T 22379)}
Require (Test-GuardPreparationAge $pair (T 22380)) 'Original timing'
Require (!(Test-GuardPreparationAge $pair (T 25000))) 'Late preparation'
$state=@{VpnGuid='fixture'}
foreach ($kind in 'desktop','cli','stale','binding','client','denied1','denied2','stopped','image','scope','address','cancel') {
    $script:orders='';$script:scans=0;$script:bad=$kind
    $caught=$false
    try {
        $stop=if ($kind -eq 'cancel') {[Func[bool]]{return $true}}
        $out=Read-GuardFreshStartupPair $state @{Fingerprint='same'} $null local ($kind -eq 'cli') scope $stop
    } catch { $caught=$true; $why=$_.Exception.Message }
    if ($kind -in 'desktop','cli') {
        Require (!$caught) "New read failed $why"
        Require ($script:orders -eq '12' -and $script:scans -eq 1 -and $out.Context.Cli -eq ($kind -eq 'cli') -and $out.Pair -and $out.Scan -gt 0) 'Renewal'
    } else {
        Require $caught "Accepted $kind"
        $message= switch ($kind) {
            'stale' {'New firewall checks are not fresh enough'}
            'stopped' {'firewall check was rejected or stopped'}
            'cancel' {'Studio requested a stop'}
            {$_ -in 'scope','address','image'} {'application or network scope changed'}
            default {$kind}
        }
        Require ($why -like "*$message*") "Unexpected error for $kind = $why"
        Require ($script:scans -le 1 -and $script:orders.Length -le 2) 'Repeated call'
    }
}
'PASS stale=22051 replacement=2 rejected=10'
