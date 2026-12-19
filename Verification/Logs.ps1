param([string]$AssemblyPath,[string]$Scratch,[string]$TestImage)
$ErrorActionPreference='Stop'
$a=[Reflection.Assembly]::LoadFrom($AssemblyPath)
$r=[IO.StreamReader]::new($a.GetManifestResourceStream('NativeGuard.ps1'))
try { $code=$r.ReadToEnd() } finally { $r.Dispose() }
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($code,[ref]$null,[ref]$errors)
if($errors.Count){throw $errors[0]}
$functions=$ast.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst]},$false)
. ([scriptblock]::Create(($functions.Extent.Text -join [Environment]::NewLine)))
$flags=[Reflection.BindingFlags]'Static,NonPublic'
$read=$a.GetType('ClaudeGuardNative.GuardEngine').GetMethod('ReadResult',$flags)
$diag=$a.GetType('ClaudeGuardNative.GuardDiagnostics')
$format=$diag.GetMethod('FormatEvent',$flags)
$render=$diag.GetMethod('FormatTripLog',$flags)
function Show([string]$Line,[bool]$Zh=$false){
    $args2=[object[]]::new(2)
    $args2[0]=[string[]]@($Line)
    $args2[1]=$Zh
    $render.Invoke($null,$args2)
}
$steps='Admission','Region','Policy','Inventory','Ownership','Firewall','Exit','TimeZone','Local','Binding','Creation','Identity','Package','Freshness','FirewallAge','Monitor','Resume','RenewPolicy','RenewLocal','RenewExit','RenewFirewall1','RenewFirewall2','RenewFirewall','RenewOwnership','RenewTimeZone'
foreach($name in $steps) {
    $e=[InvalidOperationException]::new('PrivateMessage')
    $e.Data['StartupStage']=$name
    $e.Data['AdmissionTiming']='4160/4214/5461/7052'
    $e.Data['ShutdownStatus']='Confirmed'
    $result=New-GuardResult
    $result.Ok=$false
    Set-GuardFailureDetails $result (Add-GuardFailureContext 'PrivateDetails' $e)
    $arg=[object[]]::new(1)
    $arg[0]=[psobject]$result
    $value=$read.Invoke($null,$arg)
    $line=$format.Invoke($null,@('Launch',$value)).Trim()
    $visible=Show $line
    if($line -notlike "* startupStage=$name *" -or $line -match 'Private' -or $visible -notmatch 'Startup step' -or
        $visible -match 'not recorded|Private' -or $visible -notmatch '7052' -or (Show $line $true) -notmatch '7052') {
        throw "Missing or unsafe stage $name. $line $visible"
    }
}
$value.ShutdownStatus=''
$value.AdmissionTiming=''
$entry=$format.Invoke($null,@('Launch',$value)).Trim()
if((Show $entry) -notmatch 'Startup step' -or (Show $entry) -match 'Shutdown') {throw 'Missing early refusal'}
foreach($bad in 'Unlisted','Policy hello','Exit=Private','Identity/More','policy') {
    $value.StartupStage=$bad
    if($format.Invoke($null,@('Launch',$value)) -match 'startupStage=|Private'){throw 'Unknown stage logged'}
}
$value.StartupStage='Exit'
if($format.Invoke($null,@('Status',$value)) -match 'startupStage='){throw 'Status tagged as startup'}
$value.Ok=$true
if($format.Invoke($null,@('Launch',$value)) -match 'startupStage='){throw 'Normal launch tagged as failure'}
'PASS '+$steps.Count+' startup labels, missing shutdown, both languages, redaction, status and success'
