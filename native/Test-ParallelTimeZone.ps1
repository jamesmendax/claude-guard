#Requires -Version 5.1
$ErrorActionPreference='Stop'
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'NativeSession.ps1'),[ref]$null,[ref]$null)
foreach($f in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$false)){. ([scriptblock]::Create($f.Extent.Text))}
$root=Join-Path ([IO.Path]::GetTempPath()) ('guard-zone-fixture-'+[guid]::NewGuid()); [void][IO.Directory]::CreateDirectory($root)
$script:boot=42L
function Get-GuardZoneBootId{return $script:boot}
function Get-GuardSessionZoneJournal{return (Join-Path $root 'zone.json')}
function Get-GuardSessionZone{return $script:z}
function Assert-GuardSessionZone([string]$Id){if($Id -notin 'Old','Test'){throw 'bad test zone'}}
function Set-GuardSessionZone([string]$Id){$script:z=$Id}
try{
 $script:z='Old';Start-GuardSessionZone 'Test';$one=New-GuardZoneHold $false;$two=New-GuardZoneHold $true
 if($script:z -cne 'Test' -or ![IO.File]::Exists($one) -or ![IO.File]::Exists($two)){throw 'holds missing'}
 [IO.File]::Delete($two)
 try{Restore-GuardSessionZone;throw 'restored before reboot'}catch{if($_.Exception.Message -notlike '*deferred until*'){throw}}
 if($script:z -cne 'Test'){throw 'changed zone with an unconfirmed owner'}
 $script:boot=43L;Restore-GuardSessionZone
 if($script:z -cne 'Old' -or [IO.File]::Exists($one) -or [IO.File]::Exists((Get-GuardSessionZoneJournal))){throw 'fresh reboot recovery failed'}
 'PASS: per-owner holds, last unconfirmed/crash blocks restoration, verified fresh boot recovers'
}finally{foreach($n in 'zone.json','zone.json.desktop.lifetime','zone.json.studio.lifetime'){[IO.File]::Delete((Join-Path $root $n))};[IO.Directory]::Delete($root)}