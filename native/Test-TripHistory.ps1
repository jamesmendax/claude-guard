#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ConsoleExe)
$ErrorActionPreference = 'Stop'
$a=[Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $ConsoleExe).Path)
$m=$a.GetType('ClaudeGuardNative.GuardDiagnostics',$true).GetMethod('FormatTripLog',[Reflection.BindingFlags]'Static,NonPublic')
function Convert-TripFixture([string[]]$Lines,[bool]$Chinese=$false){
    $parameters=[object[]]::new(2)
    $parameters[0]=[string[]]$Lines
    $parameters[1]=$Chinese
    $m.Invoke($null,$parameters)
}
$incident='2020-01-02T03:04:05.0000000Z LaunchCli failed'
$subsequent='2020-01-02T03:04:05.5000000Z LaunchCli failed'
$record=' exit=Probe failed exitStage=TLS exitAttempts=2 exitHistory=TLS.Timeout,TLS.Reset exitTiming=1/1:3/1/3001/-1/3000/3005,1/1:2/1/800/-1/3000/803 trip=Firewall2Expired exitAgeMs=2117 localAgeMs=200 firewall1AgeMs=6510 firewall2AgeMs=13033 live=1 tripId=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa shutdown='
$pending=$incident+$record+'Pending'
$final=$subsequent+$record+'Confirmed'
$refusal=$incident+' exit=Probe failed exitStage=Deadline exitAttempts=0 shutdown=NotAttempted'
$old=$incident+' exit=Probe failed shutdown=Confirmed'
foreach($stop in 'Confirmed','Unconfirmed','NotAttempted'){
    $blocked=Convert-TripFixture @($incident+" exit=Probe failed exitStage=Deadline admissionMs=1053/9424/10506/10569 shutdown=$stop")
    if($blocked -notmatch 'Launch blocked before session start' -or $blocked -notmatch 'Firewall 9424' -or
       $blocked -match 'Legacy' -or ($stop -ne 'NotAttempted' -and $blocked -notmatch "Shutdown $stop")){throw "Incomplete preflight report. $blocked"}
}
$mistake=$incident+' exit=Probe failed exitStage=not-safe shutdown=NotAttempted'
$normal=$incident.Replace('failed','completed')
$en=Convert-TripFixture @($pending,$final,$final,$normal)
if($en -notmatch 'Shutdown confirmed' -or $en -notmatch 'Firewall check 2' -or $en -notmatch '13\.033 s' -or
   $en -match 'Shutdown pending|tripId=|aaaaaa|Launch blocked|Legacy' -or $en -notmatch 'TLS.Timeout +3005 ms' -or
   ([regex]::Matches($en,'Shutdown confirmed')).Count -ne 1){throw "Bad deduplication or event type. $en"}
$zh=Convert-TripFixture @($pending,$final) $true
if($zh -notmatch '[\u4e00-\u9fff]' -or $zh -match 'Shutdown|Legacy|Launch blocked' -or $zh -notmatch '13\.033'){throw 'Localized trip failed.'}
if((Convert-TripFixture @($old)) -notmatch 'Legacy probe failure'){throw 'The old partial entry was not associated.'}
if((Convert-TripFixture @($refusal)) -notmatch 'Launch blocked before session start'){throw 'Admission failure was not separated.'}
if((Convert-TripFixture @($normal,$incident+' shutdown=NotAttempted')) -notmatch 'No trips'){throw 'A normal exit or cancellation created a trip.'}
$unsafe=$final.Replace('Firewall2Expired','NotPublic').Replace('exitAgeMs=2117','exitAgeMs=NotPublic').Replace('TLS.Timeout,TLS.Reset','NotPublic').Replace('exitStage=TLS','exitStage=NotPublic')+' detail=NotPublic'
if((Convert-TripFixture @($unsafe,$mistake)) -match 'NotPublic|not-safe|aaaaaa'){throw 'Unvalidated data was disclosed.'}
$ongoing=Convert-TripFixture @($pending,($final+' interrupted=3/TLS/2009'))
if($ongoing -notmatch 'Attempt 3   TLS   2.009 s' -or ($ongoing -match 'unverified-raw')){throw 'Missing interrupted probe step.'}
if((Convert-TripFixture @(($final+' interrupted=1/unsafe/1234'))) -match 'unsafe|In progress'){throw 'Invalid probe step disclosed.'}
$single=Convert-TripFixture @($pending)
if($single -notmatch 'Shutdown pending' -or $single -match 'Shutdown confirmed'){ throw 'Pending shutdown falsely confirmed.' }
$another=$final.Replace('LaunchCli','Adopt').Replace('aaaaaa','bbbbbb').Replace('Confirmed','Unconfirmed')
$result=Convert-TripFixture @($pending,$another,$final)
if($result -notmatch 'Adopted session' -or $result -notmatch 'Shutdown unconfirmed'){throw 'Incident IDs were mixed.'}
'PASS Typed live trip records, local timestamps, localized text, shutdown outcomes, duplicate events, pre-start refusal, cancellations, legacy logs and redaction.'
$stuck=$final.Replace('Firewall2Expired','LocalExpired')+' interrupted=0/Firewall/6088'
if((Convert-TripFixture @($stuck)) -notmatch 'In progress at cutoff +Firewall +6.088 s'){throw 'Missing local check when interrupted.'}
if((Convert-TripFixture @($stuck) $true) -notmatch '6.088'){throw 'Missing localized elapsed time.'}
# Exercise the real append implementation in an isolated per-run folder. A
# concurrent writer may hold the lock and rotation may split the two phases.
$append=$a.GetType('ClaudeGuardNative.GuardDiagnostics',$true).GetMethod('AppendEvent',[Reflection.BindingFlags]'Static,NonPublic')
$parent = (Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName.TrimEnd('\')
if ($parent -notmatch '^[A-Za-z]:\\' -or ((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Use existing local scratch storage.' }
$work=[IO.Path]::Combine([string]$parent,('GuardTripLog-'+[guid]::NewGuid().ToString('N')))
$null=[IO.Directory]::CreateDirectory($work)
$file=Join-Path $work 'events.log'
$prior=Join-Path $work 'events.previous.log'
$lock=Join-Path $work 'events.lock'
Add-Type -TypeDefinition @'
using System;
using System.Threading;
using System.IO;
public sealed class BriefLogHold
{
    public static Thread Hold(string path)
    {
        var handle = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
        Thread other = new Thread(delegate() { Thread.Sleep(150); handle.Dispose(); });
        other.IsBackground = true;
        other.Start();
        return other;
    }
}
'@
try {
    $utf8=[Text.UTF8Encoding]::new($false)
    $end=[Environment]::NewLine
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $holder=[BriefLogHold]::Hold($lock)
    if(!$append.Invoke($null,[object[]]@($work,($pending+$end),3000)) -or !$holder.Join(1500)){throw 'The log did not recover from transient contention.'}
    $first=[IO.File]::ReadAllText($file,$utf8)
    if($first -cne $pending+$end){throw 'The first trip was lost.'}
    $pad='x'*(65536-$utf8.GetByteCount($first+$end))
    [IO.File]::AppendAllText($file,$pad+$end,$utf8)
    if(!$append.Invoke($null,[object[]]@($work,($final+$end),3000))){throw 'The confirmation was not appended.'}
    $merged=Convert-TripFixture ([IO.File]::ReadAllLines($prior,$utf8)+[IO.File]::ReadAllLines($file,$utf8))
    if($merged -cne $en){throw 'Rotation lost or duplicated a pending event.'}
    'PASS Local stage, temporary log contention, 64 KiB rotation and incident merge across both files.'
}finally{
    if($holder){$null=$holder.Join(1000)}
    $dir=Get-Item -LiteralPath $work
    if($dir.Parent.FullName -ine $parent -or $dir.Name -notmatch '^GuardTripLog-[a-f0-9]{32}$' -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unexpected log fixture.'}
    foreach($entry in $lock,$file,$prior){
        if((Test-Path -LiteralPath $entry -PathType Leaf) -and ((Get-Item -LiteralPath $entry).DirectoryName -ieq $dir.FullName)){
            Remove-Item -LiteralPath $entry -Force
        }
    }
    [IO.Directory]::Delete($dir.FullName,$false)
}
