# Single-product servicing. Only Windows can register the Store package.
param([bool]$Apply,[bool]$InspectOnly,[Reflection.Assembly]$Product,[Action[string]]$StoreEventSink,[Action]$RequestPage)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$family='AnthropicPBC.Claude_fnn82j28hfe8t'
$productId='9P6K58THS811'
$phase='Identity'
$stagePrefix='ClaudeGuard-DesktopStore-'
function TraceStore([string]$label) {
 if($null -ne $StoreEventSink){$StoreEventSink.Invoke($label)}
}
function DesktopIdle {
 foreach($n in 'claude','claude-code','claudecode','claude-desktop','claudedesktop') {
  if([Diagnostics.Process]::GetProcessesByName($n).Length){return $false}
 }
 return $true
}
# Use Windows registration, preserve the installed package family and require
# the exact Store path on either the system volume or a fixed app volume.
$script:GuardPrograms=[Environment]::GetFolderPath('ProgramFiles')
$script:StoreLogical=$script:GuardPrograms+'\WindowsApps\'
$script:StorePhysical=$null
function ConfirmStoreRoot([string]$Full,[string]$Location,[string]$Image) {
    if($Full -cnotmatch '^AnthropicPBC\.Claude_[0-9]{1,5}(?:\.[0-9]{1,5}){3}_x64__fnn82j28hfe8t$' -or
        $Location -ine ($script:StoreLogical+$Full)){throw 'Unexpected Store registration.'}
    $suffix=$Full+'\app\claude.exe'
    if(!$Image -or !$Image.EndsWith($suffix,[StringComparison]::OrdinalIgnoreCase)){throw 'Unexpected package image.'}
    $actual=$Image.Substring(0,$Image.Length-$suffix.Length)
    if($actual -ine $script:StoreLogical){
        if($actual -notmatch '^[A-Za-z]:\\WindowsApps\\$' -or
            [IO.DriveInfo]::new($actual.Substring(0,3)).DriveType -ne 'Fixed'){throw 'Unexpected Store volume.'}
    }
    if($script:StorePhysical -and $script:StorePhysical -ine $actual){throw 'Store volume changed.'}
    $script:StorePhysical=$actual
}

function CurrentDesktop {
 $items=@(Get-AppxPackage -Name 'AnthropicPBC.Claude')
 if($items.Count -ne 1 -or @(Get-AppxPackage -Name 'Claude').Count){throw 'Edition mismatch.'}
 $item=$items[0]
 if($item.PackageFamilyName -cne $family -or $item.IsDevelopmentMode -or $item.SignatureKind -ne 'Store' -or
    $item.Status -ne 'Ok' -or $item.PackageFullName -cne ('AnthropicPBC.Claude_'+$item.Version+'_x64__fnn82j28hfe8t')){
  throw 'Unverified Store identity.'
 }
    $logical=$script:StoreLogical+$item.PackageFullName
    $image=[ClaudeGuardNative.ApplicationInterop]::FinalPath($logical+'\app\claude.exe')
    ConfirmStoreRoot $item.PackageFullName $item.InstallLocation $image
    if(!(Test-GuardAnthropicSignature ($logical+'\app\claude.exe'))){throw 'Unverified application signature.'}
 return $item
}
function SelectStoreVersion($catalog){
 if($catalog.Product.ProductId -cne $productId -or $catalog.Product.Properties.PackageFamilyName -cne $family){throw 'Unrelated product.'}
 $candidates=@(foreach($row in $catalog.Product.DisplaySkuAvailabilities){
  if($row.Sku.SkuType -ine 'full'){continue}
  foreach($package in $row.Sku.Properties.Packages){
   if($package.PackageFamilyName -ceq $family -and $package.PackageFormat -ieq 'Msix' -and
      $package.PackageFullName -cmatch '^AnthropicPBC\.Claude_([0-9]{1,5}(?:\.[0-9]{1,5}){3})_x64__fnn82j28hfe8t$'){
    $version=[version]$Matches[1]
    if(($version.Major,$version.Minor,$version.Build,$version.Revision | Where-Object {$_ -gt 65535}).Count){throw 'Invalid version.'}
    if($package.PackageFullName -cne ('AnthropicPBC.Claude_'+$version.ToString()+'_x64__fnn82j28hfe8t')){throw 'Non-canonical version.'}
    $version
   }
  }
 })
 if(!$candidates.Count){throw 'No compatible Store package.'}
 ($candidates | Sort-Object -Descending | Select-Object -First 1)
}
function StoreOffer {
 $market=[Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Control Panel\International\Geo','Name', $null)
 if($market -cnotmatch '^[A-Z]{2}$'){$market=[System.Globalization.RegionInfo]::CurrentRegion.TwoLetterISORegionName}
 if($market -cnotmatch '^[A-Z]{2}$'){throw 'Windows Store region unavailable.'}
 $uri='https://displaycatalog.mp.microsoft.com/v7.0/products/'+$productId+'?market='+$market+'&languages=en-US'
 $req=[Net.HttpWebRequest]::CreateHttp($uri)
 $req.Method='GET'
 $req.AllowAutoRedirect=$false
 $req.UseDefaultCredentials=$false
 $req.Timeout=15000
 $req.ReadWriteTimeout=15000
 $req.CachePolicy=[Net.Cache.RequestCachePolicy]::new([Net.Cache.RequestCacheLevel]::NoCacheNoStore)
 $reply=$req.GetResponse()
 try{
  if([int]$reply.StatusCode -ne 200 -or $reply.ContentLength -gt 1048576){throw 'No catalog response.'}
  $stream=$reply.GetResponseStream()
  $buffer=[byte[]]::new(1048577)
  $n=0
  do{$m=$stream.Read($buffer,$n,$buffer.Length-$n);$n+=$m;if($n -ge $buffer.Length){throw 'Unexpected response.'}}while($m -gt 0)
  $json=[Text.Encoding]::UTF8.GetString($buffer,0,$n)|ConvertFrom-Json
  SelectStoreVersion $json
 }finally{$reply.Dispose()}
}
function StoreService([string]$full) {
 $hostService=Get-CimInstance Win32_Service -Filter "Name='CoworkVMServiceStore'" -ErrorAction Stop
 if(!$hostService){return $null}
 $ends=$full+'\app\resources\cowork-svc.exe'
    $svc=$hostService.PathName.Trim('"')
    if(!$script:StorePhysical -or $svc -notin (($script:StoreLogical+$ends),($script:StorePhysical+$ends)) -or
        [ClaudeGuardNative.ApplicationInterop]::FinalPath($svc) -ine ($script:StorePhysical+$ends) -or
        (Get-AuthenticodeSignature -LiteralPath ($script:StorePhysical+$ends)).Status -ne 'Valid'){throw 'Unexpected service target.'}
 $item=Get-Service -Name 'CoworkVMServiceStore'
 if($item.DependentServices.Count){throw 'Service has dependents.'}
 $item
}
function VerifyStoreRules($package,[switch]$Repair){
 if($Repair){
  $refresh=Set-GuardNativeProtection -Refresh
  if(!$refresh.Ok -or $refresh.Firewall -ne 'Effective blocks verified'){throw 'No refreshed protection.'}
 }
 $record=Read-GuardNativeState -RequireAdministratorFile
 if($record.OwnerSid -cne $original.OwnerSid -or $record.VpnGuid -ne $original.VpnGuid){throw 'Network binding changed.'}
 $inv=Get-GuardInventory
 if($inv.Packages.Count -ne 1 -or $inv.Packages[0].Family -cne $family){throw 'Application selection changed.'}
 $selected=Get-GuardNativeDesktop $inv
 if($selected.PackageFullName -cne $package.PackageFullName -or [IO.Path]::GetFileName($selected.LaunchAlias) -ine 'claude-desktop-msstore.exe'){throw 'Unverified launch alias.'}
 $ctx=Get-GuardNativeContext ([string]$record.VpnGuid) -CoverageOnly -CachedInventory $inv
 $needs=Get-GuardFirewallRequirements $ctx.Rules
 $proof=Assert-GuardNativeCoverage $record $ctx -Direct -IncludeEvidence
 foreach($k in $needs.Keys){
  $q=$k.ToUpperInvariant()
  if(!$proof.ContainsKey($q) -or ($needs[$k] -and !$proof[$q])){throw 'Missing rule.'}
 }
 foreach($file in [IO.Directory]::GetFiles($package.InstallLocation,'*.exe','AllDirectories')){
  if($file -notin $inv.Programs -or [ClaudeGuardNative.ApplicationInterop]::FinalPath($file) -notin $inv.Programs){throw 'Unprotected package image.'}
 }
 TraceStore "version=$($package.Version) required=$($needs.Count) effective=$($proof.Count)"
 return $inv
}


function BlockProspectivePackage($current,$target,$inv) {
 $sid=[string]$inv.Packages[0].Sid
 if($sid -cnotmatch '^S-1-15-2(?:-[0-9]+){7}$'){throw 'Invalid package SID.'}
 $paths=@([IO.Directory]::GetFiles($current.InstallLocation,'*.exe','AllDirectories') |
  ForEach-Object {$_.Substring($current.InstallLocation.Length)})
 if(!$paths.Count -or $paths.Count -gt 256){throw 'Invalid package image count.'}
 $targets=@('Package')
    foreach($base in @(($script:StoreLogical+$target),($script:StorePhysical+$target) | Select-Object -Unique)){
  foreach($suffix in $paths){
   if($suffix -notmatch '^\\[^:*?"<>|]+\.exe$' -or $suffix.Contains('..')){throw 'Unexpected filename.'}
   $targets+=($base+$suffix)
  }
 }
 $stamp=$stagePrefix+[guid]::NewGuid().ToString('N')+'-'
 try{
  foreach($i in 0..($targets.Count-1)){
   $params=@{Name=($stamp+$i);DisplayName=('Claude Guard - Desktop maintenance '+$i);
    PolicyStore='PersistentStore';Direction='Outbound';Action='Block';Profile='Any';Enabled='True';ErrorAction='Stop'}
   if(!$i){$params.Package=$sid}else{$params.Program=$targets[$i]}
   New-NetFirewallRule @params | Out-Null
  }
  $all=@(Get-NetFirewallRule -PolicyStore ActiveStore -Name ($stamp+'*') -ErrorAction Stop)
  if($all.Count -ne $targets.Count){throw 'Temporary protection incomplete.'}
  for($i=0;$i -lt $targets.Count;$i++){
   $r=@($all|Where-Object Name -CEQ ($stamp+$i))
   if($r.Count -ne 1 -or $r[0].Direction -ne 'Outbound' -or $r[0].Enabled -ne 'True' -or $r[0].Action -ne 'Block' -or
      $r[0].Profile -ne 'Any' -or 'Enforced' -notin $r[0].EnforcementStatus -or $r[0].PrimaryStatus -ne 'OK'){throw 'Temporary rule not effective.'}
   $flt=@($r[0]|Get-NetFirewallApplicationFilter -ErrorAction Stop)
   if($flt.Count -ne 1 -or (!$i -and $flt[0].Package -ine $sid) -or ($i -and $flt[0].Program -ine $targets[$i])){throw 'Incorrect rule target.'}
  }
  TraceStore "protected=$($all.Count)"
  return $stamp
 }catch{RemoveStoreStage $stamp;throw}
}
function RemoveStoreStage([string]$stamp) {
 if($stamp -cnotmatch '^ClaudeGuard-DesktopStore-[0-9a-f]{32}-$'){throw 'Invalid temporary names.'}
 $items=@(Get-NetFirewallRule -PolicyStore PersistentStore -Name ($stamp+'*') -ErrorAction Stop)
 foreach($r in $items){
  if($r.Name -cnotmatch '^ClaudeGuard-DesktopStore-[0-9a-f]{32}-\d+$' -or $r.DisplayName -cnotmatch '^Claude Guard - Desktop maintenance \d+$' -or
     $r.Direction -ne 'Outbound' -or $r.Action -ne 'Block'){throw 'Unexpected temporary rule.'}
 }
 if($items.Count){$items | Remove-NetFirewallRule -ErrorAction Stop}
 if(@(Get-NetFirewallRule -PolicyStore ActiveStore -Name ($stamp+'*') -ErrorAction Stop).Count){throw 'Temporary cleanup pending.'}
}
function UseStagedDesktop([string]$target) {
 if(!(DesktopIdle)){return 21}
 $pm=[Windows.Management.Deployment.PackageManager,Windows.Management.Deployment,ContentType=WindowsRuntime]::new()
 $types=@([Windows.Management.Deployment.DeploymentResult,Windows.Management.Deployment,ContentType=WindowsRuntime],
          [Windows.Management.Deployment.DeploymentProgress,Windows.Management.Deployment,ContentType=WindowsRuntime])
 $methods=@([System.WindowsRuntimeSystemExtensions].GetMethods()|Where-Object {
   $_.Name -ceq 'AsTask' -and $_.IsGenericMethod -and $_.GetGenericArguments().Count -eq 2 -and $_.GetParameters().Length -eq 1 -and
   $_.GetParameters()[0].ParameterType.Name.StartsWith('IAsyncOperationWithProgress')})
 if($methods.Count -ne 1){throw 'Package registration unavailable.'}
 $op=$pm.RegisterPackageByFullNameAsync($target,[string[]]@(),[Windows.Management.Deployment.DeploymentOptions,Windows.Management.Deployment,ContentType=WindowsRuntime]::None)
 $task=$methods[0].MakeGenericMethod($types).Invoke($null,@($op))
 $null=$task.GetAwaiter().GetResult()
 if((CurrentDesktop).PackageFullName -ceq $target){return 10}
 return 27
}
function HasStorePayload([string]$target) {
    $full=$script:StorePhysical+$target
 return [IO.File]::Exists($full+'\AppxManifest.xml') -and [IO.File]::Exists($full+'\app\Claude.exe')
}
function WaitStorePayload($current,[string]$target) {
 if(HasStorePayload $target){return 0}
 if(!$RequestPage){return 27}
 $RequestPage.Invoke()
 TraceStore 'store-page-requested'
 $timer=[Diagnostics.Stopwatch]::StartNew()
 do {
  Start-Sleep -Seconds 3
  if(!(DesktopIdle)){return 21}
  $registered=@(Get-AppxPackage -Name 'AnthropicPBC.Claude')
  if($registered.Count -ne 1){continue}
  if($registered[0].PackageFullName -ceq $target){return 10}
  if($registered[0].PackageFullName -cne $current.PackageFullName){return 23}
  if(HasStorePayload $target){
   # Give Windows the first chance to finish its own transaction.
   Start-Sleep -Seconds 5
   if((CurrentDesktop).PackageFullName -ceq $target){return 10}
   if(HasStorePayload $target){return 0}
  }
 }while($timer.Elapsed.TotalMinutes -lt 5)
 return 27
}
function PendingStageGroups {
 $rows=@(Get-NetFirewallRule -PolicyStore ActiveStore -Name ($stagePrefix+'*') -ErrorAction Stop)
 $groups=@(foreach($row in $rows){
  if($row.Name -cnotmatch '^(ClaudeGuard-DesktopStore-[0-9a-f]{32}-)(\d+)$'){throw 'Unknown servicing rule.'}
  $name=$Matches[1]
  if($row.DisplayName -cne ('Claude Guard - Desktop maintenance '+$Matches[2]) -or
     $row.Direction -ne 'Outbound' -or $row.Action -ne 'Block' -or $row.Profile -ne 'Any'){throw 'Unknown servicing rule.'}
  $name
 })
 $groups | Select-Object -Unique
}
function ReadUpdateResource([string]$key) {
 $reader=[IO.StreamReader]::new($Product.GetManifestResourceStream($key))
 try { $reader.ReadToEnd() } finally { $reader.Dispose() }
}
try {
 if($InspectOnly -and $Apply){return 27}
 if(!(DesktopIdle)){return 21}
 $core=ReadUpdateResource 'NetworkCore.ps1'
 $native=ReadUpdateResource 'NativeGuard.ps1'
 $start=$native.IndexOf("if ("+[char]36+"Mode -eq 'WatchFirewall') {",[StringComparison]::Ordinal)
 if($start -lt 1){return 27}
 . ([scriptblock]::Create($core))
 . ([scriptblock]::Create((ReadUpdateResource 'NativeSession.ps1')))
 . ([scriptblock]::Create($native.Substring(0,$start))) -Mode Status
 $script:GuardPreparedFirewall=$false
 Initialize-GuardApplicationInterop
 $current=CurrentDesktop
 TraceStore "installed=$($current.Version)"
 $phase='Catalog'
 $offer=StoreOffer
 TraceStore "offered=$offer"
 $target='AnthropicPBC.Claude_'+$offer.ToString()+'_x64__fnn82j28hfe8t'
 $phase='Proof'
 $original=Read-GuardNativeState -RequireAdministratorFile
 if(!$original -or !$original.OwnerSid){return 25}
 if(!$Apply){
  if($offer -gt [version]$current.Version){return 42}
  try{
   $null=VerifyStoreRules $current
   if(@(PendingStageGroups).Count){throw 'A prior maintenance step needs verification.'}
  }catch{
   TraceStore "phase=Precheck hr=$($_.Exception.GetBaseException().HResult) line=$($_.InvocationInfo.ScriptLineNumber)"
   if($InspectOnly){return 25}
   return 42
  }
  return 0
 }
    if(!(Test-GuardNativeAdministrator) -or $Product.Location -ine ($script:GuardPrograms+'\Claude Guard Native\'+$Product.GetName().Version.ToString(3)+'\ClaudeGuardNativeConsole.exe')){return 27}
 $writer=Enter-GuardNativeMutex $script:GuardFirewallMutexName 180000
 if(!$writer){return 21}
 try{
  $slots=Enter-GuardAllSlots
  if(!$slots){return 21}
  try{
   if(!(DesktopIdle)){return 21}
   $current=CurrentDesktop
   $inv=VerifyStoreRules $current -Repair
   $prior=@(PendingStageGroups)
   if($prior.Count){
    foreach($group in $prior){RemoveStoreStage $group}
    $null=VerifyStoreRules $current
    TraceStore 'recovered-after-verification'
   }
   if($offer -le [version]$current.Version){return 0}
   $phase='Service'
   $service=StoreService $current.PackageFullName
   $wasRunning=($null -ne $service -and $service.Status -eq 'Running')
   $resume=$false
   $phase='Proof'
   $stamp=BlockProspectivePackage $current $target $inv
   $result=27
   try{
    if(!(DesktopIdle)){return 21}
    $phase='Download'
    $payload=WaitStorePayload $current $target
    if($payload -ne 0){$result=$payload}
    else{
     if(!(DesktopIdle)){return 21}
     if((CurrentDesktop).PackageFullName -cne $current.PackageFullName){return 24}
     $service=StoreService $current.PackageFullName
     if($null -ne $service){
      $phase='Service'
      $service.Refresh()
      if($service.Status -eq 'Running'){
       if(!$service.CanStop){return 24}
       $service.Stop()
       $resume=$true
       $service.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(45))
       TraceStore 'service-stopped'
      }elseif($service.Status -ne 'Stopped'){return 24}
     }
     $phase='Registration'
     if(!(DesktopIdle)){return 21}
     Add-Type -AssemblyName System.Runtime.WindowsRuntime
     $result=UseStagedDesktop $target
    }
    TraceStore "registration=$result"
   }catch{
    $hr=$_.Exception.GetBaseException().HResult
    TraceStore "phase=$phase hr=$hr line=$($_.InvocationInfo.ScriptLineNumber)"
    if($hr -eq -2147009278){$result=24}elseif($phase -eq 'Service'){$result=28}else{$result=27}
   }finally{
    $phase='Service'
    try{
     if($resume -or $wasRunning){
      $newService=StoreService (CurrentDesktop).PackageFullName
      if(!$newService){throw 'Service missing.'}
      $newService.Refresh()
      if($newService.Status -eq 'Stopped'){$newService.Start()}
      $newService.WaitForStatus('Running',[TimeSpan]::FromSeconds(45))
      TraceStore 'service-running'
     }
    }catch{$result=28;TraceStore 'service-incomplete'}
    $phase='Proof'
    $after=CurrentDesktop
    $null=VerifyStoreRules $after -Repair
    RemoveStoreStage $stamp
    $null=VerifyStoreRules $after
   }
   if($result -eq 10 -and $after.PackageFullName -cne $target){return 27}
   if($after.PackageFullName -ceq $target -and $result -ne 28){return 10}
   return [int]$result
  }finally{Exit-GuardAllSlots $slots}
 }finally{$writer.ReleaseMutex();$writer.Dispose()}
}catch{
 TraceStore "phase=$phase hr=$($_.Exception.GetBaseException().HResult) line=$($_.InvocationInfo.ScriptLineNumber)"
 if($phase -eq 'Catalog'){return 22}
 if($phase -eq 'Identity'){return 23}
 if($phase -eq 'Proof'){return 25}
 if($phase -eq 'Service'){return 28}
 return 27
}
