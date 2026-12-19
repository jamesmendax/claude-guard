// Exercise the compiled code as a library in isolated processes.
'use strict';
const {read,hash,join,ps,test,src,st,output,pick,source,print,v,check}=require('./Build');
const b=s=>{ check(s);return "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+Buffer.from(s).toString('base64')+"'))"; };
function body(script,file,params=''){
 return "$s="+b(script)+"\n$errors=$null\n$tree=[Management.Automation.Language.Parser]::ParseInput($s,'"+v(file)+"',[ref]$null,[ref]$errors)\nif($errors.Count){throw $errors[0]}\n& ($tree.GetScriptBlock()) "+params+"\n";
}
const {host,work,root}=require('./Build');
const kind=process.argv[2],exe=v(pick(process.argv[3]==='Window'));
function testCase(f,args=''){
 const file=source('Test-'+f+'.ps1');
 const reply=ps(body(read(file),file,args));
 print(f,'pass',reply.split(/\r?\n/).filter(l=>/^PASS/i.test(l)).length);
}
if(kind==='Runtime'||kind==='Prior'){
 const file=v(join(test,'Admission.ps1'));
 const image=kind==='Runtime'?exe:v(join(root,'../Guard-2.1.2.17/Build/ClaudeGuardNative-2.1.2-x64.exe'));
 if(kind==='Prior'&&hash(image)!=='033f961541c7722364641003406003d36e35a6dc3bd569eb98a2e4fb9ba3c48d')throw Error('Previous private image');
 let script=read(file);
 script=script.replace('function Stamp {',read(join(test,'TimerFixture.ps1'))+'\nfunction Stamp {');
 script=script.replace(/function Get-GuardExitPolicy .+/, 'function Get-GuardExitPolicy { [TestClock]::Policy() }');
 script=script.replace(/function New-Proof \{[^]*?\r?\n\}/,'function New-Proof { [TestClock]::Verified() }');
 script=script.replace(/    \$Protection=\[pscustomobject\][^]*?    \$FirewallMonitor=/,'    $Protection=[TestClock]::Monitor()\n    $FirewallMonitor=');
 script=script.replace('if($script:live -ne 1 -or $contract','if(!$Protection.LastVerified -or $contract').replace('$script:observers++','$script:live++;$script:observers++');
 script=script.slice(0,script.indexOf('    Run-Case Fast'))+
 (kind==='Prior'?"    Run-Case Replay ''\n":"    Run-Case Fast\n    Run-Case Slow\n    Run-Case BadTime FirewallAge\n    Run-Case Replay\n")+
 '    "Original admission duration ms $script:observed"\n} finally {Set-Location -LiteralPath $here.Path}';
 if(kind==='Prior')script=script.replace('    if($errorStage) {',`    if($fail -and $fail.Message -like '*Prelaunch verification is too old*' -and $fail.Data['ShutdownStatus'] -eq 'Confirmed' -and !$script:live -and $script:rootClosed) { 'PASS original build reproduced stale admission before resume'; return }
    if(!$fail){throw 'The original refusal was not reproduced'}
    if($errorStage) {`);
 print(ps(body(script,file,"-AssemblyPath '"+image+"' -Scratch '"+v(work)+"' -TestImage '"+v(join(work,'IdleFixture.exe'))+"'")));
 print(hash(image));
}else if(kind==='Baseline'){
 for(const name of ['PreparedAdmission','SessionProtection','TripHistory','ExitHistory','EvidenceFreshness']){
   testCase(name,['PreparedAdmission','SessionProtection'].includes(name)?'':"-ConsoleExe '"+exe+"'");
 }
}else if(kind==='Admission'||kind==='Logs'){
 const file=v(join(test,kind+'.ps1'));
 const out=ps(body(read(file),file,"-AssemblyPath '"+exe+"' -Scratch '"+v(work)+"' -TestImage '"+v(join(work,'IdleFixture.exe'))+"'"));
 print(out);
}else throw Error('Unsupported verification');
if(kind!=='Prior')print(hash(exe));
