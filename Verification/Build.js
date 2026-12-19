// Private, isolated build and regression host. No application entry point is run.
'use strict';
const fs=require('fs'), path=require('path'), cp=require('child_process'), crypto=require('crypto'), os=require('os');
const join=path.join, print=console.log, test=__dirname, root=path.dirname(test), wk=path.dirname(root);
function v(p){
 const file=path.resolve(p);
 for(let a=file;;a=path.dirname(a)){
  if(!/^D:\\/i.test(a)||fs.realpathSync.native(a).toLowerCase()!==a.toLowerCase()||fs.lstatSync(a).isSymbolicLink()) throw Error('Unsafe location: '+a);
  if(a===path.dirname(a)) return file;
 }
}
const src=v(join(root,'Source')),changes=src,st=v(join(root,'Verification'));
const temp=v('D:/GuardLab/Projects/temp'), host=v(join(wk,'GuardTools/GuardScriptHost.exe'));
const work=join(v(root),'Work');
if(!fs.existsSync(work)) fs.mkdirSync(work);
v(work);v(test);
// The runner is read-only. Its parent can be ACL-restricted inside the sandbox.
if(!/^D:\\/i.test(process.execPath)||crypto.createHash('sha256').update(fs.readFileSync(process.execPath)).digest('hex')!=='86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6')throw Error('Runner changed');
os.setPriority(0,os.constants.priority.PRIORITY_BELOW_NORMAL);
const env={...process.env}, win=process.env.SystemRoot;
for(const k of Object.keys(env)) if(/^(temp|tmp|tmpdir|dotnet_cli_home|psmoduleanalysiscachepath|psmodulepath|PSExecutionPolicyPreference|NODE_OPTIONS|NODE_COMPILE_CACHE)$/i.test(k)) delete env[k];
for(const k of ['TEMP','TMP','TMPDIR','DOTNET_CLI_HOME']) env[k]=temp;
env.PSModuleAnalysisCachePath='NUL';env.PSModulePath=join(win,'System32/WindowsPowerShell/v1.0/Modules');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const hash=p=>sha(fs.readFileSync(v(p))), read=p=>fs.readFileSync(v(p),'utf8').replace(/^\ufeff/,'');
if(hash(host)!=='080eadb1b912da4c63d362cfd2831a5cfd0310ae17e68f472057fe5b8b40cb52')throw Error('GuardScriptHost changed');
function check(b){for(const e of ['latin1','utf16le']) if(/zh(?:[_. -]*hans)?[_. -]*c[n]/i.test(Buffer.from(b).toString(e))) throw Error('Unexpected locale');}
function output(name){
 if(!/^[\w.-]+$/.test(name)||name.startsWith('.')) throw Error('Filename');
 const p=join(v(work),name);
 if(fs.existsSync(p)&&(fs.lstatSync(v(p)).nlink!==1||!fs.statSync(p).isFile()))throw Error('Unsafe output');
 return p;
}
function put(name,data){check(data);const p=output(name);fs.writeFileSync(p,data);if(hash(p)!==sha(data))throw Error('Mismatch');return p;}
function run(program,args,input){
 const q=cp.spawnSync(program,args,{env,input,windowsHide:true,encoding:'utf8',cwd:v(work),maxBuffer:16777216});
 if(q.error)throw q.error;
 if(q.status!==0||q.stderr)throw Error([q.status,q.stdout,q.stderr].join('\n').slice(-3400));
 return q.stdout.trim();
}
const overrides=[];
const source=n=>v(join(src,n));
function ps(code){
 check(code);
 return run(host,[],'$ErrorActionPreference="Stop"\n[Diagnostics.Process]::GetCurrentProcess().PriorityClass="BelowNormal"\n'+code+'\n');
}
const pick=gui=>{const f=join(v(join(root,'Build')),'ClaudeGuardNative'+(gui?'':'Console')+'-2.1.2-x64.exe');if(fs.existsSync(f)&&fs.lstatSync(v(f)).nlink!==1)throw Error('Build path');return f;};
function build(stage='Both'){
 if(fs.existsSync(join(v(root),'Build','SHA256SUMS.txt')))throw Error('Use a clean staging destination to build. This package is already pinned.');
 if(!['Both','WindowFirst','ConsoleLast'].includes(stage))throw Error('Choose Both or build a linked WindowFirst / ConsoleLast pair.');
 const finishing=stage==='ConsoleLast';
 const recipe=read(join(src,'Build-NativeGuard.ps1')), base=read(join(src,'Program.cs'));
 if(base.split('2.1.2.18').length!==4)throw Error('Version fields changed');
 const ver=source('Program.cs');
 const deps=Array.from(recipe.matchAll(/\(Join-Path \$PSScriptRoot '([^']+\.cs)'\)/g),m=>m[1]==='Program.cs'?ver:source(m[1]));
 if(deps.length!==34)throw Error('Sources: '+deps.length);
 const core=put('NetworkCore.ps1',['NetworkAdapters.ps1','ApplicationInventory.ps1','FirewallPolicy.ps1','WindowsApplication.ps1'].map(n=>read(source(n))).join('\r\n\r\n'));
 const salt=finishing?v(output('GuardConsentBuild.bin')):put('GuardConsentBuild.bin',crypto.randomBytes(32));
 const dot=join(win,'Microsoft.NET/Framework64/v4.0.30319'), wpf=join(dot,'WPF');
 const auto=join(win,'Microsoft.NET/assembly/GAC_MSIL/System.Management.Automation/v4.0_3.0.0.0__31bf3856ad364e35/System.Management.Automation.dll');
 const resources=[core,salt,...['NativeGuard.ps1','NativeSession.ps1','NativeDns.ps1','ui/Theme.xaml'].map(source)];
 const common=['/nologo','/platform:x64','/optimize+','/warnaserror+','/codepage:65001',
  ...[auto,'System.Windows.Forms.dll','System.Drawing.dll','System.Web.Extensions.dll','System.Xaml.dll',...['WindowsBase','PresentationCore','PresentationFramework'].map(s=>join(wpf,s+'.dll'))].map(p=>'/reference:'+p),
  '/win32manifest:'+source('GuardNative.manifest'),'/win32icon:'+source('assets/ClaudeGuard.ico'),
  ...resources.map(p=>'/resource:'+p+','+(p===salt?'GuardConsentBuild':path.basename(p))),...deps];
 const manage=source('Manage-NativeGuard.ps1');
 const inputs=[...deps,...resources,manage,source('GuardNative.manifest'),source('assets/ClaudeGuard.ico')];
 const prior=inputs.map(p=>{check(fs.readFileSync(v(p)));return hash(p);});
 // A long-running test may still hold the prior console assembly open.
 // For a staged build only the matching source snapshot can complete the pair.
 const digest=sha(prior.join('\n'));
 const manifest=finishing?JSON.parse(read(output('BuildInputs.json'))):{
  digest,version:'2.1.2.18',console:null,window:null,
  inputs:Object.fromEntries(inputs.filter(p=>p!==salt).map(p=>[path.relative(wk,p).replaceAll('\\','/'),hash(p)]))
 };
 if(finishing&&(manifest.digest!==digest||manifest.window!==hash(pick(true))))throw Error('Window inputs changed');
 for(const gui of (stage==='Both'?[false,true]:[stage==='WindowFirst'])){
  const f=pick(gui), mode=gui?['/target:winexe']:['/target:exe','/define:GUARD_CONSOLE','/resource:'+manage+',Manage-NativeGuard.ps1'];
  run(join(dot,'csc.exe'),[...mode,'/out:'+f,...common]);
  const bytes=fs.readFileSync(v(f));
  check(bytes);
  if(!bytes.includes('name="ClaudeGuard.Native" version="2.1.2.18"') ||
     !bytes.includes('requestedExecutionLevel level="asInvoker" uiAccess="false"'))throw Error('Incorrect Windows manifest');
  manifest[gui?'window':'console']=hash(f);
  print(path.basename(f),hash(f));
 }
 if(prior.some((h,i)=>hash(inputs[i])!==h))throw Error('Input changed mid-build');
 put('BuildInputs.json',JSON.stringify(manifest,null,2)+'\n');
 print('Build input digest',digest);
}
if(require.main===module)build(process.argv[2]);
module.exports={fs,path,cp,join,print,test,root,wk,v,src,changes,st,temp,work,env,host,hash,sha,read,check,put,output,ps,source,pick,overrides};
