// Local acceptance fixture. No Claude, Codex or Antigravity application is
// launched. Use an empty output directory and desktop user permissions.
'use strict';
const fs=require('node:fs'),path=require('node:path'),cp=require('node:child_process'),crypto=require('node:crypto');
const a=require('node:assert/strict'),{join}=path;
const root=join(__dirname,'..'),native=join(root,'native'),build=path.resolve(process.argv[2]),test=path.resolve(process.argv[4]);
const node=process.execPath,python=path.resolve(process.argv[3]);
const version='2.1.36',app='ClaudeGuardNative-'+version+'-x64.exe',consoleLeaf='ClaudeGuardNativeConsole-'+version+'-x64.exe';
const sample=join(test,'Sample Profile'),runtime=join(sample,'Runtime'),workspace=join(test,'Empty Codex');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const direct=n=>{
  const file=path.resolve(n);
  for(let at=file;;at=path.dirname(at)){
    const info=fs.lstatSync(at);a(!info.isSymbolicLink()&&fs.realpathSync.native(at).toLowerCase()===at.toLowerCase());
    // The .NET compiler can share a hard link with the Windows component store.
    a(info.isDirectory()||info.isFile()&&(info.nlink===1||at===compiler));
    if(at===path.dirname(at))return file;
  }
};
const raw=file=>fs.readFileSync(direct(file));
const emit=v=>console.log(JSON.stringify(v));
const delay=ms=>new Promise(ok=>setTimeout(ok,ms));
const env={};
for(const key of ['SystemRoot','WINDIR','SystemDrive','ComSpec','PROCESSOR_ARCHITECTURE','OS','NUMBER_OF_PROCESSORS'])if(process.env[key])env[key]=process.env[key];
for(const k of ['TEMP','TMP','TMPDIR','HOME','USERPROFILE','LOCALAPPDATA','APPDATA','XDG_CACHE_HOME','XDG_CONFIG_HOME','DOTNET_CLI_HOME'])env[k]=test;
Object.assign(env,{PATH:join(env.SystemRoot,'System32')+';'+env.SystemRoot,NODE_DISABLE_COMPILE_CACHE:'1',
  PYTHONDONTWRITEBYTECODE:'1',PSModuleAnalysisCachePath:'NUL',POWERSHELL_TELEMETRY_OPTOUT:'1',
  DOTNET_CLI_TELEMETRY_OPTOUT:'1',CODEX_HOME:workspace,CLAUDE_CONFIG_DIR:join(test,'Empty Claude'),
  CLAUDE_BRIDGE_QUEUED_DELIVERY:'off',CODEX_BRIDGE_NATIVE_RELAY:'0',CODEX_BRIDGE_AUTOSTART:'0'});
const options={cwd:test,windowsHide:true,shell:false,env};
const compiler=join(env.SystemRoot,'Microsoft.NET','Framework64','v4.0.30319','csc.exe');
function prepare(){
  a(process.argv.length===5&&process.platform==='win32'&&process.arch==='x64');
  for(const n of [python,node,compiler,native,build,__dirname])direct(n);
  a(test.length>10&&path.dirname(test)!==test&&!fs.existsSync(test));
  direct(path.dirname(test));
  const bundle=raw(join(build,'GuardBridge.zip')),gui=raw(join(build,app)),consoleBytes=raw(join(build,consoleLeaf));
  a(gui.includes(bundle)&&consoleBytes.includes(bundle)&&gui.includes(Buffer.from(sha(consoleBytes))));
  a.equal(sha(consoleBytes),raw(join(build,'GuardBridgeConsole.sha256')).toString('ascii'));
  for(const dir of [test,workspace,env.CLAUDE_CONFIG_DIR,join(test,'Hidden')]){
    direct(path.dirname(dir));fs.mkdirSync(dir);direct(dir);
  }
  const fixture=join(test,app);
  fs.writeFileSync(join(direct(test),consoleLeaf),consoleBytes,{flag:'wx'});
  const args=['/nologo','/define:BRIDGE_FIXTURE','/target:exe','/platform:x64','/optimize+','/warnaserror+','/codepage:65001',
    '/reference:System.Web.Extensions.dll','/reference:System.IO.Compression.dll','/out:'+fixture,
    '/resource:'+join(build,'GuardBridge.zip')+',GuardBridge.zip',
    '/resource:'+join(build,'GuardBridgeConsole.sha256')+',GuardBridgeConsole.sha256',
    ...['BridgeRegistration','BridgeBundle','BridgeController','BridgeInstall','BridgeWorkers','BridgeLifecycle','ResourceSnapshot']
       .map(n=>direct(join(native,n+'.cs'))),direct(join(__dirname,'BridgeFixture.cs'))];
  const r=cp.spawnSync(compiler,args,{...options,encoding:'utf8',timeout:40000});
  if(r.status!==0)throw new Error('Fixture compile: '+(r.stdout||r.stderr).split(test).join('<fixture>').slice(-520));
  a(raw(fixture).includes(bundle));
  return fixture;
}
const active=[];
function child(exe,args,tag,vars={}){
  const process=cp.spawn(exe,args,{...options,env:{...env,...vars},stdio:'pipe'});
  const item={name:tag,process,lines:[],partial:'',errors:'',done:false};
  active.push(item);
  process.stdout.setEncoding('utf8');
  process.stdout.on('data',data=>{
    const rows=(item.partial+data).split(/\r?\n/);item.partial=rows.pop();
    for(const row of rows)if(row)item.lines.push(row);
  });
  process.stderr.on('data',b=>{item.errors=(item.errors+b).slice(-1600);});
  process.stdin.on('error',()=>{});
  process.on('error',err=>{item.errors=err.code;});
  process.on('close',code=>{item.code=code;item.done=true;});
  return item;
}
async function awaitLine(item,match,ms=30000){
  const until=Date.now()+ms;
  while(Date.now()<until){
    const index=item.lines.findIndex(match);
    if(index>=0)return item.lines.splice(0,index+1).pop();
    if(item.done||item.lines.some(line=>line.startsWith('STATE attention')))break;
    await delay(35);
  }
  throw new Error('No expected reply from '+item.name);
}
const write=(item,line)=>item.process.stdin.write(line+'\n');
const state=(item,expected)=>awaitLine(item,line=>line.startsWith('STATE '+expected+' '));
async function closed(item){
  for(let i=0;i<240&&!item.done;i++)await delay(50);
  a(item.done&&item.code===0,'Unconfirmed exit '+item.name);
}
function rpc(port,method,params,id){write(port,JSON.stringify({jsonrpc:'2.0',method,params,...(id===undefined?{}:{id})}));}
async function answer(item,id){
  const reply=JSON.parse(await awaitLine(item,line=>{try{return JSON.parse(line).id===id;}catch{return false;}}));
  a.equal(reply.jsonrpc,'2.0');a(!reply.error);return reply.result;
}
async function connect(role,owner,pin){
  const port=child(node,[join(runtime,'BridgePort.mjs'),role],role+'-'+owner,
    {CLAUDE_GUARD_BRIDGE_BINDING_SHA256:pin,ANTIGRAVITY_BRIDGE_CALLER:owner});
  rpc(port,'initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'empty-local-test',version:'1'}},1);
  const ready=await answer(port,1);a(ready.serverInfo&&ready.protocolVersion==='2025-06-18');
  rpc(port,'notifications/initialized',{});
  rpc(port,'tools/list',{},2);
  const catalog=await answer(port,2);a(catalog.tools.length>0);
  const names=catalog.tools.map(t=>t.name);
  if(role==='index.mjs')a(names.includes('send_to_codex_thread'));
  if(role==='index.mjs'||role==='antigravity-bridge.mjs'){
    // A standard MCP request activates the real SDK behind standby. It does
    // not call an agent or any of the tools in the catalog.
    rpc(port,'tools/list',{cursor:''},3);
    const awake=await answer(port,3);
    a.deepEqual(awake.tools.map(t=>t.name).sort(),names.slice().sort(),'standby catalog');
  }
  for(let i=0;i<12;i++){rpc(port,'ping',{},10+i);await answer(port,10+i);}
  emit({role,owner,tools:names.length,pings:12,ready:true});
  return port;
}
let control,phase='start';
async function run(){
  const host=prepare();
  control=child(host,['--offline-fixture',node,python],'fixture');
  await awaitLine(control,l=>l==='READY');
  const pin=sha(raw(join(runtime,'binding.json')));
  const port=join(runtime,'BridgePort.mjs');
  const refused=child(node,[port,'index.mjs'],'closed switch',{CLAUDE_GUARD_BRIDGE_BINDING_SHA256:pin});
  await closed(refused);a.equal(refused.lines.length,0);a(refused.errors.includes('Bridge is off'));
  const wrong=child(node,[port,'index.mjs'],'wrong binding',{CLAUDE_GUARD_BRIDGE_BINDING_SHA256:'0'.repeat(64)});
  for(let i=0;i<240&&!wrong.done;i++)await delay(50);a(wrong.done);
  a(wrong.code!==0&&wrong.lines.length===0&&wrong.errors.includes('could not verify'));
  const gateArgs=owner=>['-I','-B','-S','-X','utf8',join(runtime,'src','BridgeHost.py'),owner];
  const gateVars={CLAUDE_GUARD_BRIDGE_BINDING_SHA256:pin};
  const idle=child(python,gateArgs('codex'),'disabled gate',gateVars);
  await closed(idle);a.equal(idle.lines.length,0);a.equal(idle.errors,'');
  emit({disabled:true,badPin:true,gateOff:true});
  for(let pass=1;pass<=2;pass++){
    write(control,'start');await state(control,'on');
    // This harness is not a signed-in client. Its parent must not be accepted
    // as Codex or Antigravity, even with the correct runtime binding.
    for(const owner of ['codex','antigravity','receiver']){
      const unauthorized=child(python,gateArgs(owner),owner+' rejected',owner==='receiver'?{}:gateVars);
      for(let i=0;i<240&&!unauthorized.done;i++)await delay(50);
      a(unauthorized.done&&unauthorized.code===1&&unauthorized.lines.length===0&&unauthorized.errors==='');
    }
    const ports=[];
    for(const [role,owner] of [['index.mjs','claude'],['antigravity-bridge.mjs','claude']]){
      ports.push(await connect(role,owner,pin));
    }
    phase='roster';
    const full=await awaitLine(control,line=>/^STATE on ok 2 3 0 0 2 0 [1-9]/.test(line));
    phase='stop';
    write(control,'stop');await state(control,'stopping');
    const off=await state(control,'off');
    a.equal(off,'STATE off ok 0 0 0 0 0 0 0');
    for(const port of ports)await closed(port);
    emit({pass,connected:2,rejectedParents:3,verifiedOff:true,privateMiB:Math.ceil(Number(full.split(' ').at(-1))/1048576)});
  }
  write(control,'finish');await awaitLine(control,l=>l==='EMPTY');await closed(control);
  emit({pass:true,hosts:0,accounts:0,guardClientLaunches:0});
}
run().catch(async e=>{
  for(const item of active)if(!item.done&&item!==control)item.process.stdin.end();
  if(control&&!control.done){write(control,'stop');await delay(1800);control.process.stdin.end();}
  const problem=active.map(item=>({name:item.name,code:item.code,
      reason:item===control ? item.errors.slice(-1250) : item.errors.replaceAll(test,'<test>').replaceAll(root,'<repository>').replace(/[A-Z]:[\\\/][^\n]+/gi,'<path>').slice(-380),
      states:item===control?item.lines.slice(-3):[]}));
  emit({phase,message:e.message.slice(0,560),problem});process.exitCode=1;
});
