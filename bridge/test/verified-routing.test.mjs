// Exercise the public MCP schema, project resolver, receipts and history reader.
// Only isolated accounts, local test files and an in-memory desktop are used.
import assert from 'node:assert/strict';
import {randomUUID as uuid,createHash} from 'node:crypto';
import {registerHooks} from 'node:module';
import {tmpdir} from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
export {McpServer,StdioServerTransport,z} from '../vendor/runtime.mjs';

const src=new URL('../src/',import.meta.url).href;
const deny=()=>{throw Error('Unexpected interaction with a desktop or account');};
const accounts={codex:{status:'verified',fingerprint:'e'.repeat(64)},claude:{status:'verified',fingerprint:'b'.repeat(64)}};
const native={role:'native-relay-companion.mjs',owner:'codex',pid:1,stopping:false};
export const binding={excludedProjects:[],helperHashes:{}},bridgeRoot=src;
export const installed=true,portLease=()=>native,leaseFor=deny,gated=()=>true;
export const readCodexAccountContext=()=>accounts.codex,readClaudeAccountContext=()=>accounts.claude;
export const registerBackgroundTools=()=>{},registerFleetSessionTools=()=>{},fleetSender=deny,BACKGROUND_WORKER_GUIDANCE='';
export const registerAssistant=()=>({busy:()=>false,close:async()=>{}});
export const exitWhenClientCloses=deny,exitForVersionRequest=deny,cloneReloadState=structuredClone;
export const createReloadControl=()=>({listen(){},run:fn=>fn()});
export const resolveAntigravitySenderContext=deny,readAntigravityConfigurationJson=deny,stopProcessInspectors=deny;
export const readClaudeDesktopContext=deny,readClaudeDesktopTasks=deny,readClaudeInboundPolicy=deny;
export const PeerEndpoint=deny,listClaudeSessions=deny,assertClaudeSessionProcess=deny,protectCurrentUserPipe=deny;
export const recoverClaudeDesktopSession=deny,sameClaudeDesktopRecipient=deny;
export const createHardenedRootPolicy=deny,hardenedBridgeEnabled=()=>true;
export const IS_WINDOWS=true,IS_MACOS=false,PLATFORM_LABEL='Windows',homeDir=deny;
export const runDesktopTool=async(from,to,job)=>{
  assert.equal(from,'antigravity');assert(['codex','claude'].includes(to));return job();
};
const adapters=new Set(['public-binding','guard-service','gate-channel','guarded-assistant-tools','platform',
  'host-libraries-mcp','antigravity-sender-context','hardened-root-policy','claude-sender-context',
  'background-relay-mcp','fleet-session-tools','cli-version','reload-control','desktop-resident',
  'peer-protocol','claude-desktop-context','claude-inbound-policy','claude-session-router',
  'windows-pipe-acl','desktop-account-context','codex-account-context'].map(name=>'./'+name+'.mjs'));
function direct(file){
  const full=path.resolve(file);
  for(let p=full;;p=path.dirname(p)){
    const stat=fs.lstatSync(p);
    assert(!stat.isSymbolicLink()&&(stat.isDirectory()||(stat.isFile()&&stat.nlink===1)));
    assert.equal(fs.realpathSync.native(p),p);
    if(path.dirname(p)===p)return full;
  }
}
function directory(parent,name){
  const folder=path.join(direct(parent),name);
  assert.equal(path.dirname(folder),parent);
  fs.mkdirSync(folder);
  return direct(folder);
}
function clear(root,dir=root){
  assert(dir===root||dir.startsWith(root+path.sep));
  for(const name of fs.readdirSync(direct(dir))){
    const item=direct(path.join(dir,name));
    if(fs.lstatSync(item).isDirectory())clear(root,item);
    else{
      assert(/^(?:rollout-[0-9T-]+-[a-f0-9-]{36}\.jsonl|[a-f0-9-]{36}\.json)$/.test(name));
      fs.unlinkSync(item);
    }
  }
  fs.rmdirSync(direct(dir));
}
test('A cross-project message requires a unique receiver and preserves its original approval and receipt',async t=>{
  const home=directory(direct(tmpdir()),'MessageExchange-'+uuid());
  const savedPolicy=process.env.CODEX_BRIDGE_PROJECT_POLICY;
  delete process.env.CODEX_BRIDGE_PROJECT_POLICY;
  let calls=0,bridge,deliveries;
  const hook=registerHooks({resolve(name,context,next){
    if(context.parentURL?.startsWith(src)){
      if(adapters.has(name))return {shortCircuit:true,url:import.meta.url};
      if(name==='node:net')return {shortCircuit:true,url:'data:text/javascript,export default {}'};
      if(name==='node:child_process')return {shortCircuit:true,url:'data:text/javascript,export function execFile(){throw Error()}export const spawnSync=execFile;'};
    }
    return next(name,context);
  }});
  t.after(async()=>{
    try{await deliveries?.drain();await bridge?.close();}
    finally{
      hook.deregister();
      if(savedPolicy!==undefined)process.env.CODEX_BRIDGE_PROJECT_POLICY=savedPolicy;
      clear(home);
    }
  });
  const from=directory(home,'Sender'),cwd=directory(home,'Receiver');
  Object.assign(binding,{codexHome:home,state:home,excludedProjects:[from,cwd]});
  const logs=['sessions','2001','01','01'].reduce(directory,home);
  const project={path:cwd,projectKind:'local',projectId:uuid(),hostId:'local'};
  const target={kind:'codex',hostId:'local',id:uuid(),cwd,projectId:project.projectId};
  const sender={id:uuid(),provider:'antigravity',surface:'desktop',cwd:from,status:'verified',
    projectId:uuid(),mode:'prompting',permissionFingerprint:'a'.repeat(64)};
  sender.conversationId=sender.id;
  const line=(type,payload)=>JSON.stringify({type,payload})+'\n';
  const history=path.join(direct(logs),'rollout-2001-01-01T00-00-00-'+target.id+'.jsonl');
  fs.writeFileSync(history,line('session_meta',{id:target.id,cwd,originator:'Codex Desktop',source:'vscode'}),{flag:'wx'});
  const {createAntigravityOutboundBridge}=await import('../src/antigravity-outbound-bridge.mjs');
  const {createAntigravityOutboundTargets}=await import('../src/antigravity-outbound-targets.mjs');
  const {AntigravityDeliveries}=await import('../src/antigravity-deliveries.mjs');
  const {NativeToolsClient,resolveNativeToolsPipePath}=await import('../src/native-relay.mjs');
  const {checkLink}=await import('../src/agent-projects.mjs');
  for(const dir of [from,cwd])for(const peer of ['assistant','claude','claude-cli'])
    assert.throws(()=>checkLink('codex',peer,dir),{code:'CLAUDE_PROJECT_EXCLUDED'});
  const env={CODEX_APP_TOOLS_PIPE_PATH:'inherited'};
  assert.equal(await resolveNativeToolsPipePath({env}),null);
  const client=new NativeToolsClient({env,resolveSocketPath:async()=>{calls++;return null;}});
  assert.equal(client.socketPath,undefined);
  await assert.rejects(client.dispatchDesktop({executorThreadId:uuid(),operation:'list_projects',arguments:{}}),
    {code:'NATIVE_PIPE_UNAVAILABLE'});
  assert.equal(calls,1);
  client.close();
  const executorThreadId=uuid(),received=[];
  let ambiguous=false,change=false,drop=false,turn=null;
  const relay={async requestDesktop(name,args,{beforeSend}){
    await beforeSend();
    let result;
    if(name==='list_projects')result={projects:[project,...(ambiguous?[{...project,projectId:uuid()}]:[])]};
    else if(name==='list_threads')result={threads:[target],pinnedThreads:[]};
    else if(name==='read_thread'){
      assert.equal(args.threadId,target.id);
      if(change)sender.permissionFingerprint='d'.repeat(64);
      result={thread:target,turns:turn?[{id:turn}]:[]};
    }else{
      assert.equal(name,'send_message_to_thread');
      assert.equal(args.threadId,target.id);
      received.push(args.prompt);
      if(drop)throw Error('Lost acknowledgement');
      result={threadId:target.id,status:'accepted'};
    }
    return {executorThreadId,result};
  }};
  const roots={assert:value=>assert([from,cwd].includes(value)),capture:value=>value,recheck:value=>assert.equal(value,from)};
  const targets=createAntigravityOutboundTargets({relay,roots,env:{}});
  deliveries=new AntigravityDeliveries(path.join(home,'antigravity-bridge','outbound-deliveries'));
  bridge=createAntigravityOutboundBridge({targets,deliveries,rootPolicy:roots,env:{},resolveSender:async()=>({...sender})});
  let sequence=0;
  const requests=new Map();
  const transport={async start(){},async close(){},async send(reply){requests.get(reply.id)?.(reply);}};
  await bridge.server.connect(transport);
  async function rpc(method,params){
    const id=++sequence;
    const reply=new Promise(resolve=>requests.set(id,resolve));
    try{
      transport.onmessage({id,method,jsonrpc:'2.0',params});
      const frame=await reply;
      assert(!frame.error,frame.error?.message);
      return frame.result;
    }finally{requests.delete(id);}
  }
  await rpc('initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'fixture',version:'1'}});
  transport.onmessage({jsonrpc:'2.0',method:'notifications/initialized'});
  const fresh=()=>({target:'codex',conversationId:target.id,prompt:'Synthetic task '+uuid(),requestId:uuid(),cwd});
  const call=(name,args)=>rpc('tools/call',{name,arguments:args});
  const read=({requestId})=>call('read_agent_delivery',{requestId});
  const submit=async args=>{
    const reply=await call('send_to_agent_task',args);
    await deliveries.drain();
    return reply.structuredContent?.status==='pending'?read(args):reply;
  };
  const refused=async args=>{
    const reply=await submit(args);
    assert(reply.isError||reply.structuredContent?.status==='failed');
    assert.equal(received.length,0);
  };
  await refused({...fresh(),projectId:'malformed'});
  await refused({...fresh(),projectId:uuid()});
  await refused({...fresh(),conversationId:uuid()});
  ambiguous=true;await refused(fresh());ambiguous=false;
  change=true;await refused(fresh());change=false;
  sender.permissionFingerprint='a'.repeat(64);
  const request=fresh(),result=await submit(request);
  assert.equal(result.structuredContent?.status,'accepted',JSON.stringify(result.content));
  assert.equal(received.length,1);
  assert(received[0].endsWith(request.prompt)&&received[0].includes(request.requestId));
  const answer='Synthetic answer '+uuid();
  turn=uuid();
  const record=(type,payload)=>line(type,{thread_id:target.id,turn_id:turn,...payload});
  const output='<codex_delegation>\n  <source_thread_id>'+executorThreadId+'</source_thread_id>\n  <input>'+received[0]+'</input>\n</codex_delegation>';
  fs.appendFileSync(direct(history),record('event_msg',{type:'task_started'})+record('turn_context',{cwd})+
    record('response_item',{type:'function_call_output',name:'send_message_to_thread',namespace:'codex_app',output})+
    record('response_item',{type:'message',role:'assistant',phase:'final_answer',id:uuid(),content:[{type:'output_text',text:answer}]})+
    record('event_msg',{type:'task_complete'}));
  const done=(await read(request)).structuredContent;
  assert.equal(done.status,'reply_received');
  assert.equal(done.result.reply,answer);
  assert.equal(done.result.turnId,turn);
  assert.equal(done.result.replySha256,createHash('sha256').update(answer).digest('hex'));
  await submit({...request,projectId:project.projectId});
  assert.equal(received.length,1);
  drop=true;
  const uncertain=fresh();
  assert.equal((await submit(uncertain)).structuredContent.status,'unknown');
  drop=false;
  const repeated=(await submit(uncertain)).structuredContent;
  assert.equal(repeated.status,'unknown');
  assert.equal(repeated.retrySafe,false);
  assert.equal(received.length,2);
  accounts.codex.fingerprint='1'.repeat(64);
  assert((await read(request)).isError);
});
