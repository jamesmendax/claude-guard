// The production transports, route checks and reply correlator run unchanged.
// Only filesystem, OS identity, process probes and sockets are synthetic.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { EventEmitter } from "node:events";
import { registerHooks } from "node:module";
import path from "node:path";
import test from "node:test";
import { setTimeout as wait } from "node:timers/promises";

const project="R:\\Fixture\\Project";
const restricted="R:\\Fixture\\Restricted";
const redirected="R:\\Fixture\\Link";
const directory="R:\\Fixture\\Profile\\sessions";
const files=new Map();
const servers=new Map();
const physical=value=>value===redirected ? restricted+"\\Child" : value;
const memoryFiles={
  realpathSync:{native:physical},
  statSync(file){
    return {dev:1n,ino:BigInt(physical(file).length),birthtimeNs:100n,isDirectory:()=>true};
  },
  mkdirSync(dir){assert.equal(dir,directory);},
  existsSync(file){return file===directory||files.has(file);},
  readdirSync(dir){assert.equal(dir,directory);return [...files.keys()].map(file=>path.basename(file));},
  readFileSync(file){
    assert.ok(files.has(file),"Unexpected fixture file read");
    return files.get(file);
  },
  writeFileSync(file,data){assert.equal(path.dirname(file),directory);files.set(file,data);},
  rmSync(file){assert.equal(path.dirname(file),directory);files.delete(file);}
};

class MemoryChannel extends EventEmitter {
  closed=false;
  setEncoding(encoding){assert.equal(encoding,"utf8");}
  destroy(){
    if(this.closed)return;
    this.closed=true;
    this.emit("close");
    this.peer?.destroy();
  }
  end(){this.destroy();}
  write(line,callback){
    assert.ok(!this.closed);
    // Include partial frames at both ends of a delivery.
    for(let i=0;i<line.length&&!this.closed;i+=13)this.peer.emit("data",line.slice(i,i+13));
    queueMicrotask(()=>callback?.());
  }
}
const memoryNet={
  createServer(accept){
    return Object.assign(new EventEmitter(),{
      listen(key,ready){
        assert.equal(servers.has(key),false);
        this.key=key; this.listening=true;
        servers.set(key,accept); ready();
      },
      close(done){this.listening=false;servers.delete(this.key);done();}
    });
  },
  connect({path:key}){
    const receiver=servers.get(key);
    assert.ok(receiver,"Unknown in-memory destination");
    const a=new MemoryChannel(),b=new MemoryChannel();
    a.peer=b; b.peer=a;
    receiver(b);
    queueMicrotask(()=>a.emit("connect"));
    return a;
  }
};

// Unique URLs prevent a fixture from affecting other imports in the same runner.
const tag=randomUUID();
const suffix="?fixture="+tag;
const slot="bridgeFixture"+tag;
globalThis[slot]={fs:memoryFiles,net:memoryNet};
const bind="globalThis["+JSON.stringify(slot)+"]";
const mocks=new Map([
  ["node:fs","export default "+bind+".fs"],
  ["node:net","export default "+bind+".net"],
  ["node:os",'export default {userInfo:()=>({homedir:"R:\\\\Fixture\\\\Profile"})}'],
  ["node:child_process",'export function execFileSync(){throw Error("Unexpected child process")}'],
  ["./public-binding.mjs","export const binding=Object.freeze("+JSON.stringify({
    channel:"fixture",excludedProjects:[restricted]})+")"],
  ["./platform.mjs","export const IS_WINDOWS=true"],
  ["./claude-profile.mjs",'export const claudeConfigDir=()=>"R:\\\\Fixture\\\\Profile"'],
  ["./windows-runtime-info.mjs",'export const readWindowsProcessStart=pid=>pid===process.pid?"12345":null'],
  ["./windows-pipe-acl.mjs","export async function protectCurrentUserPipe(){}"]
]);
const hooks=registerHooks({
  resolve(specifier,context,next){
    if(context.parentURL?.endsWith(suffix)){
      if(mocks.has(specifier))
        return {shortCircuit:true,url:"data:text/javascript,"+encodeURIComponent(mocks.get(specifier))};
      if(specifier.startsWith("./")&&specifier.endsWith(".mjs"))
        return next(specifier+suffix,context);
    }
    return next(specifier,context);
  }
});
const load=name=>import("../src/"+name+".mjs"+suffix);
const {checkLink,visibleInventory,claudeFolder,checkArguments}=await load("agent-projects");
const {PeerEndpoint,findClaudeSession}=await load("peer-protocol");
const {ReplyForwarder}=await load("reply-forwarder");
const {nativeConversation,sidecarProject}=await load("antigravity-project");
hooks.deregister();
delete globalThis[slot];

const denied={code:"CLAUDE_PROJECT_EXCLUDED",sent:false,deliveryState:"not_sent"};
test("Claude denial applies to both endpoints, descendants and resolved aliases only",()=>{
  for(const item of [restricted,restricted.toLowerCase(),restricted+"\\Deep\\Child",redirected,
      {cwd:project,originalCwd:restricted},{path:restricted,cwd:project}]) {
    for(const peer of ["claude","claude-desktop","claude-code","claude-cli","assistant"]) {
      assert.throws(()=>checkLink(peer,"codex",project,item),denied);
      assert.throws(()=>checkLink("antigravity",peer,item,project),denied);
    }
    checkLink("codex","antigravity",item,project);
    checkLink("antigravity","codex",project,item);
  }
  assert.equal(claudeFolder(restricted+"-separate"),restricted+"-separate");
  assert.throws(()=>checkArguments({cwd:project,targetCwd:restricted}),denied);
});
test("filtered discovery does not expose excluded titles or alter the other agents' results",()=>{
  const rows=[{cwd:project,title:"Visible"},{cwd:restricted,title:"Hidden"},{cwd:redirected,title:"Hidden"}];
  const inventory={threads:rows,pinnedThreads:rows,sessions:rows,projects:rows};
  for(const list of Object.values(visibleInventory(inventory)))assert.deepEqual(list,[rows[0]]);
  assert.equal(inventory.threads.length,3);
  assert.throws(()=>visibleInventory({thread:rows[1]}),denied);
});

async function pair(t) {
  assert.equal(files.size,0);
  assert.equal(servers.size,0);
  const options={cwd:project,signalExit:false};
  const from=new PeerEndpoint({...options,name:"Sender",env:{CODEX_BRIDGE_HARDENED:"1"}});
  const to=new PeerEndpoint({...options,name:"Recipient",env:{}});
  // The in-memory peers share the test runner PID. A second registry slot
  // keeps both registrations visible. Each has its own random inbox and key.
  to.registryPath=path.join(directory,"recipient.json");
  t.after(()=>{
    from.stop();to.stop();
    assert.equal(files.size,0);
    assert.equal(servers.size,0);
  });
  await from.start();await to.start();
  return {from,to};
}

test("authenticated request and return reach exactly the original thread once",async t=>{
  const {from,to}=await pair(t);
  const thread=randomUUID(),events=[];
  const forward=new ReplyForwarder({minIntervalMs:0,deliver:async (target,record)=>{
    events.push({target,text:record.text});return {backend:"fixture"};
  }});
  t.after(()=>forward.close());
  const received=Promise.withResolvers();
  to.onMessage(item=>received.resolve(item));
  const request=from.sendAndWait(to.socketPath,"First line\nSecond line",{
    timeoutMs:2000,replyThreadId:thread,permissionMode:"prompting"
  });
  const original=await Promise.race([received.promise,request.then(()=>assert.fail("Missing request"))]);
  assert.equal(original.text,"First line\nSecond line");
  assert.equal(original.fromSocket,from.socketPath);
  await to.send(original.fromSocket,"Verified reply",{permissionMode:"prompting"});
  const {msgId,reply}=await request;
  assert.equal(msgId,original.msgId);
  assert.equal(reply.inReplyTo,msgId);
  assert.equal(reply.replyThreadId,thread);
  assert.equal(from.readDelivery(msgId).status,"reply_received");
  assert.equal(from.readDelivery(msgId).pending,false);
  assert.throws(()=>forward.enqueue(reply,randomUUID()),{code:"INVALID_REPLY_IDENTITY"});
  forward.enqueue(reply,thread);
  forward.enqueue(reply,thread);
  for(let i=0;i<100&&forward.forwardingReason();i++)await wait(5);
  assert.equal(forward.read(msgId).status,"forwarded");
  assert.deepEqual(events,[{target:thread,text:"Verified reply"}]);
  assert.equal(to.drainInbox().length,1);
  assert.equal(from.drainInbox().length,1);
});

test("an unanswered send remains pending and cannot be replayed",async t=>{
  const {from,to}=await pair(t);
  const options={timeoutMs:0,replyThreadId:randomUUID(),permissionMode:"prompting"};
  const {msgId}=await from.sendAndWait(to.socketPath,"One delivery",options);
  assert.equal(from.readDelivery(msgId).status,"sent_unconfirmed");
  await assert.rejects(from.sendAndWait(to.socketPath,"One delivery",options),{
    code:"PEER_REPLY_PENDING",sent:false,msgId
  });
  assert.equal(to.drainInbox().length,1);
  await to.send(from.socketPath,"Late reply",{permissionMode:"prompting"});
  assert.equal(from.readDelivery(msgId).reply,"Late reply");
});

test("late project revocation stops the connected transport before writing",async t=>{
  const {from,to}=await pair(t);
  let checks=0;
  await assert.rejects(from.sendAndWait(to.socketPath,"Withheld",{
    timeoutMs:0,permissionMode:"prompting",
    beforeSend(){checkLink("codex","claude",++checks===3?restricted:project);}
  }),denied);
  assert.equal(checks,3);
  assert.deepEqual(to.drainInbox(),[]);
});

test("a stale process identity and a duplicate recipient both prevent delivery",async t=>{
  const {from,to}=await pair(t);
  const saved=JSON.parse(files.get(to.keyPath));
  files.set(to.keyPath,JSON.stringify({...saved,procStart:"12346",procStartFt:"12346"}));
  await assert.rejects(from.send(to.socketPath,"Withheld"),/authentication key/);
  files.set(to.keyPath,JSON.stringify(saved));
  const first={...to.registry,entrypoint:"claude-desktop"};
  const second={...first,sessionId:randomUUID()};
  const duplicate=path.join(directory,"other.json");
  files.set(to.registryPath,JSON.stringify(first));
  files.set(duplicate,JSON.stringify(second));
  try {
    assert.throws(()=>findClaudeSession(first.name,{desktopOnly:true}),/unambiguous/);
    assert.equal(findClaudeSession(first.sessionId,{desktopOnly:true,expectedCwd:project}).sessionId,first.sessionId);
    assert.throws(()=>findClaudeSession(first.sessionId,{desktopOnly:true,expectedCwd:restricted}),/expectedCwd/);
    await assert.rejects(from.send(to.socketPath,"Withheld"),/unique live session/);
    assert.deepEqual(to.drainInbox(),[]);
  } finally { files.delete(duplicate); }
});

function sidecar(provider="codex"){
  const projectId=randomUUID();
  const sender={id:randomUUID(),provider,cwd:project,accountFingerprint:"a".repeat(64)};
  const config={sidecars:{"codex-bridge":{enabled:true,projectId}}};
  const selected={id:projectId,sidecar:{sidecarId:"codex-bridge"},projectResources:{folders:[project]}};
  const read=file=>path.basename(file)==="config.json"?config:selected;
  const request={sender,requestId:randomUUID(),prompt:"Synthetic task",...sidecarProject(sender,read)};
  const calls=[],observed=[],sending=new Set();
  const deliveries={
    dispatch:async(input,send,action)=>{
      assert.equal(input.sender.id,sender.id);
      assert.equal(input.sender.nativeProject.projectId,projectId);
      assert.equal(input.cwd,null);
      assert.equal(action.operation,input.conversationId?"native-followup":"native-start");
      return send();
    },
    captureObservation:(id,item)=>observed.push({id,item})
  };
  const runNative=async input=>{
    await input.beforeDispatch({projectId});
    calls.push([input.command,input.conversationId,input.prompt]);
    return {ok:true};
  };
  return {request,selected,calls,observed,sending,read,
    run:(checkParent=async()=>{})=>nativeConversation({request,deliveries,read,runNative,checkParent,env:{},sending})};
}
test("Antigravity uses the selected project and exact follow-up conversation",async()=>{
  const f=sidecar();
  await f.run();
  const id=f.request.conversationId=randomUUID();
  f.request.requestId=randomUUID();
  await f.run();
  assert.deepEqual(f.calls,[["native-start",null,"Synthetic task"],["native-followup",id,"Synthetic task"]]);
  assert.equal(f.observed[1].id,f.request.requestId);
  assert.equal(f.observed[1].item.projectId,f.request.projectId);
  assert.equal(f.sending.size,0);
});

test("project remapping between reservation and delivery cancels Antigravity dispatch",async()=>{
  const f=sidecar();
  let checks=0;
  await assert.rejects(f.run(async()=>{
    if(++checks===2)f.selected.projectResources.folders=[project+"\\Changed"];
  }),{code:"ANTIGRAVITY_SIDECAR_PROJECT_CHANGED",sent:false});
  assert.equal(checks,2);
  assert.equal(f.sending.size,0);
  assert.deepEqual(f.calls,[]);
  assert.deepEqual(f.observed,[]);
});

test("only Claude routing refuses an excluded resource in the same Antigravity project",()=>{
  for(const provider of ["codex","claude"]){
    const f=sidecar(provider);
    f.selected.projectResources.folders=[restricted+"\\Nested"];
    const inspect=()=>sidecarProject(f.request.sender,f.read);
    if(provider==="claude")assert.throws(inspect,denied);
    else assert.equal(inspect().projectId,f.request.projectId);
  }
});
