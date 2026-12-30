import {channelStreams} from "./gate-channel.mjs";
// A waiting connection handles only MCP discovery. A request that can
// perform work always runs in the original SDK and its original host process.
// No second process, per-chat watcher, saved client handshake or app socket.
import fs from "node:fs";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";
import { PassThrough, Writable } from "node:stream";
import { createHash } from "node:crypto";

const fail=()=>new Error("The idle MCP connection cannot resume its original service.");
const protocols=new Set(["2024-11-05","2025-03-26","2025-06-18","2025-11-25"]);
const packet=data=>Buffer.from(JSON.stringify(data)+"\n");
const object=x=>x!==null && typeof x==="object" && !Array.isArray(x);
const idOk=x=>typeof x==="string"||Number.isSafeInteger(x);
const empty=x=>x===undefined||object(x)&&Object.keys(x).every(k=>k==="_meta"&&object(x[k]));
const limit=131072;
let streams;
export function deferredStdio() {
  if(!streams)return channelStreams();
  const current=streams;
  streams=null;
  return current;
}
export function loadCatalog() {
  const file=new URL("./standby-tools.json",import.meta.url);
  const bytes=fs.readFileSync(file);
  if(bytes.length>524288 || createHash("sha256").update(bytes).digest("hex")!=="e2046bdaf65ef3cd6e98fdd0a558880b0ef222b3146ad1e565875b2f5886d823")throw fail();
  return JSON.parse(bytes);
}
export function serviceKey(role,owner) {
  if(role==="antigravity-bridge.mjs" && owner==="claude")return "antigravity-bridge-claude";
  return path.basename(role,".mjs");
}

// The queued-delivery folder is the only input outside the stdio connection.
// Wake for an outstanding delivery even if its owner never invokes a tool.
// A missing folder needs a low-cost existence check, not a profile watcher.
export async function watchQueue(env,wake) {
  if(env.CODEX_BRIDGE_HARDENED==="1"||["off","false","0"].includes(String(env.CLAUDE_BRIDGE_QUEUED_DELIVERY??"").toLowerCase()))return ()=>{};
  const {claudeConfigDir}=await import("./claude-profile.mjs");
  const root=path.join(claudeConfigDir({env}),"bridge-delivery-queue");
  const pattern=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.json$/;
  let watcher,timer,stopped=false;
  function close(){
    stopped=true;
    clearTimeout(timer);
    watcher?.close();
  }
  const ready=()=>{if(!stopped)wake();};
  async function check() {
    if(stopped)return;
    try {
      const dir=fs.lstatSync(root,{throwIfNoEntry:false});
      if(!dir) {
        timer=setTimeout(check,15000);
        timer.unref();
        return;
      }
      if(!/^[a-z]:\\/i.test(root)||!dir.isDirectory()||dir.isSymbolicLink()||path.relative(root,fs.realpathSync.native(root)))throw fail();
      watcher=fs.watch(root,{persistent:false},(event,name)=>{if(!name||pattern.test(name))ready();});
      watcher.on("error",ready);
      if(fs.readdirSync(root).some(name=>pattern.test(name))){
        const {createQueuedDeliveryStore}=await import("./queued-claude-delivery.mjs");
        if(!stopped && createQueuedDeliveryStore({root}).pending().length) ready();
      }
    } catch {ready();}
  }
  void check();
  return close;
}

export async function startConnection({lease,load,env=process.env,source=process.stdin,output=process.stdout,
    catalog=loadCatalog,observer=watchQueue,unchanged=()=>true}) {
  const {role,owner}=lease;
  if(role==="claude-bridge.mjs" || role==="antigravity-sidecar.mjs" ||
      role==="native-relay-companion.mjs"&&lease.leader)return load();
  const service=catalog()[serviceKey(role,owner)];
  if(!service||!Array.isArray(service.tools)||!service.init?.serverInfo)throw fail();
  let pending=Buffer.alloc(0),hello,advertised,initialized;
  let activating=false,closing=false,unwatch=()=>{};
  let input,outputStream;
  const detach=()=>{
    source.pause();source.off("data",consume);
    for(const key of ["error","end","close"])source.off(key,closed);
    process.off("SIGTERM",closed);process.off("SIGINT",closed);
    unwatch();
  };
  const closed=()=>{void lease.stop();};
  const stop=async()=>{
    closing=true;
    detach();
    pending=Buffer.alloc(0);hello=advertised=initialized=null;
    return true;
  };
  function emit(id,result){
    if(output.write(packet({jsonrpc:"2.0",id,result}))===false){
      source.pause();
      output.once("drain",()=>{if(!activating&&!closing)source.resume();});
    }
  }
  async function wake() {
    if(activating || closing || lease.stopping)return;
    activating=true;
    detach();
    let timeout;
    try {
      lease.takeStandby();
      if(!unchanged())throw fail();
      input=new PassThrough();
      const ack=Promise.withResolvers();
      let expect=!!hello;
      let line="";
      outputStream=new Writable({write(data,encoding,done){
        if(!expect){output.write(data,done);return;}
        try {
          line+=data.toString("utf8");
          if(line.length>limit)throw fail();
          if(line.endsWith("\n")){
            const result=JSON.parse(line);
            if(result.id!==hello.id || result.jsonrpc!=="2.0" || result.error ||
              !isDeepStrictEqual(result.result,advertised))throw fail();
            line="";expect=false;ack.resolve(true);
          }
        } catch {ack.resolve(false);}
        done();
      }});
      if(streams)throw fail();
      streams=[input,outputStream];
      await load();
      if(streams || !lease.stopHandler || lease.stopping || !unchanged())throw fail();
      if(hello){
        timeout=setTimeout(()=>ack.resolve(false),15000);
        input.write(packet(hello));
        if(!await ack.promise || lease.stopping)throw fail();
        clearTimeout(timeout);
        if(initialized)input.write(packet(initialized));
      }
      hello=advertised=initialized=null;
      if(lease.stopping || !unchanged())throw fail();
      if(pending.length)input.write(pending);
      pending=Buffer.alloc(0);
      source.pipe(input);
    } catch {
      streams=null;
      input?.destroy();outputStream?.destroy();
      if(!lease.stopHandler)lease.bind(async()=>false);
      void lease.stop(!lease.stopping);
    } finally {clearTimeout(timeout);}
  }
  function consume(bytes) {
    if(closing||activating||lease.stopping)return;
    pending=pending.length?Buffer.concat([pending,bytes]):Buffer.from(bytes);
    while(pending.length){
      const end=pending.indexOf(10);
      if(end<0 && pending.length<limit)return;
      if(end<0||end>=limit)return void wake();
      let message;
      try {message=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(pending.subarray(0,end)));}
      catch {return void wake();}
      if(!object(message)||message.jsonrpc!=="2.0"||"result" in message||"error" in message)return void wake();
      const {params,id,method}=message;
      if(!hello && method==="initialize" && idOk(id) && protocols.has(params?.protocolVersion) &&
        object(params.capabilities) && typeof params.clientInfo?.name==="string" &&
        typeof params.clientInfo?.version==="string"){
        hello=message;
        advertised={...service.init,protocolVersion:params.protocolVersion};
        emit(id,advertised);
      } else if(hello && !initialized && method==="notifications/initialized" && id===undefined && empty(params)){
        initialized=message;
      } else if(initialized && method==="tools/list" && idOk(id) && empty(params)) {
        emit(id,{tools:service.tools});
      } else if(hello && method==="ping" && idOk(id) && empty(params)){
        emit(id,{});
      } else return void wake();
      pending=Buffer.from(pending.subarray(end+1));
    }
  }
  lease.standby(stop,wake);
  if(lease.stopping)return;
  source.once("error",closed);source.once("end",closed);source.once("close",closed);
  if(source===process.stdin) {process.once("SIGTERM",closed);process.once("SIGINT",closed);}
  source.on("data",consume);
  if(source.destroyed||source.readableEnded){closed();return;}
  if(role==="index.mjs"){
    try {
      const remove=await observer(env,wake);
      if(closing||activating||lease.stopping) remove();
      else unwatch=remove;
    } catch {void wake();}
  }
}
