// Windows MCP connections own their existing stdio stream. An enabled Guard
// grants a revocable local lease. There is no watcher or fallback process.
import net from "node:net";
import {binding} from "./public-binding.mjs";

export const revision = "guard-identity-v1";
export const version = "2.7.5+local.13";
export const endpoint = "\\\\.\\pipe\\LOCAL\\" + binding.channel;
const relay = "native-relay-companion.mjs";
export const installed = true;
const invalid = () => Object.assign(new Error("MCP Bridge is off or unavailable. Check the Bridge setting in Claude Guard."),
    {code:"BRIDGE_STOPPED", sent:false, deliveryState:"not_sent", phase:"lifecycle"});
export function roleOwner(role, env) {
  switch (role) {
    case "native-relay-companion.mjs": case "claude-bridge.mjs": return "codex";
    case "index.mjs": return "claude";
    case "antigravity-bridge.mjs":
      if (["claude","codex"].includes(env.ANTIGRAVITY_BRIDGE_CALLER)) return env.ANTIGRAVITY_BRIDGE_CALLER;
      break;
    case "antigravity-sidecar.mjs": case "antigravity-outbound-bridge.mjs": return "antigravity";
  }
  throw invalid();
}

let current = null;
export function leaseFor(role) {
  if (!current || current.role !== role || current.stopping) throw invalid();
  return current;
}
export function requireOpen() {
  if (!current || current.stopping) throw invalid();
}
export function matchesDispatcher(pid) {
  return !!current && !current.stopping && current.pid === pid;
}
export function portLease() { return current; }

// No tool arguments, credentials, permission data or chat identifiers cross
// this channel. A clean terminal receipt follows application shutdown.
export class GuardLease {
  constructor(role, owner, {open=()=>net.connect(endpoint),quit=code=>process.exit(code),timeout=8000}={}) {
    this.role=role; this.owner=owner; this.open=open; this.quit=quit; this.timeout=timeout;
    this.pid=0; this.leader=false; this.stopping=false; this.ended=false; this.failure=false;
    this.active=0;this.idle=[];this.stopHandler=null;this.appointed=null;
  }
  start() {
    if(this.started||this.ended||this.stopping)return Promise.reject(invalid());
    this.started=true;
    return new Promise((resolve,reject)=>{
      let buffer="", greeted=false, accepted=false;
      const socket=this.socket=this.open();
      const timer=setTimeout(()=>{socket.destroy();lost();},this.timeout);
      const lost=()=>{
        clearTimeout(timer);
        if(this.ended)return;
        if (!accepted) {this.ended=true;socket.destroy();reject(invalid());return;}
        if(!this.stopping) this.stop(true);
      };
      socket.on("error",lost);
      socket.once("close",lost);
      socket.once("end",lost);
      socket.once("connect",()=>{
        if(this.ended)return;
        greeted=true;
        socket.write(JSON.stringify({op:"join",revision,version,role:this.role,owner:this.owner,pid:process.pid})+"\n");
      });
      socket.on("data",bytes=>{
        if (this.ended) return;
        try {
          buffer+=bytes.toString("utf8");
          if(!greeted || buffer.length>2048)throw invalid();
          while(buffer.includes("\n")){
            const i=buffer.indexOf("\n");
            const value=JSON.parse(buffer.slice(0,i));buffer=buffer.slice(i+1);
            if(!accepted) {
              if(value?.version!==version||value.revision!==revision||value.ready!==true||
                !Number.isSafeInteger(value.pid)||value.pid<1||value.pid>2147483647||value.pid===process.pid||
                Object.keys(value).length!==(this.role===relay?5:4)||
                (this.role===relay ? typeof value.leader!=="boolean" : "leader" in value))throw invalid();
              clearTimeout(timer);
              this.pid=value.pid;this.leader=value.leader===true;accepted=true;
              resolve(this);
            } else if (value?.op==="stop"&&Object.keys(value).length===1) {
              this.stop();
            } else if (value?.op==="lead"&&Object.keys(value).length===1&&this.role===relay&&!this.leader&&!this.stopping) {
              this.leader=true;this.promote();
            } else throw invalid();
          }
        } catch {socket.destroy();lost();}
      });
    });
  }
  standby(stop,wake) {
    if(this.stopping||this.stopHandler||this.warming||typeof wake!=="function")throw invalid();
    this.wake=wake;
    this.bind(stop);
  }
  takeStandby() {
    if(!this.wake||this.stopping||this.warming)throw invalid();
    this.wake=null;this.stopHandler=null;this.warming=true;
  }
  onLeadership(start) {
    if(this.role!==relay || this.appointed) throw invalid();
    this.appointed=start;
    if(this.leader)this.promote();
  }
  promote() {
    if(this.wake&&!this.stopping){void this.wake();return;}
    if(!this.appointed||this.stopping||this.activation)return;
    this.activation=Promise.resolve().then(()=>this.stopping ? undefined : this.appointed())
      .catch(()=>{this.stop(true);});
  }
  async use(handler) {
    if(!this.pid||this.stopping)throw invalid();
    this.active++;
    try{return await handler();}
    finally {
      if(--this.active===0)for(const release of this.idle.splice(0))release();
    }
  }
  async drain() {
    if(this.active) await new Promise(resolve=>this.idle.push(resolve));
  }
  bind(stop) {
    if(this.stopHandler||typeof stop!=="function")throw invalid();
    this.warming=false;
    this.stopHandler=stop;
    if(this.stopping)this.stop();
    return this;
  }
  stop(uncertain=false) {
    this.failure ||= uncertain;
    if(!this.stopping) this.stopping=true;
    if(this.closing || this.ended || !this.stopHandler)return this.closing;
    this.closing=Promise.resolve().then(async()=>{
      try {
        await this.activation;
        if(await this.stopHandler()===false)this.failure=true;
      } catch {this.failure=true;}
      this.ended=true;
      await new Promise(resolve=>{
        let sent=false;
        const done=()=>{if(sent)return;sent=true;clearTimeout(timer);resolve();};
        const timer=setTimeout(done,1000);
        if(this.socket.destroyed||!this.socket.writable)return done();
        this.socket.once("error",done);
        try{this.socket.end(JSON.stringify({op:this.failure?"uncertain":"drained"})+"\n",done);}
        catch{done();}
      });
      this.quit(this.failure?1:0);
    });
    return this.closing;
  }
}

let joining=false;
export async function joinGuard(role,env=process.env) {
  if(current || joining || !installed)throw invalid();
  const lease=new GuardLease(role,roleOwner(role,env));
  joining=true;
  try{ current=await lease.start();return lease; }
  finally {joining=false;}
}
