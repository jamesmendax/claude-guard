// The only dispatcher belongs to Claude Guard. Never start a tray from a tool.
import net from "node:net";
import {matchesDispatcher, requireOpen, installed, revision, endpoint, version} from "./guard-service.mjs";
const failure = (message, code = "DESKTOP_BRIDGE_UNAVAILABLE") =>
  Object.assign(new Error(message), {code, sent:false, deliveryState:"not_sent", phase:"desktop_bridge"});
function open() {
  return new Promise((resolve,reject)=>{
    const socket=net.connect(endpoint);
    socket.on("error",()=>{});
    const pending=setTimeout(()=>socket.destroy(failure("Desktop bridge connection timed out.")),4000);
    socket.once("error",err=>{clearTimeout(pending);reject(err);});
    socket.once("connect",()=>{clearTimeout(pending);resolve(socket);});
  });
}

function exchange(socket, data) {
  return new Promise((resolve, reject) => {
    let body = "";
    const timer = setTimeout(() => socket.destroy(), 8000);
    const cleanup = () => {
      clearTimeout(timer);
      socket.off("error", fail);
      socket.off("end", fail);
      socket.off("close", fail);
      socket.off("data", receive);
    };
    const fail = () => {
      cleanup();
      reject(failure("Desktop dispatcher closed the request."));
    };
    const receive = chunk => {
      body += chunk.toString("ascii");
      if (body.length > 1024) { fail(); socket.destroy(); return; }
      if (!body.includes("\n")) return;
      try {
        const reply = JSON.parse(body);
        cleanup();
        resolve(reply);
      } catch {
        fail();
      }
    };
    socket.once("error", fail);
    socket.once("end", fail);
    socket.once("close", fail);
    socket.on("data", receive);
    try {
      socket.write(JSON.stringify(data) + "\n");
    } catch {
      fail();
    }
  });
}

const isPid = value => Number.isSafeInteger(value) && value > 0 && value <= 2147483647;
const isStart = value => typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value)
  && BigInt(value) <= 2650467743999999999n;
const guardRequired = () => failure(
  "MCP Bridge could not confirm the exact Claude CLI process under Claude Guard.",
  "CLAUDE_GUARD_REQUIRED");

function cliIdentity(proof) {
  const pid = proof?.pid, processStart = proof?.processStart;
  if (!isPid(pid) || !isStart(processStart)) throw guardRequired();
  return {pid, processStart};
}

function verifiedGuard(reply, identity) {
  if (reply?.ready !== true || reply.blocked || !isPid(reply.pid)
      || reply.cliPid !== identity.pid || reply.processStart !== identity.processStart
      || !isPid(reply.guardPid) || reply.guardPid === identity.pid
      || reply.pid === identity.pid || reply.pid === reply.guardPid
      || !isStart(reply.guardStart) || BigInt(reply.guardStart) > BigInt(identity.processStart)) {
    throw guardRequired();
  }
  return {guardPid:reply.guardPid, guardStart:reply.guardStart};
}


async function acquire(){
  requireOpen();
  const socket=await open();
  try {
    const status=await exchange(socket,{op:"status"});
    if(status?.revision!==revision || !isPid(status.pid) || (installed && status.version!==version)
      || !matchesDispatcher(status.pid))
      throw failure("Check the installed Guard and Bridge versions. No request was sent.", "DESKTOP_BRIDGE_PROTOCOL_MISMATCH");
    if(status.stopping!==false) throw failure("MCP Bridge is stopping.");
    return {socket,status};
  }catch(error){socket.destroy();throw error;}
}

export async function desktopStatus() {
  let owner;
  try{owner=await acquire();return owner.status;}
  catch(error){if(error.code==="ENOENT"||error.code==="BRIDGE_STOPPED")return {pid:null,active:0,stopping:true,icon:false};throw error;}
  finally {owner?.socket.end();}
}

async function authorize(packet,proof=null){
  const {socket,status}=await acquire();
  try{
    requireOpen();
    const reply=await exchange(socket,{...packet,revision});
    requireOpen();
    if(reply?.blocked==="CLAUDE_GUARD_REQUIRED")
      throw failure("A protected Claude session could not be confirmed.",reply.blocked);
    if(reply?.ready!==true||reply.pid!==status.pid||reply.revision!==revision||!matchesDispatcher(reply.pid))
      throw failure("The Guard dispatcher changed. No task was sent.");
    const guard=proof?verifiedGuard(reply,proof):null;
    return {socket,guard,owner:Object.freeze({pid:status.pid,revision})};
  }catch(error){socket.destroy();throw error;}
}

export async function verifyGuardedCli(proof){
  const identity=cliIdentity(proof);
  const {socket,guard}=await authorize({op:"verifyCli",...identity},identity);
  socket.end("{}\n");return guard;
}

export function deliveryComplete(result){
  const data=result?.structuredContent??result;
  const blocked=new Set(["failed","unknown","pending","preparing","running","held","queued","blocked","unconfirmed","rejected","expired","cancelled","refused","denied","sent_unconfirmed","sent-unconfirmed"]);
  return !result?.isError && !data?.isError && data?.ok!==false && !blocked.has(data?.status)
    && !["unknown","not_sent","unconfirmed"].includes(data?.deliveryState);
}

export async function dispatch(from,to,work,proof){
  if([from,to].includes("assistant")&&(!["codex","antigravity"].includes(from)||to!=="assistant"))
    throw failure("An assistant must be requested from a connected app.");
  const cli=from==="claude-cli"||to==="claude-cli";
  if (cli && !((from==="claude-cli"&&["codex","antigravity"].includes(to))||(from==="codex"&&to==="claude-cli")))
    throw guardRequired();
  const identity=cli ? cliIdentity(proof) : null;
  const {socket,owner}=await authorize({op:"dispatch",from,to,...identity},identity);
  let ok=false;
  try{
    requireOpen();
    const result=await work(owner);
    ok=deliveryComplete(result);
    return result;
  }finally{socket.end(JSON.stringify({ok})+"\n");}
}

export async function runDesktopTool(from,to,work,proof){
  if(!installed) {
    if([from,to].includes("claude-cli")||[from,to].includes("assistant"))throw guardRequired();
    return work();
  }
  return dispatch(from,to,work,proof);
}
