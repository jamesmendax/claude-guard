// A native transcript observation confirms receipt, never completion.
// No prompt, incoming text or local address is retained in a receipt.
import fs from "node:fs";
import path from "node:path";
import { desktopRoute } from "./desktop-route-policy.mjs";
import {createHash} from "node:crypto";
import {isDeepStrictEqual} from "node:util";

const uuid = value => typeof value === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(value);
const pin = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const identity = value => createHash("sha256").update(value).digest("hex");
export function requestDigest(text) {
  return identity(text.normalize("NFC").replace(/\r\n?/g,"\n").trim());
}
export function transcriptVersion(stat) {
  return [stat.dev,stat.ino,stat.mtimeNs,stat.ctimeNs,stat.size].join(":");
}
export function exactScope(child,parent) {
  if (typeof child !== "string" || !path.isAbsolute(child) || path.resolve(child) !== child) return false;
  const within = (a,b) => {
    const segment=path.relative(b,a);
    return segment==="" || (segment!==".." && !segment.startsWith(".."+path.sep) && !path.isAbsolute(segment));
  };
  if (!within(child,parent)) return false;
  if (!path.relative(parent,child)) return true;
  try {
    return within(fs.realpathSync.native(child),fs.realpathSync.native(parent));
  } catch { return false; }
}
function stableFile(file) {
  const stat=fs.lstatSync(file,{bigint:true});
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink!==1n) throw Error("Not a single regular transcript");
  return transcriptVersion(stat);
}

// Read complete records from one verified handle. Do not allocate a second
// copy of the whole file. Preserve strict UTF-8 across chunk boundaries.
function* linesOf(fd,length) {
  if(!Number.isSafeInteger(length)||length<1)throw new Error("No complete record");
  const buffer=Buffer.allocUnsafe(Math.min(65536,length));
  const decoder=new TextDecoder("utf-8",{fatal:true});
  let parts=[];
  while(length>0) {
    const n=fs.readSync(fd,buffer,0,Math.min(length,buffer.length),null);
    if(n<=0)throw new Error("Incomplete read");
    length-=n;
    let offset=0;
    const data=buffer.subarray(0,n);
    while(offset<n) {
      const i=data.indexOf(10,offset);
      if(i<0) {
        parts.push(decoder.decode(data.subarray(offset),{stream:true}));
        break;
      }
      const segment=decoder.decode(data.subarray(offset,i));
      if(parts.length) {
        parts.push(segment);
        yield parts.join("");
        parts=[];
      } else yield segment;
      offset=i+1;
    }
  }
  if(parts.length)throw new Error("Incomplete final record");
}

// One consistent parse for every pending message in this session on this tick.
// Skip large tool payloads which the ancestry check never consumes.
export function transcriptView(file,version) {
  let fd;
  try {
    if (stableFile(file)!==version) return null;
    fd=fs.openSync(file,fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW??0) | (fs.constants.O_NONBLOCK??0));
    const opened=fs.fstatSync(fd,{bigint:true});
    if (transcriptVersion(opened)!==version) return null;
    const entries=[],ids=new Set(),transcriptIds=new Set();
    for (const line of linesOf(fd,Number(opened.size))) {
      if (!line.trim()) continue;
      const item=JSON.parse(line);
      if (!item || typeof item!=="object" || Array.isArray(item)) return null;
      if (typeof item.uuid==="string") transcriptIds.add(item.uuid);
      if (item.isSidechain) continue;
      if (typeof item.uuid==="string") {
        if (ids.has(item.uuid)) return null;
        ids.add(item.uuid);
      }
      if (Array.isArray(item.message?.content)) {
        for (const part of item.message.content) {
          if (part?.type==="tool_use") delete part.input;
          if (part?.type==="thinking") { delete part.thinking; delete part.signature; }
          if (part?.type==="image") delete part.source;
          if (part?.type==="tool_result") {
            if (Array.isArray(part.content)) part.content=part.content.map(v=>({type:v?.type}));
            else delete part.content;
          }
        }
      }
      if (item.toolUseResult && typeof item.toolUseResult==="object") {
        const {type,taskId,backgroundTaskId,timeoutMs,persistent}=item.toolUseResult;
        item.toolUseResult={type,taskId,backgroundTaskId,timeoutMs,persistent};
      }
      entries.push(item);
    }
    if (transcriptVersion(fs.fstatSync(fd,{bigint:true}))!==version || stableFile(file)!==version) return null;
    return {entries,transcriptIds,version};
  } catch { return null; }
  finally { if (fd!==undefined) fs.closeSync(fd); }
}

// Each verified sender uses its own namespace. Antigravity is never a Codex
// reply thread, including when two native clients reuse the same UUID.
export function boundAgentSender(s, cwd, mode) {
  if (!(s?.provider==="antigravity" && s.surface==="desktop" && uuid(s.id) &&
    s.conversationId===s.id && uuid(s.projectId) && pin(s.permissionFingerprint) &&
    pin(s.directoryKey) && s.mode===mode && ["prompting","bypass"].includes(mode) &&
    typeof s.cwd==="string" && path.isAbsolute(s.cwd) &&
    typeof cwd==="string" && path.isAbsolute(cwd))) return false;
  if (!s.desktopRoute) return path.relative(s.cwd,cwd)==="";
  try {
    return !!path.relative(s.cwd, cwd) && isDeepStrictEqual(desktopRoute(s.cwd, cwd), s.desktopRoute);
  } catch { return false; }
}

function validDesktop(sent) {
  const s=sent?.transcriptSession, d=s?.desktop;
  return s?.entrypoint==="claude-desktop" && s.alive===true && uuid(s.sessionId) &&
    Number.isSafeInteger(s.pid) && s.pid>0 && typeof s.processStart==="string" && !!s.processStart &&
    typeof s.socket==="string" && !!s.socket && s.socket===sent.targetSocket &&
    d?.status==="matched" && d.taskId?.startsWith("local_") && uuid(d.taskId.slice(6)) &&
    typeof s.cwd==="string" && path.isAbsolute(s.cwd) && s.cwd===d.cwd &&
    pin(sent.accountContext?.codex) && pin(sent.accountContext?.claude) &&
    d.accountFingerprint===sent.accountContext.claude &&
    (sent.agentSender===undefined ? uuid(sent.replyThreadId) :
      sent.replyThreadId===undefined && boundAgentSender(sent.agentSender,s.cwd,sent.permissionMode)) &&
    ["prompting","bypass"].includes(sent.permissionMode) && !sent.failed;
}

export function observeNativeDelivery(view,id,sent,bridgeName) {
  if (!view || !uuid(id) || !validDesktop(sent)) return null;
  const s=sent.transcriptSession;
  let hit=null;
  for (const entry of view.entries) {
    const busy=entry.type==="attachment" && entry.attachment?.type==="queued_command" && entry.attachment.commandMode==="prompt";
    const origin=busy ? entry.attachment.origin : entry.origin;
    if (entry.uuid!==id && entry.origin?.msg_id!==id && entry.attachment?.origin?.msg_id!==id) continue;
    if (hit || !uuid(entry.uuid) || entry.isSidechain || entry.entrypoint!=="claude-desktop" ||
        entry.sessionId!==s.sessionId || !exactScope(entry.cwd,s.cwd) ||
        !(busy || entry.type==="user" && entry.message?.role==="user") ||
        origin?.kind!=="peer" || origin.msg_id!==id || origin.verifiedLocal!==true ||
        origin.fromMode!==sent.permissionMode || typeof origin.body!=="string" || !origin.body.trim() ||
        typeof origin.from!=="string" || !origin.from.startsWith("uds:")) return null;
    let source;
    try { source=decodeURIComponent(origin.from.slice(4)); } catch { return null; }
    if (!source) return null;
    const digest=requestDigest(origin.body);
    if (sent.requestDigest !== undefined || sent.sourceDigest !== undefined) {
      if (digest!==sent.requestDigest || identity(source)!==sent.sourceDigest) return null;
    } else {
      // A supervisor can hand us an earlier release's original, route-bound
      // pending record. Require the persisted peer identity as well.
      if (!bridgeName || origin.name!==bridgeName) return null;
    }
    hit={stamp:view.version,requestDigest:digest,absorbed:busy};
  }
  return hit;
}

// The immutable request identity can survive a supervisor handoff without
// claiming delivery. No queue or outgoing payload is reconstructed from it.
export function hasBoundRequest(sent) {
  return validDesktop(sent) && pin(sent.requestDigest) && pin(sent.sourceDigest) &&
    (!Object.hasOwn(sent,"actionDigest") || pin(sent.actionDigest));
}

export function allowDistinctDelivery(prior, observed, next, verifiedTaskId, verifiedSuccessor) {
  if (!validDesktop(prior) || !validDesktop(next) || !pin(next.requestDigest)) return false;
  const a=prior.transcriptSession, b=next.transcriptSession;
  if (a.desktop.taskId!==verifiedTaskId || b.desktop.taskId!==verifiedTaskId || a.cwd!==b.cwd ||
      !["accountContext","replyThreadId","agentSender","permissionMode","senderApprovalPolicy","senderReview","recipient","scopeBindings"]
        .every(key=>isDeepStrictEqual(prior[key],next[key]))) return false;
  // Compare the request alone as well as the full transport envelope. Updating
  // a routing instruction does not turn a repeat into a different action.
  const earlier=observed?.requestDigest ?? prior.requestDigest;
  if (!pin(earlier) || earlier===next.requestDigest ||
      prior.actionDigest && prior.actionDigest===next.actionDigest) return false;
  const same=a.pid===b.pid && a.processStart===b.processStart && a.socket===b.socket;
  if (same) return a.sessionId===b.sessionId && !!observed && pin(observed.requestDigest);
  // A closed receiving process cannot confirm a final write. Only a distinct
  // new action may follow it, after the caller has revalidated the native task.
  // Keep the old receipt tied to its original endpoint, session and message.
  if (!observed && !hasBoundRequest(prior)) return false;
  return a.socket!==b.socket && a.processStart!==b.processStart && verifiedSuccessor?.(a,b)===true;
}
