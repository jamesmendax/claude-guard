// A protected interactive Claude Code process is a distinct origin from a
// Desktop task. Use only its own registration and exact live process identity.
import { binding } from "./public-binding.mjs";
import { assistantProfile } from "./assistant-channel.mjs";
import { claudeFolder } from "./agent-projects.mjs";
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { claudeConfigDir } from "./claude-profile.mjs";
import { desktopFolder } from "./desktop-route-policy.mjs";
import { readPeerProcessIdentity, assertClaudeSessionCwd } from "./peer-protocol.mjs";
import { verifyGuardedCli } from "./desktop-resident.mjs";
import { readClaudeInboundPolicy } from "./claude-inbound-policy.mjs";
import { preflightFailure } from "./recipient-preflight.mjs";

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const pidOk = value => Number.isSafeInteger(value) && value > 0 && value <= 2147483647;
const stable = (a,b) => ["ino","dev","ctimeNs","mtimeNs","size","nlink"].every(k=>a[k]===b[k]);
const missing = () => preflightFailure("CLAUDE_CLI_UNVERIFIED",
  "The protected interactive Claude Code process, account, folder or session registration could not be verified.");

function direct(value) {
  const p = path.resolve(value);
  if (!/^[A-Z]:\\/i.test(p) || p.slice(2).includes(":")) throw missing();
  for (let part=p; ;part=path.dirname(part)) {
    const st=fs.lstatSync(part);
    if (st.isSymbolicLink() || path.relative(part,fs.realpathSync.native(part)) ||
        (part!==p && !st.isDirectory())) throw missing();
    if (path.dirname(part)===part) return p;
  }
}

// Session records are updated by the client. Read a bounded, stable snapshot
// from the real profile. No token, prompt, transcript or account ID is returned.
function stableJson(file, limit) {
  for(let i=0;i<3;i++) {
    let fd;
    try {
      const before=fs.lstatSync(direct(file),{bigint:true});
      if (!before.isFile() || before.nlink!==1n || before.size>BigInt(limit)) throw missing();
      fd=fs.openSync(file,"r");
      if(!stable(before,fs.fstatSync(fd,{bigint:true}))) continue;
      const bytes=Buffer.alloc(limit+1);
      let length=0;
      while(length<=limit) {
        const n=fs.readSync(fd,bytes,length,bytes.length-length,length);
        if(!n) break;
        length+=n;
      }
      if (length!==Number(before.size) || length>limit ||
          !stable(before,fs.fstatSync(fd,{bigint:true})) ||
          !stable(before,fs.lstatSync(direct(file),{bigint:true}))) continue;
      return JSON.parse(bytes.subarray(0,length).toString("utf8").replace(/^\uFEFF/,""));
    } catch(error) {
      if(error.code==="ENOENT") return null;
      if(i===2) throw missing();
    } finally { if(fd!==undefined) fs.closeSync(fd); }
  }
  throw missing();
}

function profile() {
  const root=direct(claudeConfigDir());
  if(!fs.statSync(root).isDirectory()) throw missing();
  return root;
}

export function matchCliAccount(account, login) {
  const id=typeof login==="string" ? login.toLowerCase() : "";
  if (!uuid.test(id) || account?.status!=="verified" || !uuid.test(account.accountId ?? "") ||
      account.accountId.toLowerCase()!==id || account.fingerprint!==
        createHash("sha256").update("claude-desktop\0"+id).digest("hex")) throw missing();
}

function currentAccount(account) {
  const root=profile();
  if (!binding.cli || !binding.cliSha256) throw missing();
  const {profile:current, accountRoot} = assistantProfile();
  if(path.relative(root,current)) throw missing();
  const accountId=stableJson(path.join(accountRoot,".claude.json"),4*1024*1024)?.oauthAccount?.accountUuid;
  matchCliAccount(account,accountId);
}

export function registration(row,pid) {
  if(!row || !pidOk(pid) || row.pid!==pid || !["claude-desktop","cli"].includes(row.entrypoint)) return null;
  let processStart;
  try { processStart=readPeerProcessIdentity(row,"win32"); } catch { return null; }
  if (!processStart || !uuid.test(row.sessionId ?? "") || typeof row.cwd!=="string" ||
      !path.isAbsolute(row.cwd) || (row.entrypoint==="cli" && row.kind!=="interactive")) return null;
  return {pid,processStart,entrypoint:row.entrypoint,sessionId:row.sessionId,cwd:row.cwd,
    name:row.name ?? null,kind:row.kind ?? null,startedAt:row.startedAt ?? null,
    bridgeSessionId:row.bridgeSessionId ?? null,
    socket:row.messagingSocketPath ?? null, activity:row.status ?? null, alive:true};
}

// A sender does not have to accept peer messages. Look up only the kernel
// parents of this worker. An arbitrary task in the same folder never qualifies.
export function senderRegistrations(ancestry) {
  const root=profile();
  const records=[];
  for(const link of ancestry) {
    if(!pidOk(link.pid)) continue;
    const record=registration(stableJson(path.join(root,"sessions",link.pid+".json"),65536),link.pid);
    if(record && record.processStart===link.processStart) records.push(record);
  }
  return records;
}

export function cliBinding(session,guard,ancestry) {
  if(session?.entrypoint!=="cli" || session.kind!=="interactive" || session.alive!==true ||
     !uuid.test(session.sessionId ?? "") || !pidOk(session.pid) ||
     !/^[1-9][0-9]{0,18}$/.test(session.processStart ?? "") ||
     !pidOk(guard?.guardPid) || guard.guardPid===session.pid ||
     typeof session.processStart!=="string" || typeof guard.guardStart!=="string" ||
     !/^[1-9][0-9]{0,18}$/.test(guard.guardStart ?? "") ||
     BigInt(guard.guardStart)>BigInt(session.processStart)) throw missing();
  if(ancestry) {
    const at=ancestry.findIndex(row=>row.pid===session.pid && row.processStart===session.processStart);
    if(at<0 || ancestry[at].parentPid!==guard.guardPid || ancestry[at+1]?.pid!==guard.guardPid ||
       ancestry[at+1]?.processStart!==guard.guardStart) throw missing();
  }
  return {surface:"cli",taskId:"cli_"+session.sessionId,guardPid:guard.guardPid,guardStart:guard.guardStart};
}

export async function checkCliSession(session,account,ancestry) {
  const cwd=desktopFolder(session.cwd);
  claudeFolder(cwd);
  currentAccount(account);
  const proof=await verifyGuardedCli(session);
  const bound=cliBinding(session,proof,ancestry);
  const latest=senderRegistrations([session])[0];
  if (!latest || latest.sessionId!==session.sessionId || latest.entrypoint!=="cli" ||
      latest.kind!=="interactive" || path.relative(cwd,desktopFolder(latest.cwd)) ||
      latest.socket!==session.socket) throw missing();
  currentAccount(account);
  return {...bound,cwd};
}

export function cliTarget(target,taskId) {
  if(typeof taskId!=="string" || !taskId.startsWith("cli_")) return false;
  if(typeof target!=="string" || !uuid.test(target) || taskId!=="cli_"+target)
    throw preflightFailure("CLAUDE_CLI_EXACT_TARGET_REQUIRED","Select the exact guarded CLI session ID and its matching cli_ task key. Automatic selection is unavailable for CLI recipients.");
  return true;
}

export async function resolveCliRecipient(sessions,account,target,taskId,cwd) {
  if(!cliTarget(target,taskId)) throw missing();
  desktopFolder(cwd);
  const hits=sessions.filter(s=>s.entrypoint==="cli" && s.sessionId===target && s.alive);
  if(hits.length!==1) throw missing();
  const row=hits[0];
  assertClaudeSessionCwd(row,cwd);
  if(typeof row.socket!=="string" || !/^\\\\\.\\pipe\\(?:LOCAL\\)?[A-Za-z0-9._-]+$/i.test(row.socket))
    throw missing();
  const bound=await checkCliSession(row,account);
  return {...row,...bound,inbound:readClaudeInboundPolicy(bound.cwd)};
}
