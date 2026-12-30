// This is an explicit text assistant. Existing Desktop deliveries never fall
// back to this path. Completed replies stay with their originating MCP connection.
import { createHash } from "node:crypto";
import { portLease } from "./guard-service.mjs";
import { checkLink } from "./agent-projects.mjs";
import { performance } from "node:perf_hooks";
import { openProtectedChannel, denied, validId, claimRequest } from "./assistant-channel.mjs";
import { desktopStatus, dispatch } from "./desktop-resident.mjs";

const hash = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const budget = 480000;
const capacity = 4;
const maxHistory = 16;
const sameTray = (a,b) => Boolean(a && b && Number.isSafeInteger(a.pid) && a.pid > 0 &&
  a.pid === b.pid && a.revision === b.revision && a.revision === "guard-identity-v1" && !b.stopping);

export function ownerOf(sender, accounts, route) {
  if (sender?.status !== "verified" || !sender.threadId || !sender.turnId || !sender.mode ||
      !accounts?.codex || !accounts?.claude || !route?.routeKey ||
      route.sender !== route.receiver || !/^[A-Z]:\\/i.test(route.sender))
    throw denied("ASSISTANT_CONTEXT_UNVERIFIED");
  return hash([sender.threadId, sender.mode, sender.approvalPolicy, sender.permissionProfile,
    sender.approvalsReviewer, sender.review, accounts.codex, accounts.claude, route.routeKey]);
}
const safeError = (err,submitted) => {
  const code = typeof err?.code === "string" && /^[A-Z][A-Z0-9_]{1,63}$/.test(err.code)
    ? err.code : "ASSISTANT_REQUEST_FAILED";
  return denied(code,submitted || err?.deliveryState === "unknown");
};
async function boundedExit(channel) {
  let timer;
  try {
    const clean = await Promise.race([channel.stop(),
      new Promise(resolve => { timer = setTimeout(()=>resolve(false),15000); })]);
    if (!clean) throw denied("ASSISTANT_EXIT_UNCONFIRMED",true);
  } finally { clearTimeout(timer); }
}

export function createAssistant({
  context, launch = openProtectedChannel, activity = dispatch, status = desktopStatus, claim = claimRequest,
  pollMs = 3000
}) {
  let leased = null, tail = Promise.resolve(), running = 0, closing = false, checking = false, watch = null;
  const requests = new Map();
  function forget(entry) {
    if (leased === entry) {
      leased = null;
      clearInterval(watch);
      watch = null;
    }
  }
  async function release(entry) {
    if (!entry) return;
    try { await boundedExit(entry.channel); }
    catch (error) {
      const lease=portLease();
      if(lease)lease.failure=true;
      throw error;
    } finally { forget(entry); }
  }
  async function checkTray() {
    if (!leased || running || checking) return;
    const entry = leased;
    checking = true;
    try {
      let current;
      try { current = await status(false); } catch {}
      if (leased === entry && !running && (!sameTray(entry.tray,current) || !entry.channel.available()))
        await release(entry);
    } catch { /* An uncertain shutdown remains fenced by Guard and the queue. */ }
    finally { checking = false; }
  }
  async function acquire(scope,tray,fresh=false) {
    if (leased && (fresh || leased.owner !== scope.owner || !sameTray(leased.tray,tray) || !leased.channel.available()))
      await release(leased);
    if (!leased) {
      if (closing) throw denied("ASSISTANT_CLOSING");
      const channel = launch(scope.cwd);
      const entry = leased = {channel,owner:scope.owner,tray};
      channel.exited.then(clean => {
        const lease=portLease();
        if(lease && clean === false)lease.failure=true;
        forget(entry);
      });
      // The managed stream already reports owner loss. Check every real request.
      if (!portLease()) {
        watch = setInterval(checkTray,pollMs);
        watch.unref();
      }
    }
    return leased;
  }
  function summarize(row) {
    const info = {requestId:row.id,status:row.status,deliveryState:row.deliveryState};
    if (row.result) Object.assign(info,{text:row.result.text,turn:row.result.turn,reused:row.result.reused,
      guardPid:row.result.guardPid,guardVerifiedAtReply:true});
    if (row.error) Object.assign(info,{code:row.error.code,reason:row.error.message});
    return info;
  }
  async function view(row,scope,waitSec) {
    if (row?.owner !== scope.owner) throw denied("ASSISTANT_RECEIPT_UNAVAILABLE",true);
    if (!Number.isInteger(waitSec) || waitSec < 0 || waitSec > 45) throw denied("ASSISTANT_INVALID_WAIT");
    if (waitSec && !row.done) {
      let timer;
      try { await Promise.race([row.finished, new Promise(resolve=>{timer=setTimeout(resolve,waitSec*1000);})]); }
      finally { clearTimeout(timer); }
    }
    try { await scope.check(false); }
    catch { throw denied("ASSISTANT_CONTEXT_CHANGED",true); }
    return summarize(row);
  }
  async function perform(row,scope,task,signal) {
    let entry,submitted = false;
    function inTime() {
      if (closing || signal?.aborted || performance.now() >= row.expires)
        throw denied("ASSISTANT_CANCELLED",submitted);
    }
    try {
      inTime();
      await scope.check(true);
      row.status = "preparing";
      const provider=scope.provider??"codex";
      if(!["codex","antigravity"].includes(provider))throw denied("ASSISTANT_CONTEXT_UNVERIFIED");
      checkLink(provider,"assistant",scope.cwd);
      const answer = await activity(provider,"assistant",async tray=>{
        if (!sameTray(tray,tray)) throw denied("ASSISTANT_TRAY_UNVERIFIED");
        inTime();
        await scope.check(true);
        entry = await acquire(scope,tray,row.fresh);
        const timeoutMs = Math.floor(row.expires - performance.now());
        if (timeoutMs < 20000) throw denied("ASSISTANT_QUEUE_EXPIRED");
        await entry.channel.roundtrip({op:"prepare",id:row.id,timeoutMs},row.expires,signal);
        inTime();
        if (!sameTray(tray,await status(false))) throw denied("ASSISTANT_TRAY_CHANGED");
        await scope.check(true);
        inTime();
        // Only at this point may private text enter the already protected channel.
        claim(row.id);
        submitted = true;
        row.status = "running";
        row.deliveryState = "unknown";
        const result = await entry.channel.roundtrip({op:"ask",id:row.id,task,...(provider==="antigravity"?{source:provider}:{})},row.expires,signal);
        await scope.check(false);
        return result;
      });
      row.result = answer;
      row.status = "completed";
      row.deliveryState = "sent";
    } catch (error) {
      row.error = safeError(error,submitted);
      row.status = row.error.deliveryState === "unknown" ? "unknown" : "blocked";
      row.deliveryState = row.error.deliveryState;
      if (entry) { try { await release(entry); } catch {} }
    } finally {
      row.done = true;
      running--;
      row.finish();
      // Pending requests are never evicted. Only keep a short reply window
      // for the initiating thread. Sent markers survive worker restarts.
      const completed = [...requests.values()].filter(r=>r.done);
      for (const previous of completed.slice(0,-maxHistory)) requests.delete(previous.id);
    }
  }
  async function submit({requestId,task,waitSec=25},extra={},fresh=false) {
    if (!validId(requestId) || typeof task !== "string" || !task.trim() || !task.isWellFormed() ||
        task.includes("\0") || task.length > 12000 || !Number.isInteger(waitSec) || waitSec<0 || waitSec>45)
      throw denied("ASSISTANT_INVALID_REQUEST");
    const scope = await context(extra);
    const signature = hash([scope.owner,task,fresh]);
    const old = requests.get(requestId);
    if (old) {
      if (signature !== old.signature) throw denied("ASSISTANT_REQUEST_CONFLICT",true);
      return view(old,scope,waitSec);
    }
    if (closing || running >= capacity) throw denied("ASSISTANT_QUEUE_BUSY");
    const row = {id:requestId,owner:scope.owner,signature,fresh,status:"queued",deliveryState:"not_sent",
      expires:performance.now()+budget,done:false};
    row.finished = new Promise(resolve=>{ row.finish = resolve; });
    requests.set(row.id,row);
    running++;
    tail = tail.then(()=>perform(row,scope,task,extra.signal));
    return view(row,scope,waitSec);
  }
  async function read({requestId,waitSec=20},extra={}) {
    if (!validId(requestId)) throw denied("ASSISTANT_INVALID_REQUEST");
    return view(requests.get(requestId),await context(extra),waitSec);
  }
  async function close(permanent = false) {
    if (permanent) closing = true;
    if (running && !permanent) throw denied("ASSISTANT_QUEUE_BUSY");
    if (leased) await release(leased);
    if (!running) requests.clear();
  }
  // These receipts never touch disk or the Guard controller. They stay in the
  // requesting app's private stream until it closes. No task or process handle
  // can be restored. Every read still revalidates owner and account context.
  function idleReason() {
    return running || leased || checking || closing ? "The assistant has not finished closing" : null;
  }
  function snapshot() {
    if(idleReason()) throw denied("ASSISTANT_QUEUE_BUSY");
    return Array.from(requests.values(),row=>{
      if(!row.done)throw denied("ASSISTANT_QUEUE_BUSY");
      return {id:row.id,owner:row.owner,signature:row.signature,summary:summarize(row)};
    });
  }
  function restore(saved) {
    if(idleReason()||requests.size||!Array.isArray(saved)||saved.length>maxHistory)
      throw denied("ASSISTANT_CONTEXT_CHANGED");
    for(const {id,owner,signature,summary:t} of saved) {
      if(!validId(id)||requests.has(id)||typeof owner!=="string"||!owner.length||
        typeof signature!=="string"||!/^[a-f0-9]{64}$/.test(signature)||
        !t||t.requestId!==id||typeof t.status!=="string"||typeof t.deliveryState!=="string")
        throw denied("ASSISTANT_CONTEXT_CHANGED");
      const row={id,owner,signature,status:t.status,deliveryState:t.deliveryState,done:true};
      if(typeof t.text==="string") row.result={text:t.text,turn:t.turn,reused:t.reused,guardPid:t.guardPid};
      else if(typeof t.code==="string") row.error={code:t.code,message:t.reason};
      requests.set(id,row);
    }
  }
  return {submit,start:(args,extra)=>submit(args,extra,true),read,close,checkTray,idleReason,snapshot,restore,
    busy:()=>running ? "A protected assistant request is pending" : null};
}
