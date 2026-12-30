import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { randomUUID } from "node:crypto";
import { setImmediate as tick } from "node:timers/promises";
// Import only the code under test. Refuse real launches or live profile reads.
import { registerHooks } from "node:module";
const PROJECT = "R:\\fixture\\project";
const ROOT = "R:\\fixture\\Guard";
const REQUEST = randomUUID();
const OTHER = randomUUID();
const FINISHED = { schema: 1, ok: true, shutdown: "Confirmed", exitCode: 0 };
const EARLY_CAP = { schema: 2, ok: false, shutdown: "NotAttempted", exitCode: 1, reason: "capacity" };
const LATE_CAP = { ...EARLY_CAP, shutdown: "Confirmed", reason: "assistant-capacity" };
const IDENTITY = { schema: 1, version: "2.1.36", desktop: `${ROOT}\\ClaudeGuardNative.exe`,
  console: `${ROOT}\\ClaudeGuardNativeConsole.exe`, desktopSha256: "abc1".repeat(16), consoleSha256: "abc2".repeat(16) };


const image = { ...IDENTITY, state:"R:\\fixture\\state", cli:"R:\\fixture\\cli\\claude.exe",
  cliSha256:"a".repeat(64), helperHashes:{} };
const mocks = new Map([
  ["./public-binding.mjs", "export const binding = Object.freeze(" + JSON.stringify(image) + ")"],
  ["./guard-service.mjs", "export const portLease = () => null"],
  ["./desktop-resident.mjs", "export function desktopStatus(){throw Error()}; export const dispatch=desktopStatus, verifyGuardedCli=desktopStatus"],
  ["./claude-profile.mjs", "export function claudeConfigDir(){throw Error()}; export const configuredClaudeProfile=claudeConfigDir"],
  ["./agent-projects.mjs", "export function claudeFolder(cwd){return cwd}; export function checkLink(){}"],
  ["./desktop-route-policy.mjs", "export function desktopFolder(){throw Error()}"],
  ["./peer-protocol.mjs", "export function readPeerProcessIdentity(){throw Error()}; export const assertClaudeSessionCwd=readPeerProcessIdentity"],
  ["./claude-inbound-policy.mjs", "export function readClaudeInboundPolicy(){throw Error()}"],
  ["./recipient-preflight.mjs", "export const preflightFailure=(code,msg)=>Object.assign(new Error(msg),{code})"],
  ["node:child_process", "export function spawn(){throw Error()}; export const execFile=spawn"]
]);
const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (!mocks.has(specifier)) return next(specifier, context);
    return {shortCircuit:true,url:"data:text/javascript,"+encodeURIComponent(mocks.get(specifier))};
  }
});
const { channelFor, denied, validId, profileLayout } = await import("../src/assistant-channel.mjs");
const { createAssistant, ownerOf } = await import("../src/guarded-assistant.mjs");
const { assistantContext } = await import("../src/guarded-assistant-tools.mjs");
const { classifyGuardReceipt, createGuardedClaudeAdapter, parseGuardIdentity } =
    await import("../src/guarded-claude-worker.mjs");
const { cliBinding, cliTarget, matchCliAccount } = await import("../src/guarded-claude-session.mjs");
mocks.set("./public-binding.mjs", 'export const binding = Object.freeze({state:"fixture",helperHashes:{},cli:"",cliSha256:""})');
const disabled = await import("../src/guarded-claude-worker.mjs?disabled");
hooks.deregister();

test("without an opted-in CLI the worker refuses before ownership or launch", async () => {
  const adapter = disabled.createGuardedClaudeAdapter({ now:()=>0 });
  await assert.rejects(run(adapter), {code:"CLAUDE_GUARD_CLI_NOT_CONFIGURED",deliveryState:"not_sent"});
});

test("default and explicitly configured profiles keep their own account file", () => {
  const profile = "R:\\fixture\\.claude";
  assert.equal(profileLayout(profile,false).accountRoot,"R:\\fixture");
  assert.equal(profileLayout(profile,true).accountRoot,profile);
  assert.throws(() => profileLayout(PROJECT,false));
});

test("only the exact CLI conversation and verified Guard parent match", () => {
  const session = { entrypoint:"cli",kind:"interactive",alive:true,sessionId:REQUEST,pid:123,processStart:"20" };
  const guard = {guardPid:122, guardStart:"10"};
  const parents = [{pid:123,processStart:"20",parentPid:122},{pid:122,processStart:"10"}];
  const proof = cliBinding(session, guard, parents);
  assert.equal(cliTarget(REQUEST, proof.taskId), true);
  assert.throws(() => cliTarget(OTHER, proof.taskId));
  assert.throws(() => cliBinding(session, {...guard, guardStart:"11"}, parents));
  assert.throws(() => cliBinding({...session, alive:false}, guard, parents));
  assert.throws(() => matchCliAccount({status:"verified",accountId:REQUEST}, OTHER));
});

const cwd = PROJECT;
const tray = {pid:948,revision:"guard-identity-v1",stopping:false};
const ask = (task = "Review this text.") => ({requestId:randomUUID(),task,waitSec:1});
function fakePython({pid=500,respond}={}) {
  const child = new EventEmitter();
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  let count = 0;
  const received=[];
  function answer(data) {
    const b = Buffer.from(JSON.stringify(data)+"\n");
    child.stdout.write(b.subarray(0,3));
    child.stdout.write(b.subarray(3));
  }
  child.stdin.on("data",chunk=>{
    const frame = JSON.parse(chunk);
    received.push(frame);
    const response = frame.op === "ask"
      ? {id:frame.id,kind:"result",text:"Reply "+(++count),turn:count,guardPid:pid,reused:count>1}
      : {kind:"ready",id:frame.id};
    queueMicrotask(()=>respond ? respond({frame,response,child,answer}) : answer(response));
  });
  child.stdin.on("end",()=>{child.stdout.end();child.exitCode=0;child.emit("close",0,null);});
  return {channel:channelFor(child),child,received};
}
function fakeManager(options={}) {
  const channels=[],markers=new Set(),activityLog=[];
  let current={...tray};
  const run=createAssistant({
    context:async extra=>({owner:extra.owner??"a",cwd,check:async before=>options.check?.(before)}),
    activity:async(from,to,work)=>{activityLog.push([from,to]);return work({...current});},
    launch:folder=>{
      assert.equal(folder,cwd);
      const py=fakePython({pid:500+channels.length,respond:options.respond});
      channels.push(py);return py.channel;
    },
    status:async start=>{assert.equal(start,false);return current;},
    claim:id=>{if (markers.has(id))throw denied("ASSISTANT_REQUEST_RESERVED",true);markers.add(id);},
    pollMs:60000,...options.overrides
  });
  return {run,channels,markers,activityLog,changeTray:opts=>{current={...current,...opts};}};
}
test("120 repeated calls share one monitored assistant and no contents reach the tray",async()=>{
  const {run,channels,markers,activityLog}=fakeManager();
  for(let i=1;i<=120;i++){
    const reply=await run.submit(ask("Synthetic review "+i));
    assert.equal(reply.status,"completed");
    assert.equal(reply.turn,i);assert.equal(reply.reused,i>1);
    assert.equal(reply.guardPid,500);
    assert.equal(reply.text,"Reply "+i);
    assert.deepEqual(activityLog.at(-1),["codex","assistant"]);
  }
  assert.equal(channels.length,1);
  assert.equal(channels[0].received.length,240);
  assert.equal(markers.size,120);
  assert.equal(run.busy(),null);
  await run.close();
  assert.equal(await channels[0].channel.exited,true);
});
test("four calls serialize, queue overflow is refused before admission",async()=>{
  const {run,channels}=fakeManager();
  const requests=Array.from({length:5},()=>ask());
  const jobs=await Promise.allSettled(requests.map(request=>run.submit(request)));
  assert.deepEqual(jobs.slice(0,4).map(r=>r.value.turn),[1,2,3,4]);
  assert.equal(jobs[4].reason.code,"ASSISTANT_QUEUE_BUSY");
  assert.equal(channels.length,1);
  await run.close();
});
test("caller cannot read another thread or carry the first conversation across a switch",async()=>{
  const {run,channels}=fakeManager();
  const a=ask(),b=ask();
  assert.equal((await run.submit(a)).turn,1);
  await assert.rejects(run.read(a,{owner:"second"}),{code:"ASSISTANT_RECEIPT_UNAVAILABLE"});
  assert.equal((await run.submit(b,{owner:"second"})).turn,1);
  assert.equal(channels.length,2);
  assert.equal(await channels[0].channel.exited,true);
  assert.equal((await run.submit(ask())).guardPid,502);
  await run.close();
});
test("a pending result is readable, cannot be replaced or submitted twice",async()=>{
  const {run,channels}=fakeManager();
  const request=ask();
  const info=await run.submit({...request,waitSec:0});
  assert.equal(info.requestId,request.requestId);
  const done=await run.read(request);
  assert.equal(done.status,"completed");
  assert.deepEqual(await run.submit(request),done);
  await assert.rejects(run.submit({...request,task:"Changed"}),{code:"ASSISTANT_REQUEST_CONFLICT"});
  assert.equal(channels[0].received.length,2);
  await run.close();
  const replay=await run.submit(request);
  assert.equal(replay.status,"unknown");
  assert.equal(channels[1].received.length,1);
  assert.equal(channels[1].received[0].op,"prepare");
  await run.close();
});
test("low memory hold, refused launch and preflight loss disclose no text",async()=>{
  for(const code of ["ASSISTANT_CAPACITY","ASSISTANT_POLICY","ASSISTANT_GUARD_INVALID"]){
    const {run,channels,markers}=fakeManager({respond:({frame,answer})=>
      answer({kind:"error",id:frame.id,code,sent:false})});
    const r=await run.submit(ask());
    assert.equal(r.status,"blocked");assert.equal(r.code,code);assert.equal(r.deliveryState,"not_sent");
    assert.equal(channels[0].received.length,1);assert.equal(markers.size,0);
    await run.close();
  }
});
test("a changed owner between prepare and ask cancels before any task text",async()=>{
  let changed=false;
  const {run,channels,markers}=fakeManager({
    respond:({response,answer})=>{changed=true;answer(response);},
    check:before=>{if(before&&changed)throw denied("ASSISTANT_CONTEXT_CHANGED");}
  });
  assert.equal((await run.submit(ask())).deliveryState,"not_sent");
  assert.equal(markers.size,0);assert.equal(channels[0].received.length,1);
  await run.close();
});
test("a changed account after submission withholds replies and never retries",async()=>{
  let changed=false;
  const {run,channels}=fakeManager({
    respond:({frame,response,answer})=>{if(frame.op==="ask")changed=true;answer(response);},
    check:()=>{if(changed)throw Error("private content");}
  });
  const r=ask();
  await assert.rejects(run.submit(r),{code:"ASSISTANT_CONTEXT_CHANGED",deliveryState:"unknown"});
  changed=false;
  const out=await run.read(r);
  assert.equal(out.status,"unknown");
  assert(!JSON.stringify(out).includes("private content"));
  assert.equal(channels.length,1);assert.equal(channels[0].received.length,2);
  await run.close();
});
test("tray exit or replacement ends the correct idle lease",async()=>{
  for(const change of [{pid:895},{stopping:true},{revision:"old"}]){
    const {run,channels,changeTray}=fakeManager();
    await run.submit(ask());await run.checkTray();
    assert.equal(channels[0].channel.available(),true);
    changeTray(change);await run.checkTray();
    assert.equal(await channels[0].channel.exited,true);
    await run.close();
  }
});
test("a stale tray cannot authorize an assistant launch",async()=>{
  const {run,channels,changeTray}=fakeManager();
  changeTray({revision:"old"});assert.equal((await run.submit(ask())).status,"blocked");
  assert.equal(channels.length,0);
});
test("unexpected, missing, malformed or repeated frames are never new successful turns",async()=>{
  for(const fault of ["wrong","close","duplicate","extra","bad","pid","reuse"]){
    const {run,channels}=fakeManager({respond:({frame,response,child,answer})=>{
      if(frame.op==="prepare"||response.turn===1)return answer(response);
      if(fault==="close")return child.emit("close",1,null);
      if(fault==="bad")return child.stdout.write("bad\n");
      if(fault==="duplicate")return child.stdout.write("{}\n{}\n");
      if(fault==="extra")return answer({...response,extra:true});
      if(fault==="pid")return answer({...response,guardPid:700});
      if(fault==="reuse")return answer({...response,reused:false});
      answer({...response,id:randomUUID()});
    }});
    assert.equal((await run.submit(ask())).status,"completed");
    const request=ask();
    const outcome=await run.submit(request);
    assert.equal(outcome.status,"unknown",fault);
    assert.equal(outcome.text,undefined);assert.deepEqual(await run.submit(request),outcome);
    assert.equal(channels.length,1);
    await run.close();
  }
});
test("in-flight cancellation cannot resend a request",async()=>{
  const abort=new AbortController();
  const {run,channels}=fakeManager({respond:({frame,response,answer})=>{
    if(frame.op==="prepare")answer(response);else abort.abort();
  }});
  const request=ask();
  const result=await run.submit(request,{signal:abort.signal});
  assert.equal(result.status,"unknown");assert.deepEqual(await run.submit(request),result);
  assert.equal(channels.length,1);
  await run.close();
});
test("caller, folder and account evidence rechecked even with no explicit root list",async()=>{
  const sender={status:"verified",threadId:"first",turnId:"turn",mode:"prompting",cwd};
  const accounts={codex:"one",claude:"two"};
  const route={sender:cwd,receiver:cwd,routeKey:"first"};
  const key=ownerOf(sender,accounts,route);
  assert.equal(key,ownerOf({...sender,turnId:"next"},accounts,route));
  assert.notEqual(key,ownerOf({...sender,mode:"changed"},accounts,route));
  assert.notEqual(key,ownerOf(sender,{...accounts,claude:"new"},route));
  assert.throws(()=>ownerOf(sender,accounts,{...route,sender:"relative",receiver:"relative"}));
  const options={desktopOnly:true,runtime:{assertCurrent(){}},assertSender:async()=>({...sender}),
    readAccounts:()=>accounts,checkAccounts:()=>{},route:()=>({...route}),
    policy:{capture:()=>cwd,recheck:b=>assert.equal(b,cwd)}};
  const context=await assistantContext(options)({});
  await context.check(true);
  route.routeKey="replaced";
  await assert.rejects(context.check(false),{code:"ASSISTANT_CONTEXT_CHANGED"});
  await assert.rejects(assistantContext({...options,desktopOnly:false})({}),{code:"ASSISTANT_DESKTOP_CALLER_REQUIRED"});
});
test("malformed requests and cancellation before the queue cannot launch the client",async()=>{
  const {run,channels}=fakeManager();
  for(const request of [ask("\0"),ask(""),ask(" ".repeat(99)),ask("x".repeat(12001)),{...ask(),requestId:"not-valid"}])
    await assert.rejects(run.submit(request));
  const controller=new AbortController();
  controller.abort();
  const early=await run.submit(ask(),{signal:controller.signal});
  assert.equal(early.deliveryState,"not_sent");
  assert.equal(channels.length,0);
  assert.equal(validId(randomUUID()),true);
  await tick();
});

function fixture({ outcome = FINISHED, mode = "success" } = {}) {
  const calls = { commands: [], writes: [], stops: [], closes: [], releases: [], creates: [], checks: [] };
  let child, owner = false, closed = false, receipt = outcome;
  let activeScenario = mode;
  const close = (code = receipt?.exitCode ?? 0) => {
    if (closed) return;
    closed = true;
    queueMicrotask(() => child.emit("close", code, null));
  };
  const publish = frame => child.stdout.emit("data", Buffer.from(`${JSON.stringify(frame)}\n`));
  const io = {
    now: () => performance.now(),
    async direct(value, kind) { calls.checks.push([value, kind]); return value; },
    async resolveVerified() { return { identity: IDENTITY, env: { TEMP: "R:\\fixture\\state" } }; },
    async confirmInputs() {},
    async takeOwnership(run) {
      assert.match(run, /^studio-claude-guard-[a-f0-9]{32}$/);
      if (owner) throw Object.assign(new Error("Owned"), { code: "CLAUDE_GUARD_OWNER_HELD", deliveryState: "not_sent" });
      owner = true;
      return async safe => { calls.releases.push(safe); if (safe) owner = false; };
    },
    async createRun(run) { calls.creates.push(run); },
    async stopRun(run) { calls.stops.push(run); if (!closed) { receipt = FINISHED; close(); } },
    async readReceipt() { return receipt; },
    async clearRun(run) { calls.closes.push(run); },
    async relayArguments(mcp) { assert.deepEqual(mcp, { fixture: true }); return { env: { AGENT_RELAY_WORKER_ID: "fixture" }, args: ["--mcp-config", "fixture-only"] }; },
    spawn(executable, args, options) {
      calls.commands.push({ executable, args, options });
      closed = false;
      child = new EventEmitter();
      child.stdin = new EventEmitter();
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      child.kill = () => assert.fail("The managed Guard process must not be killed");
      child.stdin.end = () => close();
      child.stdin.write = (data, callback) => {
        calls.writes.push(JSON.parse(data));
        const input = calls.writes.at(-1);
        callback();
        queueMicrotask(() => {
          if (activeScenario === "capacity") { close(); return; }
          if (activeScenario === "simulated-timeout") return;
          publish({ type: "system", subtype: "init", session_id: input.session_id, cwd: PROJECT });
          publish({ type: "result", subtype: "success", is_error: false, session_id: input.session_id,
            user_message_uuid: activeScenario === "mismatch" ? OTHER : input.uuid, result: "fixture reply" });
        });
      };
      queueMicrotask(() => {
        if (activeScenario === "no-spawn") { child.emit("error", new Error("fixture start failure")); close(1); return; }
        child.pid = 43123;
        child.emit("spawn");
      });
      return child;
    },
  };
  return { calls, adapter: createGuardedClaudeAdapter(io), set mode(value) { activeScenario = value; } };
}

function run(adapter, overrides = {}) {
  return adapter.text({ cwd: PROJECT, task: "fixture prompt", requestId: REQUEST, ...overrides });
}

test("only the exact installed managed Guard identity is accepted", () => {
  assert.deepEqual(parseGuardIdentity(IDENTITY), IDENTITY);
  assert.throws(() => parseGuardIdentity({ ...IDENTITY, version: "2.1.32" }), { code: "CLAUDE_GUARD_VERSION_UNSUPPORTED" });
  for (const changed of [{ console: "R:\\fixture\\cli\\claude.exe" }, { desktopSha256: 123 }, { consoleSha256: "f".repeat(64) }, { extra: true }]) {
    assert.throws(() => parseGuardIdentity({ ...IDENTITY, ...changed }), { code: "CLAUDE_GUARD_IDENTITY_UNVERIFIED" });
  }
});

test("readiness verifies the protected route without asserting account sign-in", async () => {
  const { calls, adapter } = fixture();
  assert.deepEqual(await adapter.inspect(), { agent: "claude", available: true, authenticated: null, ready: true,
    protected: true, guardVersion: "2.1.36", code: "CLAUDE_GUARD_AUTH_UNVERIFIED" });
  assert.equal(calls.commands.length, 0);
});

test("text-only dispatch uses the verified Guard console and its fixed argument set", async () => {
  const { calls, adapter } = fixture();
  const checks = [];
  const result = await run(adapter, { beforeDispatch: context => { checks.push(context); },
    relayMcp: { command: "fixture unapproved command" }, env: { UNAPPROVED: "fixture" } });
  assert.deepEqual(result, { text: "fixture reply", requestId: REQUEST, guardPid: 43123, guardVerified: true, deliveryState: "sent" });
  assert.deepEqual(checks, [{ cwd: PROJECT, requestId: REQUEST }, { cwd: PROJECT, requestId: REQUEST }]);
  assert.equal(calls.commands.length, 1);
  const [{ executable, args, options }] = calls.commands;
  assert.equal(executable, IDENTITY.console);
  assert.deepEqual(args.slice(0, 4), ["--cli", "--workspace", PROJECT, "--"]);
  assert.equal(args[args.indexOf("--tools") + 1], "");
  assert.ok(args.includes("--restricted"));
  assert.ok(args.includes("--strict-mcp-config"));
  assert.ok(!args.includes("--mcp-config"));
  assert.ok(!args.includes("fixture prompt"));
  assert.equal(options.shell, false);
  assert.equal(options.env.CLAUDE_GUARD_ASSISTANT, "1");
  assert.match(options.env.CLAUDE_GUARD_STUDIO_RUN_DIR, /^R:\\fixture\\state\\studio-claude-guard-[a-f0-9]{32}$/);
  assert.equal(options.env.UNAPPROVED, undefined);
  assert.deepEqual(calls.releases, [true]);
  await assert.rejects(run(adapter), { code: "CLAUDE_GUARD_REQUEST_REPLAY" });
  assert.equal(calls.commands.length, 1);
});

test("background relay capability goes only through the protected worker path", async () => {
  const { calls, adapter } = fixture();
  const events = [];
  const result = await adapter.background({ cwd: PROJECT, prompt: "fixture prompt", requestId: REQUEST,
    relayMcp: { fixture: true }, onEvent: event => { events.push(event.type); } });
  assert.equal(result.output, "fixture reply");
  assert.equal(result.sent, true);
  assert.deepEqual(events, ["session", "accepted"]);
  assert.equal(calls.commands[0].executable, IDENTITY.console);
  assert.equal(calls.commands[0].options.env.AGENT_RELAY_WORKER_ID, "fixture");
  assert.ok(calls.commands[0].args.includes("--mcp-config"));
});

test("a changed dispatch boundary stops the owned Guard and never writes the prompt", async () => {
  const { calls, adapter } = fixture();
  let checks = 0;
  await assert.rejects(run(adapter, { beforeDispatch: () => { if (++checks === 2) throw new Error("fixture private diagnostic"); } }),
    { code: "CLAUDE_GUARD_SCOPE_REVOKED", deliveryState: "not_sent" });
  assert.equal(checks, 2);
  assert.equal(calls.commands.length, 1);
  assert.equal(calls.stops.length, 1);
  assert.deepEqual(calls.writes, []);
  assert.deepEqual(calls.releases, [true]);
});

test("capacity receipts record no task delivery and never retry", async () => {
  for (const outcome of [EARLY_CAP, LATE_CAP]) {
    const { calls, adapter } = fixture({ outcome, mode: "capacity" });
    assert.equal(classifyGuardReceipt(outcome, 1, null), "capacity");
    assert.equal(classifyGuardReceipt({ ...outcome, shutdown: "Unconfirmed" }, 1, null), "unknown");
    await assert.rejects(run(adapter), { code: "CLAUDE_GUARD_CAPACITY_HELD", deliveryState: "not_sent" });
    assert.equal(calls.commands.length, 1);
    assert.deepEqual(calls.releases, [true]);
  }
});

test("a misleading result without a final Guard receipt preserves ownership and evidence", async () => {
  const { calls, adapter } = fixture({ outcome: null });
  await assert.rejects(run(adapter), { code: "CLAUDE_GUARD_SHUTDOWN_PENDING", deliveryState: "unknown" });
  assert.deepEqual(calls.releases, [false]);
  assert.deepEqual(calls.closes, []);
  await assert.rejects(run(adapter, { requestId: OTHER }), { code: "CLAUDE_GUARD_OWNER_HELD" });
  assert.equal(calls.commands.length, 1);
});

test("a mismatched reply stops the original run and remains uncertain", async () => {
  const { calls, adapter } = fixture({ mode: "mismatch" });
  await assert.rejects(run(adapter), { code: "CLAUDE_GUARD_INVALID_PROTOCOL", deliveryState: "unknown" });
  assert.equal(calls.stops.length, 1);
  assert.deepEqual(calls.releases, [true]);
});

test("a cancelled dispatch uses stop.request and does not terminate the Guard console", async () => {
  const { calls, adapter } = fixture({ mode: "simulated-timeout" });
  const controller = new AbortController();
  const running = run(adapter, { signal: controller.signal });
  while (!calls.writes.length) await new Promise(resolve => setImmediate(resolve));
  controller.abort();
  await assert.rejects(running, { code: "CLAUDE_GUARD_CANCELLED", deliveryState: "unknown" });
  assert.equal(calls.stops.length, 1);
  assert.deepEqual(calls.releases, [true]);
});
