// Offline lifecycle tests. Every socket, stdio event and process exit is local to a fixture.
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { registerHooks } from "node:module";
import { PassThrough } from "node:stream";
import { loadCatalog, serviceKey, startConnection, deferredStdio } from "../src/standby.mjs";
import test from "node:test";
import { setImmediate as turn } from "node:timers/promises";
const serviceURL = new URL("../src/guard-service.mjs?lifecycle",import.meta.url).href;
const hooks = registerHooks({
  resolve(specifier,context,next) {
    if (context.parentURL === serviceURL) {
      const mocks = {
        "./public-binding.mjs":'export const binding = Object.freeze({channel:"fixture"})',
        "node:net":'export default {connect(){throw Error("Unexpected connection")}}'
      };
      if (Object.hasOwn(mocks,specifier))
        return {shortCircuit:true,url:"data:text/javascript,"+encodeURIComponent(mocks[specifier])};
    }
    return next(specifier,context);
  }
});
const {GuardLease, installed, requireOpen, roleOwner, revision, version} = await import(serviceURL);
hooks.deregister();

const relay = "native-relay-companion.mjs";
const role = "claude-bridge.mjs";
const pid = process.pid === 4321 ? 4322 : 4321;
const reply = {ready:true, revision, version, pid};
const stopped = {code:"BRIDGE_STOPPED", sent:false, deliveryState:"not_sent"};
const line = value => JSON.stringify(value) + "\n";
assert.equal(installed,true);

class FakePipe extends EventEmitter {
  records = [];
  writable = true;
  destroyed = false;
  write(raw) {
    assert.match(raw, /\n$/);
    this.records.push(JSON.parse(raw));
    return true;
  }
  receive(...values) {
    this.emit("data", Buffer.from(values.map(line).join("")));
  }
  destroy() {
    if (this.destroyed) return;
    this.destroyed = true;
    this.writable = false;
    this.emit("close");
  }
  end(raw, callback) {
    this.write(raw);
    this.writable = false;
    queueMicrotask(callback);
  }
}

function connecting(entry = role, timeout = 500) {
  const pipe = new FakePipe(), exits = [];
  let opens = 0;
  const lease = new GuardLease(entry, roleOwner(entry, {}), {
    open() { opens++; return pipe; },
    quit: code => exits.push(code),
    timeout,
  });
  const ready = lease.start();
  return {pipe, exits, lease, ready, opens: () => opens};
}

async function accepted(entry = role, data = reply) {
  const test = connecting(entry);
  test.pipe.emit("connect");
  test.pipe.receive(data);
  assert.equal(await test.ready, test.lease);
  return test;
}

test("an unjoined service and unknown owners fail closed", () => {
  assert.throws(requireOpen,stopped);
  for (const [name, owner] of [[role,"codex"], [relay,"codex"], ["index.mjs","claude"],
    ["antigravity-sidecar.mjs","antigravity"], ["antigravity-outbound-bridge.mjs","antigravity"]]) {
    assert.equal(roleOwner(name, {}), owner);
  }
  for (const caller of ["claude","codex"]) {
    assert.equal(roleOwner("antigravity-bridge.mjs", {ANTIGRAVITY_BRIDGE_CALLER:caller}), caller);
  }
  for (const name of ["other.mjs","antigravity-bridge.mjs"]) {
    assert.throws(() => roleOwner(name, {}), stopped);
  }
});

test("off, timeout, truncated greeting and unsolicited input cannot admit work", async () => {
  for (const mode of ["off","timeout","truncated","unsolicited","oversized"]) {
    const {lease, pipe, ready, exits, opens} = connecting(role, 20);
    if (mode === "off") pipe.emit("error", new Error("not running"));
    if (mode === "unsolicited") pipe.receive(reply);
    if (mode === "truncated" || mode === "oversized") {
      pipe.emit("connect");
      pipe.emit("data", Buffer.from(mode === "oversized" ? " ".repeat(2049) : "{"));
      pipe.emit("end");
    }
    await assert.rejects(ready, stopped);
    await assert.rejects(lease.use(() => assert.fail("no admission")), stopped);
    assert.equal(opens(), 1);
    assert.deepEqual(exits, []);
  }
});

test("the handshake must prove the current protocol, role and dispatcher", async () => {
  for (const [entry, patch] of [[role,{version:"stale"}], [role,{revision:"stale"}],
    [role,{pid:process.pid}], [role,{pid:0}], [role,{pid:"123"}], [role,{ready:false}],
    [role,{leader:false}], [relay,{}], [relay,{leader:1}]]) {
    const {pipe, ready} = connecting(entry);
    pipe.emit("connect");
    pipe.receive({...reply,...patch});
    await assert.rejects(ready, stopped);
    assert.equal(pipe.destroyed, true);
  }
});

test("a contradictory ready response or out-of-range process ID is not an admission", async () => {
  for (const patch of [{blocked:"BRIDGE_STOPPED"},{pid:2147483648}]) {
    const {pipe, ready} = connecting();
    pipe.emit("connect");
    pipe.receive({...reply,...patch});
    await assert.rejects(ready, stopped);
  }
});

test("a fragmented greeting, simultaneous stop and duplicate close produce one terminal receipt", async () => {
  const {pipe, ready, lease, exits} = connecting();
  pipe.emit("connect");
  assert.deepEqual(pipe.records, [{op:"join", revision, version, role, owner:"codex", pid:process.pid}]);
  const packet = line(reply) + line({op:"stop"}) + line({op:"stop"});
  pipe.emit("data", Buffer.from(packet.slice(0, 8)));
  assert.equal(lease.pid, 0);
  pipe.emit("data", Buffer.from(packet.slice(8)));
  await ready;
  assert.equal(lease.stopping, true);
  let stops = 0;
  lease.bind(async () => { stops++; });
  await Promise.all([lease.stop(),lease.stop()]);
  assert.equal(stops, 1);
  assert.deepEqual(pipe.records.slice(1), [{op:"drained"}]);
  assert.deepEqual(exits, [0]);
});

test("a lease can start only once", async () => {
  const {lease, opens, pipe} = await accepted();
  const duplicate = Promise.resolve().then(() => lease.start());
  const rejected = assert.rejects(duplicate, stopped);
  await turn();
  if (opens() > 1) pipe.emit("error", new Error("duplicate attempt"));
  await rejected;
  assert.equal(opens(), 1);
});

test("relay waits for promotion and never activates twice", async () => {
  for (const initial of [false,true]) {
    const {lease, pipe, exits} = await accepted(relay, {...reply,leader:initial});
    let starts = 0;
    lease.bind(async () => true);
    lease.onLeadership(() => { starts++; });
    await turn();
    assert.equal(starts, Number(initial));
    if (!initial) pipe.receive({op:"lead"});
    await turn();
    assert.equal(starts, 1);
    assert.throws(() => lease.onLeadership(() => starts++), stopped);
    pipe.receive({op:"lead"});
    await lease.closing;
    assert.equal(starts, 1);
    assert.equal(pipe.destroyed, true);
    assert.deepEqual(exits, [1]);
  }
});

test("an early promotion is held for one callback, and stop before activation prevents startup", async () => {
  for (const stopEarly of [true,false]) {
    const {lease, pipe, exits} = await accepted(relay, {...reply,leader:false});
    lease.bind(async () => true);
    let starts = 0;
    pipe.receive({op:"lead"});
    if (stopEarly) pipe.receive({op:"stop"});
    lease.onLeadership(() => { starts++; });
    await turn();
    assert.equal(starts, Number(!stopEarly));
    await lease.stop();
    assert.deepEqual(exits, [0]);
  }
});

test("activation failure or control loss cannot report a clean shutdown", async () => {
  for (const loss of [true,false]) {
    const {lease, pipe, exits} = await accepted(relay, {...reply,leader:true});
    lease.bind(async () => true);
    if (loss) pipe.destroy();
    else lease.onLeadership(() => { throw new Error("listener unavailable"); });
    await turn();
    await lease.closing;
    assert.deepEqual(exits,[1]);
    assert.deepEqual(pipe.records.slice(1), loss ? [] : [{op:"uncertain"}]);
  }
});

test("a stop denies new work and waits for the last authorized operation", async () => {
  const {lease,pipe,exits}=await accepted();
  const gate = Promise.withResolvers();
  const active=lease.use(() => gate.promise);
  lease.bind(async () => { await lease.drain(); return true; });
  pipe.receive({op:"stop"});
  await assert.rejects(lease.use(()=>assert.fail()), stopped);
  await turn();
  assert.deepEqual(exits,[]);
  gate.resolve("finished");
  assert.equal(await active,"finished");
  await lease.closing;
  assert.deepEqual(exits,[0]);
  assert.deepEqual(pipe.records.slice(1),[{op:"drained"}]);
});

const protocolVersion="2025-06-18";
const hello={jsonrpc:"2.0",id:1,method:"initialize",
  params:{protocolVersion,capabilities:{},clientInfo:{name:"Fixture",version:"1"}}};
const initialized={jsonrpc:"2.0",method:"notifications/initialized"};
const listing={jsonrpc:"2.0",id:2,method:"tools/list"};
const ping={jsonrpc:"2.0",id:3,method:"ping"};
const task={jsonrpc:"2.0",id:4,method:"tools/call",params:{name:"codex_bridge_status",arguments:{}}};

async function fixture(t,{changed=false,unchanged=()=>true}={}) {
  const {lease,pipe,exits}=await accepted("index.mjs");
  const source=new PassThrough(),output=new PassThrough();
  const observed={loads:0,watchers:0,delivered:[],replies:[],lease,pipe,source,exits};
  const info=loadCatalog().index;
  let workerIn,workerOut;
  output.on("data",data=>observed.replies.push(JSON.parse(data)));
  await startConnection({
    lease,source,output,env:{},unchanged,
    observer:async (_env,wake)=>{
      observed.wake=wake;
      observed.watchers++;
      return ()=>{observed.watchers--;};
    },
    async load(){
      observed.loads++;
      [workerIn,workerOut]=deferredStdio();
      lease.bind(async()=>true);
      let pending="";
      workerIn.on("data",data=>{
        pending+=data.toString();
        while(pending.includes("\n")) {
          const end=pending.indexOf("\n");
          const packet=JSON.parse(pending.slice(0,end));
          pending=pending.slice(end+1);
          observed.delivered.push(packet);
          if(packet.method==="initialize"){
            const result={...info.init,protocolVersion};
            if(changed)result.serverInfo={name:"changed",version:"1"};
            workerOut.write(line({jsonrpc:"2.0",id:packet.id,result}));
          }else if(packet.id!==undefined){
            workerOut.write(line({jsonrpc:"2.0",id:packet.id,result:{verified:true}}));
          }
        }
      });
    }
  });
  t.after(async()=>{
    await lease.stop();
    source.destroy(); output.destroy(); workerIn?.destroy(); workerOut?.destroy();
  });
  return observed;
}

test("catalog discovery has no authority to execute a tool",async t=>{
  const info=loadCatalog();
  assert.notEqual(serviceKey("antigravity-bridge.mjs","claude"),serviceKey("antigravity-bridge.mjs","codex"));
  for(const key of ["index","antigravity-bridge-claude","antigravity-outbound-bridge","native-relay-companion"])
    assert.ok(info[key].tools.length);
  const f=await fixture(t);
  const discovery=[hello,initialized,listing,ping].map(line).join("");
  f.source.write(discovery.slice(0,5)); f.source.write(discovery.slice(5));
  await turn();
  assert.equal(f.loads,0);
  assert.equal(f.watchers,1);
  assert.deepEqual(f.replies.map(item=>item.id),[1,2,3]);
  assert.deepEqual(f.replies[1].result.tools,info.index.tools);
  assert.deepEqual(f.delivered,[]);
  f.source.write(line(task)+line({...task,id:5}));
  await turn();
  assert.equal(f.loads,1);
  assert.equal(f.watchers,0);
  assert.deepEqual(f.delivered,[hello,initialized,task,{...task,id:5}]);
  assert.deepEqual(f.replies.map(item=>item.id),[1,2,3,4,5]);
  assert.deepEqual(deferredStdio(),[]);
  assert.equal(f.pipe.records.length,1);
});

test("mismatched live initialization withholds calls and reports uncertainty",async t=>{
  const f=await fixture(t,{changed:true});
  f.source.write([hello,initialized,task].map(line).join(""));
  await turn();
  await f.lease.closing;
  assert.deepEqual(f.delivered,[hello]);
  assert.deepEqual(f.exits,[1]);
  assert.deepEqual(f.pipe.records.slice(1),[{op:"uncertain"}]);
});

test("a changed installation at wake refuses work before loading",async t=>{
  const f=await fixture(t,{unchanged:()=>false});
  f.source.write(line(task));
  await turn();
  await f.lease.closing;
  assert.equal(f.loads,0);
  assert.deepEqual(f.delivered,[]);
  assert.deepEqual(f.exits,[1]);
});

test("simultaneous queue notifications resume one service without losing the first call",async t=>{
  const f=await fixture(t);
  await Promise.all([f.wake(),f.wake()]);
  f.source.write(line(task));
  await turn();
  assert.equal(f.loads,1);
  assert.deepEqual(f.delivered,[task]);
  assert.deepEqual(f.replies,[{jsonrpc:"2.0",id:4,result:{verified:true}}]);
});

test("a revoked standby lease cannot be awakened by a late queue event",async t=>{
  const f=await fixture(t);
  f.pipe.receive({op:"stop"});
  await f.lease.closing;
  await f.wake();
  assert.equal(f.watchers,0);
  assert.equal(f.loads,0);
  assert.deepEqual(f.exits,[0]);
});
