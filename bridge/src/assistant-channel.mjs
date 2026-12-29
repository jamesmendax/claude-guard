// One private stdin/stdout channel per protected conversation. The shared
// tray sees a route and activity count only. No prompt goes into a pathname,
// command line, environment variable or request marker.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { binding } from "./public-binding.mjs";
import { claudeConfigDir, configuredClaudeProfile } from "./claude-profile.mjs";
import { claudeFolder } from "./agent-projects.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const temp = binding.state;
const python = binding.python;
const modules = ["guard_identity.py", "assistant_queue.py", "assistant_session.py"];
const digest = data => createHash("sha256").update(data).digest("hex");
const maxFrame = 3 * 1024 * 1024;
export const validId = id => typeof id === "string" &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id);
export function denied(code, uncertain = false) {
  return Object.assign(new Error(uncertain
    ? "Assistant delivery is unconfirmed. Inspect this request. Never resend automatically."
    : "The protected assistant could not accept this task. No text was submitted."), {
    code, phase:"guarded_assistant", deliveryState:uncertain ? "unknown" : "not_sent",
    sent:uncertain ? null : false
  });
}
function direct(file, expected = null) {
  if (typeof file !== "string" || !/^[A-Z]:\\/i.test(file) || path.resolve(file) !== file || file.slice(2).includes(":"))
    throw denied("ASSISTANT_INDIRECT_PATH");
  for (let p = file;; p = path.dirname(p)) {
    const s = fs.lstatSync(p);
    if (s.isSymbolicLink() || path.relative(fs.realpathSync.native(p),p) ||
        (p === file && expected ? !s.isFile() || s.nlink !== 1 : !s.isDirectory()))
      throw denied("ASSISTANT_INDIRECT_PATH");
    if (path.dirname(p) === p) break;
  }
  if (expected && digest(fs.readFileSync(file)) !== expected) throw denied("ASSISTANT_IMAGE_CHANGED");
  return file;
}
export function claimRequest(id) {
  if (!validId(id)) throw denied("ASSISTANT_INVALID_REQUEST");
  const store = path.join(direct(temp),"bridge-assistant-requests");
  try { fs.mkdirSync(store); } catch (e) { if (e.code !== "EEXIST") throw e; }
  const marker = path.join(direct(store),digest(id)+".sent");
  // A durable, content-free, exclusive reservation prevents double dispatch
  // even after a crash, relay change, or an uncertain caller timeout.
  try { fs.writeFileSync(marker,"reserved\n",{flag:"wx",flush:true}); }
  catch (e) { throw denied(e.code === "EEXIST" ? "ASSISTANT_REQUEST_RESERVED" : "ASSISTANT_RECEIPT_UNAVAILABLE",true); }
  direct(marker,digest("reserved\n"));
}
// A default profile keeps the account file beside .claude. A custom profile
// keeps it inside the configured folder, even if that folder is named .claude.
export function profileLayout(profile, custom) {
  if (!custom && path.win32.basename(profile).toLowerCase() !== ".claude")
    throw denied("ASSISTANT_INDIRECT_PATH");
  return { profile, custom, accountRoot:custom ? profile : path.win32.dirname(profile) };
}

export function assistantProfile() {
  return profileLayout(direct(claudeConfigDir()), Boolean(configuredClaudeProfile()));
}

// Use only the caller's existing profile and explicitly bound executables.
// Never inherit arbitrary task environment variables into the isolated helper.
export function assistantEnvironment() {
  const pin = process.env.CLAUDE_GUARD_BRIDGE_BINDING_SHA256;
  if (process.platform !== "win32" || !/^[a-f0-9]{64}$/.test(pin ?? ""))
    throw denied("ASSISTANT_NOT_INSTALLED");
  if (!binding.cli || !/^[a-f0-9]{64}$/.test(binding.cliSha256 ?? "") ||
      path.basename(binding.cli).toLowerCase() !== "claude.exe" || binding.cli.includes(";"))
    throw denied("ASSISTANT_CLI_NOT_CONFIGURED");
  direct(path.join(here,"..","binding.json"),pin);
  direct(temp);
  const windows = direct(process.env.SystemRoot);
  if (windows.includes(";")) throw denied("ASSISTANT_INDIRECT_PATH");
  const system = direct(path.join(windows, "System32"));
  const {profile, custom, accountRoot} = assistantProfile();
  const home = custom ? temp : accountRoot;
  const env = {
    SystemRoot:windows, WINDIR:windows, SystemDrive:path.parse(windows).root.slice(0,2),
    PATH:system, COMSPEC:path.join(system,"cmd.exe"),
    CLAUDE_GUARD_BRIDGE_BINDING_SHA256:pin, ...(custom ? {CLAUDE_CONFIG_DIR:profile} : {}),
    TEMP:temp, TMP:temp, TMPDIR:temp, HOME:home, USERPROFILE:home, APPDATA:temp, LOCALAPPDATA:temp,
    PSModuleAnalysisCachePath:path.join(temp,"ModuleAnalysisCache"),
    PYTHONPYCACHEPREFIX:temp, PYTHONDONTWRITEBYTECODE:"1",
    DOTNET_CLI_HOME:temp, NODE_DISABLE_COMPILE_CACHE:"1", POWERSHELL_TELEMETRY_OPTOUT:"1"
  };
  for (const key of ["ProgramFiles","ProgramData","PROCESSOR_ARCHITECTURE","DISABLE_AUTOUPDATER"])
    if (process.env[key] !== undefined) env[key] = process.env[key];
  return env;
}

export function openProtectedChannel(cwd) {
  const env = assistantEnvironment();
  claudeFolder(cwd);
  direct(cwd);
  if (!/^[a-f0-9]{64}$/.test(binding.pythonSha256)) throw denied("ASSISTANT_IMAGE_CHANGED");
  direct(python,binding.pythonSha256);
  for (const file of modules) {
    const pin = binding.helperHashes[file];
    if (!/^[a-f0-9]{64}$/.test(pin)) throw denied("ASSISTANT_IMAGE_CHANGED");
    direct(path.join(here,file),pin);
  }
  return channelFor(spawn(python, ["-I","-B","-S","-X","utf8",path.join(here,"assistant_session.py")],
    {cwd,env,windowsHide:true,shell:false,stdio:["pipe","pipe","ignore"]}));
}

export function channelFor(child) {
  let pending = null, closing = false, closed = false, broken = false;
  let lastPid, turns = 0, buffers = [], length = 0;
  let resolveExit;
  const exited = new Promise(resolve => { resolveExit = resolve; });
  function stop() {
    if (!closing) {
      closing = true;
      // EOF cancels even during a long preparation. The owner, never the
      // caller, drains the protected child and validates Guard's receipt.
      if (!child.stdin.destroyed) child.stdin.end();
    }
    return exited;
  }
  function fail(code = "ASSISTANT_CHANNEL_CLOSED", wasSent = false) {
    broken = true;
    const item = pending;
    pending = null;
    if (item) item.reject(denied(code,wasSent || item.op === "ask"));
    void stop();
  }
  child.on("error",() => fail("ASSISTANT_CHANNEL_START"));
  child.stdin.on("error",() => fail());
  child.stdout.on("error",() => fail());
  child.once("close",(code,signal) => {
    closed = true;
    if (pending || length) fail();
    resolveExit(!broken && !signal && code === 0);
  });
  child.stdout.on("data",part => {
    if (broken) return;
    if (!pending || (length += part.length) > maxFrame) return fail("ASSISTANT_BAD_FRAME");
    const newline = part.indexOf(10);
    if (newline === -1) { buffers.push(part); return; }
    if (newline !== part.length - 1) return fail("ASSISTANT_BAD_FRAME");
    let frame;
    try {
      buffers.push(part);
      frame = JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(buffers,length)));
    } catch { return fail("ASSISTANT_BAD_FRAME"); }
    length = 0;
    buffers = [];
    if (frame?.id !== pending.id) return fail("ASSISTANT_REPLY_MISMATCH");
    if (frame.kind === "error") {
      const code = typeof frame.code === "string" && /^[A-Z][A-Z_0-9]{1,63}$/.test(frame.code)
        ? frame.code : "ASSISTANT_REFUSED";
      return fail(code,frame.sent !== false);
    }
    if (pending.op === "prepare") {
      if (frame.kind !== "ready" || Object.keys(frame).length !== 2) return fail("ASSISTANT_NOT_READY");
    } else {
      if (frame.kind !== "result" || Object.keys(frame).length !== 6 ||
          typeof frame.text !== "string" || !frame.text.trim() || !frame.text.isWellFormed() ||
          !Number.isSafeInteger(frame.guardPid) || frame.guardPid <= 0 ||
          (turns && frame.guardPid !== lastPid) || frame.turn !== turns + 1 || frame.reused !== (turns > 0))
        return fail("ASSISTANT_REPLY_MISMATCH");
      lastPid = frame.guardPid;
      turns++;
    }
    const item = pending;
    pending = null;
    item.resolve(frame);
  });
  const available = () => !closing && !closed && !broken && child.exitCode == null && !child.stdin.destroyed;
  function roundtrip(frame, expires, signal) {
    if (!available() || pending || signal?.aborted || expires <= performance.now())
      return Promise.reject(denied("ASSISTANT_CHANNEL_NOT_READY"));
    return new Promise((resolve,reject) => {
      const finish = () => { clearTimeout(timer); signal?.removeEventListener("abort",cancel); };
      const cancel = () => fail("ASSISTANT_CANCELLED");
      const timer = setTimeout(() => fail("ASSISTANT_DEADLINE"),Math.max(1,expires-performance.now()));
      pending = {op:frame.op,id:frame.id,resolve:r=>{finish();resolve(r);},reject:e=>{finish();reject(e);}};
      signal?.addEventListener("abort",cancel,{once:true});
      try { child.stdin.write(JSON.stringify(frame)+"\n"); }
      catch { fail(); }
    });
  }
  return {available,roundtrip,stop,exited};
}
