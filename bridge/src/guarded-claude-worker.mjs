import { binding } from "./public-binding.mjs";
import { assistantEnvironment } from "./assistant-channel.mjs";
import { claudeFolder } from "./agent-projects.mjs";
import { execFile, spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const WIN = path.win32;
const TEMP = binding.state;
const CLAUDE = binding.cli;
const PYTHON = binding.python;
const PIN_PYTHON = binding.pythonSha256;
const PIN_CLAUDE = binding.cliSha256;
const PIN_RESOLVER = binding.helperHashes["guard_identity.py"];
const OWNER = WIN.join(TEMP, "BridgeGuardedClaude.owner");
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const SHA = /^[a-f0-9]{64}$/;
const TOKEN = /^[a-zA-Z0-9_-]{32,128}$/;
const MAX_TIME = 480_000;
const STOP_GRACE = 12_000;
const FRAME_LIMIT = 2 * 1024 * 1024;
const OUTPUT_LIMIT = 8 * 1024 * 1024;
const STDERR_LIMIT = 32 * 1024;
const CLAIM_FILES = new Set(["guard.claim", "stop.request", "outcome.json"]);
const RELAY_TOOLS = ["worker_status", "list_workers", "send_to_worker", "read_worker_delivery"];
const RELAY_ENV = ["AGENT_RELAY_ENDPOINT", "AGENT_RELAY_TOKEN", "AGENT_RELAY_WORKER_ID", "AGENT_RELAY_REQUEST_ID"];
const OWN_DIR = WIN.dirname(fileURLToPath(import.meta.url));
const exec = promisify(execFile);

function failure(code, message, phase = "preflight", deliveryState = "not_sent") {
  return Object.assign(new Error(message), {
    code, phase, deliveryState, sent: deliveryState === "unknown" ? null : deliveryState === "sent",
  });
}

function storageFailure() {
  return failure("CLAUDE_GUARD_STORAGE_UNVERIFIED", "The protected Claude worker could not verify local storage.");
}

function samePath(left, right) {
  return left.toLowerCase() === right.toLowerCase();
}

function windowsPath(value) {
  if (typeof value !== "string" || !/^[A-Z]:\\[^\\]/i.test(value) || /[\x00-\x1f<>:"|?*/]/.test(value.slice(2)) ||
      !samePath(WIN.normalize(value), value) || value.split("\\").some(part => /[. ]$/.test(part))) {
    throw storageFailure();
  }
  return value;
}

async function direct(value, kind) {
  windowsPath(value);
  let part = value;
  let expected = kind;
  try {
    for (;;) {
      const stat = await fs.lstat(part, { bigint: true });
      if (stat.isSymbolicLink() || !samePath(await fs.realpath(part), part) ||
          (expected === "file" ? !stat.isFile() || stat.nlink !== 1n : !stat.isDirectory())) throw storageFailure();
      const parent = WIN.dirname(part);
      if (parent === part) return value;
      part = parent;
      expected = "directory";
    }
  } catch {
    throw storageFailure();
  }
}

const FILE_ID = ["dev", "ino", "size", "mtimeNs", "ctimeNs", "birthtimeNs", "nlink"];
const unchanged = (first, second) => FILE_ID.every(key => first[key] === second[key]);

async function verifyFile(file, digest, maximum = 512 * 1024 * 1024, canRead = () => true) {
  if (!SHA.test(digest)) throw failure("CLAUDE_GUARD_PIN_MISSING", "The protected worker binary binding is incomplete.");
  await direct(file, "file");
  const handle = await fs.open(file, "r");
  try {
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || before.nlink !== 1n || before.size <= 0n || before.size > BigInt(maximum)) throw storageFailure();
    const hash = createHash("sha256");
    const buffer = Buffer.alloc(128 * 1024);
    let total = 0;
    for (;;) {
      if (!canRead()) throw failure("CLAUDE_GUARD_PREFLIGHT_EXPIRED", "The protected worker verification ran out of time before launch.");
      const { bytesRead } = await handle.read(buffer);
      if (!bytesRead) break;
      total += bytesRead;
      if (total > maximum) throw storageFailure();
      hash.update(buffer.subarray(0, bytesRead));
    }
    if (BigInt(total) !== before.size || hash.digest("hex") !== digest || !unchanged(before, await handle.stat({ bigint: true }))) {
      throw failure("CLAUDE_GUARD_BINARY_CHANGED", "A protected worker executable or resolver no longer matches its verified hash.");
    }
    await confirmFile(file, before);
    return before;
  } finally {
    await handle.close();
  }
}

async function confirmFile(file, snapshot) {
  await direct(file, "file");
  if (!unchanged(snapshot, await fs.lstat(file, { bigint: true }))) {
    throw failure("CLAUDE_GUARD_BINARY_CHANGED", "A protected worker executable or resolver changed after verification.");
  }
}

function fixedEnvironment() {
  const base = assistantEnvironment();
  const windows = base.SystemRoot;
  const system = WIN.join(windows, "System32");
  return {
    ...base,
    PATH: [WIN.dirname(CLAUDE), system, windows, WIN.join(system, "WindowsPowerShell", "v1.0")].join(";"),
    PATHEXT: ".COM;.EXE;.BAT;.CMD", HOMEDRIVE: base.HOME.slice(0,2), HOMEPATH: base.HOME.slice(2),
    XDG_CACHE_HOME: TEMP, XDG_DATA_HOME: TEMP, XDG_CONFIG_HOME: TEMP, XDG_RUNTIME_DIR: TEMP, BUN_TMPDIR: TEMP,
    BUN_INSTALL_CACHE_DIR: TEMP, BUN_RUNTIME_TRANSPILER_CACHE_PATH: TEMP, CLAUDE_CODE_TMPDIR: TEMP,
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1", CLAUDE_CODE_DISABLE_AUTO_MEMORY: "1",
    CLAUDE_CODE_STARTUP_FAILURE_RESULTS: "1", NO_COLOR: "1", PYTHONUTF8: "1",
    GIT_OPTIONAL_LOCKS: "0", GIT_TERMINAL_PROMPT: "0",
  };
}

export function parseGuardIdentity(value) {
  const fields = ["schema", "version", "desktop", "console", "desktopSha256", "consoleSha256"];
  if (!value || typeof value !== "object" || Object.keys(value).length !== fields.length ||
      fields.some(key => !Object.hasOwn(value, key)) || value.schema !== 1 ||
      typeof value.version !== "string" || !/^[1-9]\d{0,4}(?:\.(?:0|[1-9]\d{0,4})){2}$/.test(value.version) ||
      typeof value.desktopSha256 !== "string" || typeof value.consoleSha256 !== "string" ||
      !SHA.test(value.desktopSha256) || !SHA.test(value.consoleSha256) ||
      typeof value.desktop !== "string" || typeof value.console !== "string") {
    throw failure("CLAUDE_GUARD_IDENTITY_UNVERIFIED", "The active Guard identity could not be verified.");
  }
  if (value.version !== "2.1.36" || value.version !== binding.version) {
    throw failure("CLAUDE_GUARD_VERSION_UNSUPPORTED", "The managed worker requires the bound Guard version.");
  }
  if (!samePath(value.desktop, binding.desktop) || !samePath(value.console, binding.console) ||
      value.desktopSha256 !== binding.desktopSha256 || value.consoleSha256 !== binding.consoleSha256) {
    throw failure("CLAUDE_GUARD_IDENTITY_UNVERIFIED", "The Guard identity does not match the verified installation.");
  }
  return Object.freeze({ ...value });
}

async function resolveVerified({ timeLeft, signal } = {}) {
  const until = performance.now() + 20_000;
  timeLeft ??= () => until - performance.now();
  const canRead = () => !signal?.aborted && timeLeft() > 0;
  const script = WIN.join(OWN_DIR, "guard_identity.py");
  const env = fixedEnvironment();
  await direct(TEMP, "directory");
  await direct(env.CLAUDE_CONFIG_DIR || WIN.join(env.HOME, ".claude"), "directory");
  if (signal?.aborted) throw failure("CLAUDE_GUARD_CANCELLED", "The guarded request was cancelled before launch.");
  const resolver = await verifyFile(script, PIN_RESOLVER, 256 * 1024, canRead);
  const python = await verifyFile(PYTHON, PIN_PYTHON, 32 * 1024 * 1024, canRead);
  await confirmFile(script, resolver);
  await confirmFile(PYTHON, python);
  let identity;
  try {
    const remaining = Math.floor(Math.min(10_000, timeLeft()));
    if (remaining < 1 || signal?.aborted) throw new Error();
    const { stdout, stderr } = await exec(PYTHON, ["-I", "-B", "-S", "-X", "utf8", script, "--resolve"], {
      cwd: TEMP, env, windowsHide: true, shell: false, encoding: "utf8", timeout: remaining, maxBuffer: 16_384, signal,
    });
    if (stderr.trim()) throw new Error();
    identity = JSON.parse(stdout);
  } catch {
    throw failure("CLAUDE_GUARD_IDENTITY_UNVERIFIED", "The active Guard identity could not be verified.");
  }
  identity = parseGuardIdentity(identity);
  const console = await verifyFile(identity.console, identity.consoleSha256, 32 * 1024 * 1024, canRead);
  const cli = await verifyFile(CLAUDE, PIN_CLAUDE, 512 * 1024 * 1024, canRead);
  return { identity, env, console, cli };
}

async function takeOwnership(runName) {
  await direct(TEMP, "directory");
  let file;
  try { file = await fs.open(OWNER, "wx", 0o600); }
  catch (error) {
    if (error.code === "EEXIST") throw failure("CLAUDE_GUARD_OWNER_HELD", "Another protected Claude request owns the slot, or its shutdown needs review. No task was sent.");
    throw storageFailure();
  }
  try {
    await file.writeFile(JSON.stringify({ schema: 1, run: runName }), "ascii");
    await file.sync();
    const snapshot = await file.stat({ bigint: true });
    await confirmFile(OWNER, snapshot);
    return async safe => {
      try {
        if (safe) {
          await confirmFile(OWNER, snapshot);
          await fs.unlink(OWNER);
        }
      } finally { await file.close(); }
    };
  } catch {
    try {
      await confirmFile(OWNER, await file.stat({ bigint: true }));
      await fs.unlink(OWNER);
    } catch {}
    await file.close();
    throw storageFailure();
  }
}

async function createRun(run) {
  await direct(TEMP, "directory");
  await fs.mkdir(run);
  await direct(run, "directory");
}

async function stopRun(run) {
  await direct(run, "directory");
  try {
    const flag = await fs.open(WIN.join(run, "stop.request"), "wx", 0o600);
    await flag.close();
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
  }
}

async function readReceipt(run) {
  try {
    const claim = await direct(WIN.join(run, "guard.claim"), "file");
    if ((await fs.stat(claim)).size !== 0) return null;
    const file = await direct(WIN.join(run, "outcome.json"), "file");
    const handle = await fs.open(file, "r");
    try {
      const buffer = Buffer.alloc(1025);
      const { bytesRead } = await handle.read(buffer);
      if (bytesRead > 1024) return null;
      return JSON.parse(buffer.toString("utf8", 0, bytesRead).replace(/^\ufeff/, ""));
    } finally { await handle.close(); }
  } catch { return null; }
}

async function clearRun(run) {
  await direct(run, "directory");
  const names = await fs.readdir(run);
  if (names.some(name => !CLAIM_FILES.has(name))) return;
  const entries = await Promise.all(names.map(name => direct(WIN.join(run, name), "file")));
  for (const file of entries) await fs.unlink(file);
  await fs.rmdir(run);
}

export function classifyGuardReceipt(receipt, exitCode, exitSignal) {
  if (exitSignal || !receipt || typeof receipt !== "object" || typeof receipt.ok !== "boolean" ||
      !Number.isSafeInteger(exitCode) || receipt.exitCode !== exitCode) return "unknown";
  const keys = Object.keys(receipt).sort().join(",");
  if (keys === "exitCode,ok,schema,shutdown" && receipt.schema === 1) {
    if (receipt.shutdown === "Confirmed") return receipt.ok && exitCode === 0 ? "completed" : "stopped";
    if (receipt.ok && exitCode === 130 && receipt.shutdown === "NotAttempted") return "not_sent";
  }
  if (keys === "exitCode,ok,reason,schema,shutdown" && receipt.schema === 2 && !receipt.ok && exitCode === 1) {
    if (receipt.shutdown === "Confirmed" && receipt.reason === "assistant-capacity") return "capacity";
    if (receipt.shutdown === "NotAttempted") {
      if (receipt.reason === "capacity") return "capacity";
      if (["policy", "ownership", "unavailable"].includes(receipt.reason)) return "not_sent";
    }
  }
  return "unknown";
}

async function relayArguments(relayMcp, requestId) {
  const script = WIN.join(OWN_DIR, "background-relay-mcp.mjs");
  if (!relayMcp || typeof relayMcp.command !== "string" || !samePath(relayMcp.command, process.execPath) ||
      !Array.isArray(relayMcp.args) || relayMcp.args.length !== 1 || typeof relayMcp.args[0] !== "string" ||
      !samePath(relayMcp.args[0], script) || !relayMcp.env || Object.keys(relayMcp.env).length !== RELAY_ENV.length ||
      RELAY_ENV.some(name => !Object.hasOwn(relayMcp.env, name) || typeof relayMcp.env[name] !== "string") ||
      !/^\\\\\.\\pipe\\LOCAL\\minhspark-agent-relay-[a-f0-9]{24}$/i.test(relayMcp.env.AGENT_RELAY_ENDPOINT) ||
      !TOKEN.test(relayMcp.env.AGENT_RELAY_TOKEN) || !UUID.test(relayMcp.env.AGENT_RELAY_WORKER_ID) ||
      relayMcp.env.AGENT_RELAY_REQUEST_ID !== requestId) {
    throw failure("CLAUDE_GUARD_RELAY_UNVERIFIED", "The guarded worker requires the registered local Bridge relay command and capability.");
  }
  if (!samePath(process.execPath, binding.node)) throw storageFailure();
  await verifyFile(process.execPath, binding.nodeSha256);
  await direct(script, "file");
  return {
    env: Object.fromEntries(RELAY_ENV.map(key => [key, relayMcp.env[key]])),
    args: ["--mcp-config", JSON.stringify({ mcpServers: { "worker-relay": { command: process.execPath, args: [script] } } }),
      "--allowedTools", RELAY_TOOLS.map(name => `mcp__worker-relay__${name}`).join(",")],
  };
}

function command(cwd, sessionId, relay) {
  return ["--cli", "--workspace", cwd, "--", "-p", "--restricted", "--strict-mcp-config", "--tools", "",
    "--no-chrome", "--disable-slash-commands", "--permission-mode", "dontAsk", "--permission-prompts", "none",
    "--no-session-persistence", "--settings", '{"disableAllHooks":true}',
    "--input-format", "stream-json", "--output-format", "stream-json", "--verbose", "--replay-user-messages",
    "--session-id", sessionId, ...(relay?.args ?? [])];
}

const sameId = (value, expected) => typeof value === "string" && value.toLowerCase() === expected.toLowerCase();

function correlate(event, requestId) {
  if (event.user_message_uuids !== undefined && !Array.isArray(event.user_message_uuids)) return false;
  const ids = [...(event.user_message_uuid === undefined ? [] : [event.user_message_uuid]), ...(event.user_message_uuids ?? [])];
  return ids.length > 0 && ids.every(id => sameId(id, requestId));
}

async function checkDispatch(beforeDispatch, cwd, requestId, timeLeft) {
  if (!beforeDispatch) return;
  let timer;
  try {
    const remaining = Math.max(0, timeLeft());
    if (!remaining) throw new Error();
    await Promise.race([Promise.resolve().then(() => beforeDispatch({ cwd, requestId })),
      new Promise((_, reject) => { timer = setTimeout(reject, remaining); })]);
  }
  catch {
    throw failure("CLAUDE_GUARD_SCOPE_REVOKED", "Project or account authorization could not be reverified. No task was sent.");
  } finally { clearTimeout(timer); }
}

function supervise(child, input, dependencies) {
  return new Promise((resolve, reject) => {
    const { cwd, run, requestId, sessionId, deadline, signal, onEvent, beforeDispatch } = input;
    const decoder = new StringDecoder("utf8");
    const updates = new Set();
    let buffer = "", output = null, failed = null, requestedStop = null;
    let stdoutBytes = 0, stderrBytes = 0;
    let spawned = false, wrote = false, initialized = false, accepted = false, terminal = false, settled = false, closed = false;
    let stopOperation, abortLimit;
    const certainty = () => accepted ? "sent" : wrote ? "unknown" : "not_sent";
    const problem = (code, message, phase = "execution") => failure(code, message, phase, certainty());
    const settleError = error => { if (!settled) { settled = true; reject(error); } };
    const reportUnknown = () => settleError(failure("CLAUDE_GUARD_SHUTDOWN_PENDING", "Guard was asked to stop. Shutdown is still unconfirmed. Do not resend.", "shutdown", "unknown"));
    const askStop = error => {
      if (requestedStop) return;
      requestedStop = error;
      stopOperation = dependencies.stopRun(run).catch(() => {});
    };
    const abort = () => {
      askStop(problem("CLAUDE_GUARD_CANCELLED", "The guarded request was cancelled. Do not resend dispatched work."));
      abortLimit ??= setTimeout(reportUnknown, STOP_GRACE);
    };
    const stopTimer = setTimeout(() => askStop(problem("CLAUDE_GUARD_TIMEOUT", "The guarded request reached its deadline. Do not resend dispatched work.")),
      Math.max(0, deadline - STOP_GRACE - dependencies.now()));
    const resultTimer = setTimeout(reportUnknown, Math.max(0, deadline - dependencies.now()));
    const fault = () => askStop(problem("CLAUDE_GUARD_INVALID_PROTOCOL", "The protected CLI returned unexpected or uncorrelated data. Do not resend.", "response"));
    const update = event => {
      if (!onEvent) return;
      const pending = Promise.resolve().then(() => onEvent(event)).catch(() => {
        askStop(problem("CLAUDE_GUARD_RELAY_RECEIPT_FAILED", "The Bridge could not record a guarded worker event. Do not resend.", "receipt"));
      });
      updates.add(pending);
      pending.then(() => updates.delete(pending), () => updates.delete(pending));
    };
    const accept = () => { if (!accepted) { accepted = true; update({ type: "accepted", sessionId }); } };
    const event = msg => {
      if (!msg || typeof msg !== "object" || Array.isArray(msg) || typeof msg.type !== "string") return fault();
      if (msg.type === "system" && msg.subtype === "init") {
        if (initialized || !sameId(msg.session_id, sessionId) || typeof msg.cwd !== "string" || !samePath(msg.cwd, cwd)) return fault();
        initialized = true;
        update({ type: "session", sessionId });
      } else if (msg.type === "user" && msg.isReplay === true && msg.parent_tool_use_id == null) {
        if (!initialized || !sameId(msg.session_id, sessionId) || !sameId(msg.uuid, requestId)) return fault();
        accept();
      } else if (msg.type === "result") {
        if (terminal || !sameId(msg.session_id, sessionId)) return fault();
        terminal = true;
        const matching = correlate(msg, requestId);
        if (matching) accept();
        const permissions = msg.permission_denials;
        if (permissions !== undefined && !Array.isArray(permissions)) return fault();
        if (msg.subtype === "success" && msg.is_error === false && !permissions?.length && msg.num_turns !== 0) {
          if (!initialized || !matching || typeof msg.result !== "string" || !msg.result.trim()) return fault();
          output = msg.result;
        } else {
          failed = problem("CLAUDE_GUARD_WORKER_FAILED", "The guarded CLI did not complete the task. Check the original receipt before following up.");
        }
        try { child.stdin.end(); } catch { fault(); }
      } else if (msg.type === "control_request") fault();
    };
    const consume = bytes => {
      stdoutBytes += Buffer.byteLength(bytes);
      if (stdoutBytes > OUTPUT_LIMIT) return fault();
      if (requestedStop) return;
      buffer += decoder.write(bytes);
      let newline;
      while ((newline = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, newline);
        buffer = buffer.slice(newline + 1);
        if (Buffer.byteLength(line) > FRAME_LIMIT) return fault();
        if (line.trim()) {
          try { event(JSON.parse(line)); } catch { return fault(); }
        }
        if (requestedStop) return;
      }
      if (Buffer.byteLength(buffer) > FRAME_LIMIT) fault();
    };
    child.once("spawn", () => {
      spawned = true;
      void dispatch();
    });

    async function dispatch() {
      try { await checkDispatch(beforeDispatch, cwd, requestId, () => deadline - STOP_GRACE - dependencies.now()); }
      catch (error) { if (!closed) askStop(error); return; }
      if (closed) return;
      if (requestedStop || signal?.aborted || dependencies.now() >= deadline - STOP_GRACE) {
        if (!requestedStop) abort();
        return;
      }
      wrote = true;
      try { child.stdin.write(input.frame, error => { if (error) fault(); }); }
      catch { fault(); }
    }
    child.on("error", () => {
      if (spawned || child.pid) askStop(problem("CLAUDE_GUARD_PROCESS_FAILED", "The managed Guard process failed. Do not resend.", "startup"));
    });
    child.stdin.on("error", fault);
    child.stdout.on("error", fault);
    child.stderr.on("error", fault);
    child.stdout.on("data", consume);
    child.stderr.on("data", bytes => { if ((stderrBytes += Buffer.byteLength(bytes)) > STDERR_LIMIT) fault(); });
    signal?.addEventListener("abort", abort, { once: true });
    if (signal?.aborted) abort();
    child.once("close", (code, exitSignal) => {
      closed = true;
      void finish(code, exitSignal).catch(reportUnknown);
    });

    async function finish(code, exitSignal) {
      signal?.removeEventListener("abort", abort);
      clearTimeout(stopTimer);
      if (!requestedStop && (buffer + decoder.end()).trim()) fault();
      await Promise.all(updates);
      await stopOperation;
      const noProcess = !spawned && !child.pid;
      let outcome = "unknown";
      try { outcome = classifyGuardReceipt(await dependencies.readReceipt(run), code, exitSignal); }
      finally { await input.release(noProcess || outcome !== "unknown"); }
      clearTimeout(resultTimer);
      clearTimeout(abortLimit);
      if (noProcess) return settleError(failure("CLAUDE_GUARD_SPAWN_FAILED", "The verified Guard process could not be started.", "startup"));
      if (outcome === "unknown") return reportUnknown();
      if (requestedStop?.code === "CLAUDE_GUARD_SCOPE_REVOKED" && !wrote) return settleError(requestedStop);
      if ((outcome === "capacity" || outcome === "not_sent") && !initialized && !accepted && output === null) {
        const code = outcome === "capacity" ? "CLAUDE_GUARD_CAPACITY_HELD" : "CLAUDE_GUARD_NOT_STARTED";
        const message = outcome === "capacity" ? "Guard held the launch while capacity was limited. The task was not delivered." : "Guard confirmed Claude did not start. The task was not delivered.";
        return settleError(failure(code, message, "startup"));
      }
      if (requestedStop) return settleError(requestedStop);
      if (failed) return settleError(failed);
      if (outcome !== "completed" || output === null || !accepted) {
        return settleError(problem("CLAUDE_GUARD_RESULT_UNVERIFIED", "Guard ended without a verified task result. Do not resend.", "receipt"));
      }
      await dependencies.confirmInputs(input.verified);
      if (!settled && dependencies.now() >= deadline) reportUnknown();
      if (!settled) {
        settled = true;
        resolve({ text: output, requestId, guardPid: child.pid, guardVerified: true, deliveryState: "sent", sessionId });
      }
    }
  });
}

const dependencies = {
  direct, resolveVerified, takeOwnership, createRun, stopRun, readReceipt, clearRun, relayArguments, spawn,
  async confirmInputs(verified) {
    await confirmFile(verified.identity.console, verified.console);
    await confirmFile(CLAUDE, verified.cli);
  },
  now: () => performance.now(),
};

// Production exports below close over the verified dependencies. Tool callers
// cannot select an executable, supply child arguments, or replace the launcher.
export function createGuardedClaudeAdapter(io) {
  const used = new Set();
  async function run({ cwd, task, requestId, sessionId = randomUUID(), timeoutMs = MAX_TIME, signal, relayMcp, onEvent, beforeDispatch }, background) {
    if (!UUID.test(requestId ?? "") || !UUID.test(sessionId ?? "") || !Number.isSafeInteger(timeoutMs) ||
        timeoutMs <= STOP_GRACE || timeoutMs > MAX_TIME || typeof task !== "string" || !task.trim() || task.includes("\0") ||
        (!background && task.length > 12_000) || Buffer.byteLength(task) > 256 * 1024 ||
        beforeDispatch !== undefined && typeof beforeDispatch !== "function" || onEvent !== undefined && typeof onEvent !== "function") {
      throw failure("CLAUDE_GUARD_INVALID_REQUEST", "Provide verified project text, a request UUID, and a supported time limit.");
    }
    const deadline = io.now() + timeoutMs;
    const timeLeft = () => deadline - STOP_GRACE - io.now();
    if (signal?.aborted) throw failure("CLAUDE_GUARD_CANCELLED", "The guarded request was cancelled before launch.");
    if (!CLAUDE || !PIN_CLAUDE) throw failure("CLAUDE_GUARD_CLI_NOT_CONFIGURED", "The protected CLI is not configured.");
    claudeFolder(cwd);
    cwd = await io.direct(cwd, "directory");
    claudeFolder(cwd);
    const relay = background ? await io.relayArguments(relayMcp, requestId) : null;
    const ref = requestId.toLowerCase();
    if (used.has(ref)) throw failure("CLAUDE_GUARD_REQUEST_REPLAY", "This protected request ID was already dispatched. Inspect its original result.");
    if (used.size >= 4096) throw failure("CLAUDE_GUARD_REQUEST_CAP", "This worker has reached its protected request limit. No task was sent.");
    const runName = `studio-claude-guard-${randomBytes(16).toString("hex")}`;
    const runDir = WIN.join(TEMP, runName);
    const releaseOwner = await io.takeOwnership(runName);
    let created = false, monitoring = false;
    const release = async safe => {
      try { if (created && safe) await io.clearRun(runDir); }
      finally { await releaseOwner(safe); }
    };
    try {
      const verified = await io.resolveVerified({ timeLeft, signal });
      await io.createRun(runDir);
      created = true;
      await io.confirmInputs(verified);
      await checkDispatch(beforeDispatch, cwd, requestId, timeLeft);
      if (used.has(ref)) throw failure("CLAUDE_GUARD_REQUEST_REPLAY", "This protected request ID was already dispatched. Inspect its original result.");
      if (signal?.aborted || timeLeft() <= 0) throw failure("CLAUDE_GUARD_CANCELLED", "The guarded request ran out of time or was cancelled before launch.");
      const prompt = background ? task : `Answer this authorized text-only request using only the supplied text. Do not run tools, change files, or contact anyone.\n\n${task}`;
      const frame = `${JSON.stringify({ type: "user", uuid: requestId, session_id: sessionId,
        message: { role: "user", content: prompt }, parent_tool_use_id: null, client_composed: true, priority: "later" })}\n`;
      claudeFolder(cwd);
      const child = io.spawn(verified.identity.console, command(cwd, sessionId, relay), {
        cwd, env: { ...verified.env, ...relay?.env, CLAUDE_GUARD_ASSISTANT: "1", CLAUDE_GUARD_STUDIO_RUN_DIR: runDir },
        windowsHide: true, shell: false, stdio: ["pipe", "pipe", "pipe"],
      });
      used.add(ref);
      monitoring = true;
      return await supervise(child, { cwd, run: runDir, requestId, sessionId, deadline, signal, onEvent, beforeDispatch, frame, verified, release }, io);
    } catch (error) {
      if (typeof error?.deliveryState === "string") throw error;
      throw failure("CLAUDE_GUARD_WORKER_UNAVAILABLE", "The protected Claude worker could not verify the request. Do not resend uncertain work.",
        monitoring ? "execution" : "preflight", monitoring ? "unknown" : "not_sent");
    } finally {
      if (!monitoring) await release(true).catch(() => {});
    }
  }

  return {
    async inspect() {
      const status = { agent: "claude", available: false, authenticated: null, ready: false, protected: true };
      try {
        const { identity } = await io.resolveVerified();
        return { ...status, available: true, ready: true, guardVersion: identity.version, code: "CLAUDE_GUARD_AUTH_UNVERIFIED" };
      } catch (error) {
        return { ...status, code: error?.deliveryState ? error.code : "CLAUDE_GUARD_IDENTITY_UNVERIFIED",
          reason: error?.deliveryState ? error.message : "The protected worker binding could not be verified." };
      }
    },
    async text({ cwd, task, requestId, timeoutMs, signal, beforeDispatch }) {
      const { sessionId: _sessionId, ...result } = await run({ cwd, task, requestId, timeoutMs, signal, beforeDispatch }, false);
      return result;
    },
    async background({ cwd, prompt, requestId, sessionId, timeoutMs, signal, relayMcp, onEvent, beforeDispatch }) {
      const result = await run({ cwd, task: prompt, requestId, sessionId, timeoutMs, signal, relayMcp, onEvent, beforeDispatch }, true);
      return { ...result, output: result.text, sent: true };
    },
  };
}

const adapter = createGuardedClaudeAdapter(dependencies);

function requireWindows() {
  if (process.platform !== "win32") throw failure("CLAUDE_GUARD_PLATFORM_UNSUPPORTED", "The managed Guard worker is available on Windows only.");
}

export async function runGuardedClaudeText(options) {
  requireWindows();
  return adapter.text(options);
}

export async function inspectGuardedClaudeWorker() {
  requireWindows();
  return adapter.inspect();
}

export async function runGuardedBackgroundClaudeWorker(options) {
  requireWindows();
  return adapter.background(options);
}
