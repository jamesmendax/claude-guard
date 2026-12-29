import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { ensureBridgeDirectory } from "./antigravity-ipc.mjs";
import { bridgeDiagnostic } from "./recipient-preflight.mjs";

import { desktopRoute } from "./desktop-route-policy.mjs";

// A message has two independent endpoints. Folder permission does not make
// a receiver the owner of the request or authorize reading its history.
export function messageRoute(source, target, policy) {
  const route = desktopRoute(source, target);
  try {
    // The project policy grants file/worker access. Desktop messages honor
    // its deny list independently and never change the worker grant list.
    if (policy && policy.mode !== "project-policy") {
      policy.assert(route.sender, "Desktop sender");
      policy.assert(route.receiver, "Desktop recipient");
    }
  } catch (error) {
    throw Object.assign(new Error("Desktop route does not meet the configured scope", { cause: error }),
      { code: "ANTIGRAVITY_PROJECT_SCOPE_INVALID", phase: "scope", deliveryState: "not_sent" });
  }
  return route;
}

export function checkMessageRoute(record, current, policy) {
  const route = messageRoute(current.cwd, record.cwd, policy);
  const saved = record.sender?.desktopRoute;
  if (saved ? (saved.routeKey !== route.routeKey || saved.conversationId !== record.conversationId ||
      saved.receiver !== route.receiver || saved.sender !== route.sender ||
      (record.nativeObservation && saved.projectId !== record.nativeObservation.projectId))
      : path.relative(route.sender, route.receiver)) {
    throw Object.assign(new Error("The original Desktop route changed"),
      { code: "ANTIGRAVITY_RECEIPT_OWNER_MISMATCH", phase: "scope", deliveryState: "not_sent" });
  }
  return route;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const pin = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const fingerprint = values => crypto.createHash("sha256").update(JSON.stringify(values)).digest("hex");
const nativeTask = value => typeof value === "string" && value.startsWith("local_") && UUID.test(value.slice(6));

function projectBinding(cwd) {
  if (typeof cwd !== "string" || !path.isAbsolute(cwd)) throw new Error("Missing Claude project directory");
  const canonical = fs.realpathSync.native(cwd);
  const stat = fs.lstatSync(canonical, { bigint: true });
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.ino <= 0n) throw new Error("Claude project identity is unavailable");
  return { cwd: canonical, projectIdentity: fingerprint([stat.dev, stat.ino, stat.birthtimeNs].map(String)) };
}

// Only a verified Guard session may carry a CLI origin. Desktop receipts
// predate the surface field and retain their original serialized shape.
function validClaudeOrigin(surface, taskId, sessionId) {
  if (typeof sessionId !== "string" || !UUID.test(sessionId)) return false;
  if (surface === "cli") return taskId === "cli_" + sessionId;
  return (surface === undefined || surface === "desktop") && nativeTask(taskId);
}

export function claudeReceiptSender(context) {
  if (context?.status !== "verified" || !validClaudeOrigin(context.surface, context.taskId, context.sessionId)
      || !pin(context.accountFingerprint) || !Number.isSafeInteger(context.pid)
      || context.pid <= 0 || typeof context.processStart !== "string" || !context.processStart.trim()) {
    throw new Error("The original Claude sender cannot be identified");
  }
  return Object.freeze({ provider: "claude", id: context.sessionId, ...projectBinding(context.cwd),
    accountFingerprint: context.accountFingerprint, taskId: context.taskId,
    ...(context.surface === "cli" ? { surface: "cli" } : {}),
    processIdentity: fingerprint([context.pid, context.processStart]) });
}

function boundClaude(sender) {
  return sender?.provider === "claude" && validClaudeOrigin(sender.surface, sender.taskId, sender.id)
    && pin(sender.accountFingerprint) && pin(sender.projectIdentity)
    && pin(sender.processIdentity) && typeof sender.cwd === "string" && path.isAbsolute(sender.cwd);
}

export function sameLiveSender(left, right) {
  if (!left || !right || left.provider !== right.provider || left.id !== right.id
      || left.accountFingerprint !== right.accountFingerprint) return false;
  return left.provider !== "claude" || (boundClaude(left) && boundClaude(right)
    && left.taskId === right.taskId && left.processIdentity === right.processIdentity
    && left.projectIdentity === right.projectIdentity && !path.relative(left.cwd, right.cwd));
}

// A Desktop destination permits a read-only check after the sender resumes.
// Its owner is the original native task or, for a CLI origin, the exact
// guarded session. Neither kind can claim a receipt from the other.
export function ownsClaudeDesktopReceipt(record, current) {
  const original = record?.sender;
  if (record?.surface !== "desktop" || !boundClaude(original) || !boundClaude(current)
      || original.accountFingerprint !== current.accountFingerprint || original.taskId !== current.taskId
      || original.projectIdentity !== current.projectIdentity || typeof record.cwd !== "string"
      || !path.isAbsolute(record.cwd) || path.relative(original.cwd, current.cwd)) return false;
  try {
    checkMessageRoute(record, current);
    const now = projectBinding(current.cwd);
    return now.projectIdentity === original.projectIdentity && !path.relative(now.cwd, current.cwd);
  } catch { return false; }
}

function deliveryStatus(result) {
  if (["accepted", "delivered", "sent_unconfirmed", "held", "refused", "reply_received"].includes(result?.status)) return result.status;
  if (result?.status === "SUCCESS") return "completed";
  if (result?.deliveryState === "unknown" || ["unknown", "interrupted", "reply_timeout", "pending"].includes(result?.status)) return "unknown";
  return result?.status || result?.deliveryState === "not_sent" ? "failed" : "unknown";
}

export function antigravityDeliveryError(record) {
  if (!record || !UUID.test(record.requestId) || !["failed", "unknown"].includes(record.status)) return null;
  return Object.assign(new Error(record.reason ?? "The original Antigravity delivery did not complete successfully"), {
    code: record.diagnostic?.code ?? (record.status === "unknown" ? "ANTIGRAVITY_DELIVERY_UNKNOWN" : "ANTIGRAVITY_DELIVERY_FAILED"),
    deliveryState: record.diagnostic?.deliveryState ?? "unknown",
    diagnostic: record.diagnostic,
  });
}

export class AntigravityDeliveries {
  constructor(directory) {
    this.directory = ensureBridgeDirectory(directory);
    this.active = new Set();
    this.whenSaved=[];
  }

  async drain() {
    if(this.active.size) await new Promise(done=>this.whenSaved.push(done));
    if(this.unsaved)throw new Error("Delivery receipt did not finish writing.");
  }

  file(requestId) {
    if (!UUID.test(requestId)) throw new Error("requestId must be a UUID");
    return path.join(this.directory, `${requestId}.json`);
  }

  read(requestId) {
    const file = this.file(requestId);
    let descriptor;
    try { descriptor = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0)); }
    catch (error) { if (error.code === "ENOENT") return null; throw error; }
    let record;
    try {
      const stat = fs.lstatSync(file, { bigint: true });
      if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n || stat.size > 4n * 1024n * 1024n) throw new Error("Invalid delivery record");
      const opened = fs.fstatSync(descriptor, { bigint: true });
      if (!opened.isFile() || opened.nlink !== 1n || opened.dev !== stat.dev || opened.ino !== stat.ino || opened.size !== stat.size || opened.mtimeNs !== stat.mtimeNs) throw new Error("Delivery record changed before reading");
      const buffer = Buffer.alloc(Number(opened.size) + 1);
      let bytes = 0;
      while (bytes < buffer.length) {
        const count = fs.readSync(descriptor, buffer, bytes, buffer.length - bytes, bytes);
        if (!count) break;
        bytes += count;
      }
      const after = fs.fstatSync(descriptor, { bigint: true });
      if (bytes !== Number(opened.size) || after.size !== opened.size || after.mtimeNs !== opened.mtimeNs || after.ctimeNs !== opened.ctimeNs) throw new Error("Delivery record changed while reading");
      record = JSON.parse(buffer.subarray(0, bytes).toString("utf8"));
    } finally { fs.closeSync(descriptor); }
    if (record.requestId !== requestId) throw new Error("Delivery identity mismatch");
    if (record.status === "pending" && !this.active.has(requestId)) {
      const error = Object.assign(new Error("This process cannot observe the original worker. Inspect the original delivery receipt; do not resend or open a chat to load the relay."), { code: "ANTIGRAVITY_WORKER_UNAVAILABLE", phase: "receipt", deliveryState: "unknown" });
      const diagnostic = bridgeDiagnostic(error, { component: "antigravity-deliveries", operation: record.operation ?? "send", requestId, conversationId: record.conversationId });
      return { ...record, status: "unknown", reason: diagnostic.reason, diagnostic };
    }
    return record;
  }

  identify(requestId, conversationId) {
    if (!UUID.test(conversationId) || !this.active.has(requestId)) throw new Error("Cannot bind inactive delivery");
    const record = this.read(requestId);
    record.conversationId = conversationId;
    this.write(record);
  }

  captureObservation(requestId, observation) {
    if (!this.active.has(requestId)) throw new Error("Cannot prepare inactive delivery observation");
    if (observation?.version !== 1 || !["ready", "unavailable"].includes(observation.status)
        || !/^[a-f0-9]{64}$/.test(observation.promptSha256 ?? "") || typeof observation.projectId !== "string"
        || observation.status === "ready" && (!UUID.test(observation.trajectoryId ?? "") || !Number.isSafeInteger(observation.beforeStepIndex) || observation.beforeStepIndex < -1)) throw new Error("Invalid native observation boundary");
    const record = this.read(requestId);
    record.nativeObservation = { version: 1, status: observation.status, promptSha256: observation.promptSha256, projectId: observation.projectId,
      ...(observation.status === "ready" ? { trajectoryId: observation.trajectoryId, beforeStepIndex: observation.beforeStepIndex } : { code: "ANTIGRAVITY_TRANSCRIPT_UNAVAILABLE" }) };
    this.write(record);
  }

  captureCodexObservation(requestId, binding) {
    if (!this.active.has(requestId)) throw new Error("Cannot prepare an inactive linked delivery");
    const record = this.read(requestId);
    if (record.status !== "pending" || record.surface !== "codex" || !record.sender?.link || record.codexObservation ||
        binding?.threadId !== record.conversationId || binding.expectedCwd !== record.cwd ||
        binding.watermark?.status !== "available" || !UUID.test(binding.executorThreadId) ||
        typeof binding.prompt !== "string" || !binding.prompt.trim()) throw new Error("Invalid paired reply boundary");
    record.codexObservation = binding;
    this.write(record);
  }

  async refresh(requestId, observe) {
    const record = this.read(requestId);
    if (!record || this.active.has(requestId)) return record;
    const refreshed = await observe(record);
    if (!refreshed || refreshed.requestId !== record.requestId || refreshed.digest !== record.digest || refreshed.cwd !== record.cwd
        || refreshed.conversationId !== record.conversationId || refreshed.surface !== record.surface || JSON.stringify(refreshed.sender) !== JSON.stringify(record.sender)) throw new Error("Observation changed the delivery identity");
    const current = this.read(requestId);
    if (this.active.has(requestId) || JSON.stringify(current) !== JSON.stringify(record)) return current;
    if (refreshed.status === "reply_received") this.write(refreshed);
    return refreshed;
  }

  write(record) {
    const temporary = `${this.file(record.requestId)}.${process.pid}.tmp`;
    fs.writeFileSync(temporary, JSON.stringify(record), { flag: "wx", mode: 0o600 });
    fs.renameSync(temporary, this.file(record.requestId));
  }

  async dispatch(request, operation, diagnosticOptions = {}) {
    const { requestId, ...identity } = request;
    const digest = crypto.createHash("sha256").update(JSON.stringify(identity)).digest("hex");
    const existing = this.read(requestId);
    if (existing) {
      if (existing.digest !== digest) throw Object.assign(new Error("requestId was already used for a different delivery; inspect the original receipt before further action"), { code: "ANTIGRAVITY_REQUEST_ID_CONFLICT", phase: "validation", deliveryState: "not_sent" });
      return existing;
    }
    const record = { requestId, digest, status: "pending", operation: diagnosticOptions.operation ?? "send", cwd: request.cwd, sender: request.sender, conversationId: request.conversationId ?? null, surface: request.surface, createdAt: new Date().toISOString() };
    const diagnose = (error) => bridgeDiagnostic(error, { component: "antigravity-deliveries", operation: record.operation, ...diagnosticOptions, requestId, conversationId: record.conversationId, msgId: error.msgId });
    try { fs.writeFileSync(this.file(requestId), JSON.stringify(record), { flag: "wx", mode: 0o600 }); }
    catch (error) {
      if (error.code !== "EEXIST") {
        error.deliveryState = "not_sent";
        error.phase = "receipt";
        throw error;
      }
      throw Object.assign(new Error("Delivery is owned by another process. Inspect requestId; do not resend."), { code: "ANTIGRAVITY_DELIVERY_IN_PROGRESS", phase: "receipt", deliveryState: "unknown" });
    }
    this.active.add(requestId);
    void Promise.resolve().then(operation).then((result) => {
      record.status = deliveryStatus(result);
      record.result = ["accepted", "delivered", "sent_unconfirmed", "unknown"].includes(record.status)
        ? { ...result, completed: false } : result;
      record.conversationId = result?.conversationId ?? result?.conversation_id ?? record.conversationId;
      if (record.status === "unknown") {
        record.diagnostic = diagnose(Object.assign(new Error("The native outcome is unknown. Inspect the original receipt without resending."),
          { code: "ANTIGRAVITY_DELIVERY_UNKNOWN", deliveryState: "unknown" }));
        record.reason = record.diagnostic.reason;
      } else if (record.status === "failed") {
        record.diagnostic = diagnose(Object.assign(new Error(typeof result.error === "string" ? result.error : "The native Antigravity delivery failed"), { code: result.status, deliveryState: result.deliveryState, sent: result.sent }));
        record.reason = record.diagnostic.reason;
      }
    }, (error) => {
      record.diagnostic = diagnose(error);
      record.status = record.diagnostic.deliveryState === "not_sent" ? "failed" : "unknown";
      record.reason = record.diagnostic.reason;
      if (typeof error.msgId === "string" && UUID.test(error.msgId)) record.result = { msgId: error.msgId, completed: false };
      if (error.accountContext) record.result = { ...record.result, accountContext: error.accountContext };
    }).finally(() => {
      record.finishedAt = new Date().toISOString();
      try {
        const previous = this.read(requestId);
        record.conversationId ??= previous?.conversationId;
        record.nativeObservation ??= previous?.nativeObservation;
        if (previous?.codexObservation) record.codexObservation = previous.codexObservation;
        this.write(record);
      } catch (error) { this.unsaved=true; process.stderr.write(`Could not persist Antigravity delivery outcome: ${error.code ?? "WRITE_FAILED"}\n`); }
      this.active.delete(requestId);
      if (!this.active.size) for(const done of this.whenSaved.splice(0)) done();
    });
    return record;
  }
}
