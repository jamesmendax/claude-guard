import { binding as bridgeSettings } from "./public-binding.mjs";
import { checkLink, claudeEndpoint, claudeVisible } from "./agent-projects.mjs";
import { portLease } from "./guard-service.mjs";
import fs from "node:fs";
import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { messageRoute } from "./antigravity-deliveries.mjs";
import { boundAgentSender } from "./delivery-evidence.mjs";
import path from "node:path";
import { NativeDesktopRelay, desktopTaskSocketPath, accountRelaySocketPath } from "./native-relay.mjs";
import { readBridgeAccounts, requireBridgeAccounts, assertAccountIdentity } from "./bridge-account-context.mjs";
import { PeerEndpoint, listClaudeSessions, assertClaudeSessionProcess } from "./peer-protocol.mjs";
import { readClaudeDesktopContext, readClaudeDesktopTasks } from "./claude-desktop-context.mjs";
import { readClaudeInboundPolicy } from "./claude-inbound-policy.mjs";
import { assertRecipientClass } from "./recipient-preflight.mjs";
import { recoverClaudeDesktopSession, sameClaudeDesktopRecipient } from "./claude-session-router.mjs";
import { createHardenedRootPolicy } from "./hardened-root-policy.mjs";
import { protectCurrentUserPipe } from "./windows-pipe-acl.mjs";
import { cloneReloadState } from "./reload-control.mjs";
import { assertNativeCodex, demand, requireCurrentPair, linksFor } from "./desktop-conversation-links.mjs";
import { captureActiveCodexWatermark, resolveCodexNativeDispatchResponse } from "./codex-native-response.mjs";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function blocked(message) {
  return Object.assign(new Error(message), { deliveryState: "not_sent" });
}

function captureDirectory(value) {
  if (typeof value !== "string" || !path.isAbsolute(value)) throw blocked("An absolute existing project directory is required");
  const canonical = fs.realpathSync.native(value);
  const stat = fs.statSync(canonical, { bigint: true });
  if (!stat.isDirectory()) throw blocked("The project path must be a directory");
  return { path: canonical, identity: `${stat.dev}:${stat.ino}:${stat.birthtimeNs}` };
}

function sameDirectory(left, right) {
  return path.relative(left, right) === "";
}

function senderIdentity(sender, legacy = false) {
  if (sender?.provider !== "antigravity" || !UUID.test(sender.id ?? "") || sender.conversationId !== sender.id
      || !["bypass", "prompting"].includes(sender.mode) || typeof sender.permissionFingerprint !== "string" || !sender.permissionFingerprint) {
    throw blocked("Verified Antigravity conversation identity and permission evidence are required");
  }
  const common = { provider: sender.provider, id: sender.id, conversationId: sender.conversationId, cwd: sender.cwd, mode: sender.mode, permissionFingerprint: sender.permissionFingerprint };
  if (legacy && sender.directoryKey === undefined && sender.projectId === undefined) return Object.freeze(common);
  const bound = { ...common, projectId: sender.projectId, surface: sender.surface, directoryKey: sender.directoryKey };
  if (sender.desktopRoute) bound.desktopRoute = sender.desktopRoute;
  if (!boundAgentSender(bound, bound.desktopRoute?.receiver ?? sender.cwd, sender.mode)) throw blocked("Invalid native Antigravity project or permissions");
  return Object.freeze(bound);
}

export function bindAntigravitySender(sender) {
  if (sender?.status !== "verified") throw blocked("Antigravity caller must be verified");
  const cwd = captureDirectory(sender.cwd);
  return senderIdentity({ ...sender, cwd: cwd.path, directoryKey: createHash("sha256").update(cwd.identity).digest("hex") });
}

function sameOwner(prior, current) {
  if (prior.directoryKey !== undefined) return isDeepStrictEqual(prior, current);
  // Older version receipts can be inspected in their original sending
  // conversation only. They convey no authority to rebind an old target.
  return prior.provider === current.provider && prior.id === current.id &&
    prior.mode === current.mode && prior.permissionFingerprint === current.permissionFingerprint &&
    sameDirectory(prior.cwd, current.cwd);
}

function recipientPolicy(recipient) {
  return { permissionMode: recipient.desktop.permissionMode ?? null,
    permissionClass: recipient.desktop.permissionClass ?? null, inboundPolicy: recipient.inbound?.value ?? null };
}

export function createAntigravityOutboundTargets(options = {}) {
  const env = options.env ?? process.env;
  const relay = options.relay ?? new NativeDesktopRelay({ env, socketPath: desktopTaskSocketPath(env), accountSocketPath: accountRelaySocketPath(env) });
  const readAccounts = options.readAccounts ?? readBridgeAccounts;
  const assertAccounts = options.assertAccounts ?? ((identity) => assertAccountIdentity(identity, readAccounts()));
  const listSessions = options.listSessions ?? listClaudeSessions;
  const listTasks = options.listTasks ?? ((account) => readClaudeDesktopTasks({ account }));
  const readContext = options.readContext ?? ((session, account) => readClaudeDesktopContext(session, { account }));
  const readInbound = options.readInbound ?? readClaudeInboundPolicy;
  const assertProcess = options.assertProcess ?? assertClaudeSessionProcess;
  const roots = options.roots ?? createHardenedRootPolicy(env);
  const peerFactory = options.peerFactory ?? ((settings) => new PeerEndpoint(settings));
  const receipts = new Map();
  let peer;
  let peerCwd;
  let paused = false;
  let closed = false;

  function operation(sender, beforeSend, required = false) {
    if (closed || paused) throw blocked("Antigravity outbound targets are closed or quiesced");
    if (required && typeof beforeSend !== "function") throw blocked("A live Antigravity sender revalidation callback is required");
    const identity = bindAntigravitySender(sender);
    const cwd = captureDirectory(identity.cwd);
    const origin = messageRoute(cwd.path, cwd.path, roots);
    const root = roots.mode === "project-policy" ? null : roots.capture(cwd.path, "Antigravity sender project");
    const accounts = readAccounts();
    const accountContext = requireBridgeAccounts(accounts);
    const check = async () => {
      if (closed || paused) throw blocked("Antigravity outbound targets are closed or quiesced");
      assertAccounts(accountContext);
      if (root) roots.recheck(root, "Antigravity sender project");
      if (origin.routeKey !== messageRoute(identity.cwd, identity.cwd, roots).routeKey) throw blocked("Sender project changed");
      const current = captureDirectory(identity.cwd);
      if (!sameDirectory(current.path, cwd.path) || current.identity !== cwd.identity) throw blocked("Antigravity sender project changed before delivery");
      const refreshed = await beforeSend?.();
      if (refreshed?.provider && !isDeepStrictEqual(bindAntigravitySender(refreshed), identity)) throw blocked("Antigravity sender identity or permissions changed before delivery");
      if (root) roots.recheck(root, "Antigravity sender project");
      if (origin.routeKey !== messageRoute(identity.cwd, identity.cwd, roots).routeKey) throw blocked("Sender project changed");
      if (!isDeepStrictEqual(bindAntigravitySender(sender), identity)) throw blocked("Antigravity sender project changed during verification");
      assertAccounts(accountContext);
    };
    return { identity, cwd: cwd.path, accounts, accountContext, check };
  }

  function destination(source, target, expected) {
    const route = messageRoute(source.cwd, target, roots);
    if (expected && !isDeepStrictEqual(route, expected)) throw blocked("Desktop route changed after selection");
    if (!path.relative(route.sender, route.receiver)) return source;
    const identity = Object.freeze({ ...source.identity, desktopRoute: route });
    return { ...source, cwd: route.receiver, identity, check: async () => {
      await source.check();
      if (!isDeepStrictEqual(messageRoute(source.cwd, target, roots), route)) throw blocked("Destination project changed");
    } };
  }

  async function request(context, name, args, beforeSend = context.check) {
    const response = await relay.requestDesktop(name, args, { accountContext: context.accountContext, beforeSend });
    try { await context.check(); }
    catch (error) { if (name === "send_message_to_thread") error.deliveryState = "unknown"; throw error; }
    return response.result;
  }

  async function createCodex({cwd,prompt,requestId,name,sender,beforeSend}) {
    const source=operation(sender,beforeSend,true);
    const selected=destination(source,cwd);
    await selected.check();
    const target=await projects(selected);
    const [{DesktopTaskDelivery},{DesktopTaskReceipts},{BridgeSecurityPolicy}]=await Promise.all([
      import("./thread-delivery.mjs"),import("./desktop-task-receipts.mjs"),import("./security-policy.mjs")
    ]);
    const token=createHash("sha256").update(JSON.stringify(["antigravity",source.identity.id,source.accountContext,requestId.toLowerCase()])).digest("hex");
    const requestKey=token.slice(0,8)+"-"+token.slice(8,12)+"-4"+token.slice(13,16)+"-8"+token.slice(17,20)+"-"+token.slice(20,32);
    const security=options.creationSecurity??new BridgeSecurityPolicy(env);
    const receipts=options.creationReceipts??new DesktopTaskReceipts({
      directory:path.join(bridgeSettings.codexHome,"bridge-task-receipts")
    });
    const tasks=new DesktopTaskDelivery({security,relay,receipts,accountContext:()=>selected.accountContext,
      beforeRequest:async({operation,args,phase})=>{
        await selected.check();
        if(operation==="create_thread"&&
          (args?.target?.projectId!==target.projectId ||
           (phase==="write" && (await projects(selected)).projectId!==target.projectId)))
          throw blocked("Codex destination changed before creation");
      }});
    const result=await tasks.create({cwd:selected.cwd,prompt:"[From Antigravity Desktop | "+source.identity.id+"]\n"+prompt,
      name,requestId:requestKey});
    await selected.check();
    if(result.promptChanged||result.projectId!==target.projectId||!result.threadId)
      throw blocked("Check the original creation receipt before retrying this request");
    return {...result,requestId,target:"codex",conversationId:result.threadId,completed:false};
  }

  async function projects(context, allowMissing = false) {
    const result = await request(context, "list_projects", {});
    if (!Array.isArray(result?.projects)) throw blocked("Native Codex saved projects are unavailable");
    const matches = result.projects.filter((project) => {
      try { return project.projectKind === "local" && project.hostId === "local" && typeof project.projectId === "string" && project.projectId && sameDirectory(captureDirectory(project.path).path, context.cwd); }
      catch { return false; }
    });
    if (allowMissing && !matches.length) return null;
    if (matches.length !== 1 || result.projects.filter((project) => project.projectId === matches[0].projectId).length !== 1) throw blocked("Sender project must match exactly one saved local Codex project");
    return matches[0];
  }

  function threadRecord(thread, threadId, project, context, requireProjectId = true) {
    if (thread?.id !== threadId || thread.kind !== "codex" || thread.hostId !== "local"
        || (requireProjectId || thread.projectId !== undefined) && thread.projectId !== project.projectId
        || !sameDirectory(captureDirectory(thread.cwd).path, context.cwd)) throw blocked("Exact Codex task does not belong to the current account's matching saved project");
    return { threadId, projectId: project.projectId, cwd: context.cwd, title: thread.title ?? null, status: thread.status ?? null, hostId: "local", target: "codex" };
  }

  async function codexRecipient(context, threadId) {
    if (!UUID.test(threadId ?? "")) throw blocked("An exact existing Codex task UUID is required");
    const project = await projects(context);
    const inventory = await request(context, "list_threads", { limit: 50 });
    if (!Array.isArray(inventory?.threads) || !Array.isArray(inventory?.pinnedThreads ?? [])) throw blocked("Native Codex task inventory is unavailable");
    const matches = [...(inventory.pinnedThreads ?? []), ...inventory.threads].filter((thread) => thread?.id === threadId);
    if (!matches.length) throw blocked("Exact Codex task must be an existing recent or pinned task");
    for (const thread of matches) threadRecord(thread, threadId, project, context);
    const result = await request(context, "read_thread", { threadId, hostId: "local", turnLimit: 1, includeOutputs: false, maxOutputCharsPerItem: 1 });
    return threadRecord(result?.thread, threadId, project, context, false);
  }

  function claudeRecipient(context, sessionId, taskId, inventory = listSessions()) {
    if (typeof sessionId !== "string" || !sessionId || typeof taskId !== "string" || !taskId) throw blocked("Exact Claude sessionId and native taskId are required");
    const candidates = inventory.filter((session) => session.sessionId === sessionId);
    if (candidates.length !== 1) throw blocked("Exact Claude session is missing or ambiguous");
    const session = candidates[0];
    if(portLease())checkLink("antigravity","claude",context.identity,context.cwd,session);
    if (!session.alive || session.entrypoint !== "claude-desktop" || !session.socket || !sameDirectory(captureDirectory(session.cwd).path, context.cwd)) throw blocked("Claude destination must be a live Desktop Code session in the sender project");
    assertProcess(session);
    const desktop = readContext(session, context.accounts.claude);
    if (desktop?.status !== "matched" || desktop.taskId !== taskId || desktop.accountFingerprint !== context.accountContext.claude
        || !sameDirectory(captureDirectory(desktop.cwd).path, context.cwd)) throw blocked("Claude native task identity or current account does not match");
    return { ...session, desktop, inbound: readInbound(session.cwd) };
  }

  function savedClaudeTask(context, tasks, sessionId, taskId) {
    if (!Array.isArray(tasks) || tasks.length > 8192) throw blocked("Saved Claude Desktop tasks cannot be verified");
    const matches = tasks.filter((task) => task.taskId === taskId);
    const task = matches[0];
    if(portLease())checkLink("antigravity","claude",context.identity,context.cwd,task);
    if (matches.length !== 1 || typeof taskId !== "string" || !taskId.startsWith("local_") || !UUID.test(taskId.slice(6)) || task.fileTaskId !== taskId || task.isArchived !== false
        || !UUID.test(sessionId ?? "") || task.cliSessionId !== sessionId || !sameDirectory(captureDirectory(task.cwd).path, context.cwd)
        || typeof task.title !== "string" || !task.title.trim() || task.title.length > 1024 || /[\u0000-\u001f\u007f]/u.test(task.title)) throw blocked("Exact saved Claude Desktop task and session identity cannot be verified");
    return { target: "claude", sessionId, taskId, cwd: context.cwd, title: task.title, status: "dormant", recoverable: false, code: "CLAUDE_SESSION_NOT_READY" };
  }

  function checkReturn(context, sessionId, taskId, current) {
    if (sessionId === current.sessionId) return;
    const route = peer?.resolveReturnRoute?.({ target: sessionId, expectedTaskId: taskId, expectedCwd: context.cwd,
      agentSender: context.identity, accounts: context.accountContext, successor: current });
    if (!route?.returning || route.expectedTaskId !== taskId || route.target !== "auto") {
      throw blocked("The old Claude session has no verified return route for this conversation. List the exact native tasks again.");
    }
  }

  async function recoverClaudeRecipient(context, sessionId, taskId, inspectOnly = false) {
    if (!UUID.test(sessionId ?? "")) throw blocked("An exact native Claude session UUID is required");
    if (listSessions().some((session) => session.sessionId === sessionId && session.alive)) return claudeRecipient(context, sessionId, taskId);
    const tasks = await listTasks(context.accounts.claude);
    const savedId = Array.isArray(tasks) && tasks.length <= 8192 ? tasks.find(task => task.taskId === taskId)?.cliSessionId : null;
    const saved = savedClaudeTask(context, tasks, savedId, taskId);
    await context.check();
    if (inspectOnly && sessionId === savedId && !listSessions().some(session => session.alive && session.sessionId === savedId)) return saved;
    const resolved = await recoverClaudeDesktopSession({
      target: "auto", expectedCwd: context.cwd, expectedTaskId: taskId, sessions: listSessions(), account: context.accounts.claude, readContext,
    }, {
      listTasks: () => listTasks(context.accounts.claude), listSessions, beforeInspect: context.check,
    });
    await context.check();
    if (resolved.session.sessionId !== savedId) throw blocked("The saved Claude task changed while resolving the endpoint");
    const current = claudeRecipient(context, resolved.session.sessionId, taskId);
    if (!sameClaudeDesktopRecipient(resolved.session, current)) throw blocked("The Claude task changed during verification");
    checkReturn(context, sessionId, taskId, current);
    return current;
  }

  async function list({ target, sender, beforeSend, includeLinked = false, desktopProjects = false } = {}) {
    const context = operation(sender, beforeSend);
    await context.check();
    if (target === "codex") {
      if (desktopProjects) {
        const { projects: saved } = await request(context, "list_projects", {});
        const inventory = await request(context, "list_threads", { limit: 50 });
        if (!Array.isArray(saved) || !Array.isArray(inventory?.threads) || !Array.isArray(inventory.pinnedThreads ?? []))
          throw blocked("Native Codex project or task inventory is unavailable");
        // Resolve every local folder once. An ambiguous folder or project ID
        // never identifies a unique recipient, even if only one has a thread.
        const candidates = new Map(), ids = new Map(), folders = new Map();
        for (const item of saved) {
          if (!item) continue;
          ids.set(item.projectId, (ids.get(item.projectId) ?? 0) + 1);
          if (item.hostId !== "local" || item.projectKind !== "local") continue;
          try {
            const destinationContext = destination(context, item.path);
            const key = process.platform === "win32" ? destinationContext.cwd.toLowerCase() : destinationContext.cwd;
            folders.set(key, (folders.get(key) ?? 0) + 1);
            if (UUID.test(item.projectId)) candidates.set(item.projectId, { item, destinationContext, key });
          } catch {}
        }
        const records = new Map();
        for (const thread of [...(inventory.pinnedThreads ?? []), ...inventory.threads]) {
          const selected = candidates.get(thread?.projectId);
          if (!selected || ids.get(thread.projectId) !== 1 || folders.get(selected.key) !== 1) continue;
          const { item, destinationContext } = selected;
          try {
            if (UUID.test(thread.id)) records.set(thread.id, threadRecord(thread, thread.id, item, destinationContext));
          } catch {}
        }
        await context.check();
        return [...records.values()];
      }
      const project = await projects(context, includeLinked);
      if (!project) return [];
      const result = await request(context, "list_threads", { limit: 50 });
      if (!Array.isArray(result?.threads) || !Array.isArray(result?.pinnedThreads ?? [])) throw blocked("Native Codex task inventory is unavailable");
      const records = [];
      const seen = new Set();
      for (const thread of [...(result.pinnedThreads ?? []), ...result.threads]) {
        if (seen.has(thread?.id)) continue;
        try {
          const row = threadRecord(thread, thread.id, project, context);
          if (!UUID.test(row.threadId)) continue;
          records.push(row);
          seen.add(thread.id);
        } catch {}
      }
      return records;
    }
    if (target !== "claude") throw blocked("Target must be codex or claude");
    if(portLease()&&!claudeVisible(context.cwd))return [];
    // Only this listing shares a scan. Each send rechecks the live recipient.
    const inventory = listSessions();
    const liveIds = new Set(inventory.filter(row => row.alive).map(row => row.sessionId));
    const rows = [];
    for (const session of inventory) {
      try {
        if(portLease())claudeEndpoint(session);
        const desktop = readContext(session, context.accounts.claude);
        const selected = desktopProjects ? destination(context, session.cwd) : context;
        const verified = claudeRecipient(selected, session.sessionId, desktop?.taskId, inventory);
        rows.push({ target: "claude", sessionId: verified.sessionId, taskId: verified.desktop.taskId, cwd: selected.cwd, title: verified.desktop.title ?? null, permissionClass: verified.desktop.permissionClass ?? null, inboundPolicy: verified.inbound?.value ?? null, status: "ready" });
      } catch {}
    }
    const tasks = await listTasks(context.accounts.claude);
    if (!Array.isArray(tasks) || tasks.length > 8192) throw blocked("Saved Claude Desktop tasks cannot be verified");
    for (const task of tasks) {
      if (rows.some((row) => row.taskId === task.taskId) || liveIds.has(task.cliSessionId)) continue;
      try {
        if(portLease())claudeEndpoint(task);
        const selected=desktopProjects?destination(context,task.cwd):context;
        rows.push(savedClaudeTask(selected,tasks,task.cliSessionId,task.taskId));
      } catch {}
    }
    await context.check();
    return rows;
  }

  async function send({ target, threadId, sessionId, taskId, cwd, prompt, actionText = prompt, sender, beforeSend, desktopRoute } = {}) {
    // Preserve the sender identity when resolving another project.
    const source = operation(sender, beforeSend, true);
    if(portLease())checkLink("antigravity",target,source.cwd,cwd);
    const context = target === "claude" && desktopRoute ? destination(source, cwd, desktopRoute) : source;
    if (!sameDirectory(captureDirectory(cwd).path, context.cwd)) throw blocked("Destination directory must match the verified Antigravity sender project");
    if (typeof prompt !== "string" || !prompt.trim() || Buffer.byteLength(prompt) > 65536) throw blocked("Prompt must contain between 1 and 65536 UTF-8 bytes");
    await context.check();
    const text = `[Agent handoff from Antigravity conversation ${context.identity.id}; native recipient permissions remain in effect.]\n\n${prompt}`;
    if (target === "codex") {
      const recipient = await codexRecipient(context, threadId);
      try {
        const result = await request(context, "send_message_to_thread", { threadId, prompt: text }, async () => {
          await context.check();
          const current = await codexRecipient(context, threadId);
          if (current.projectId !== recipient.projectId || !sameDirectory(current.cwd, recipient.cwd)) throw blocked("Codex destination changed before delivery");
          await context.check();
        });
        return { target, threadId, cwd: context.cwd, status: "accepted", completed: false, accountContext: context.accountContext, result };
      } catch (error) {
        if (!error.deliveryState) error.deliveryState = error.sent === false || error.reachedCompanion === false ? "not_sent" : "unknown";
        if (error.deliveryState === "unknown") error.accountContext = context.accountContext;
        throw error;
      }
    }
    if (target !== "claude") throw blocked("Target must be codex or claude");
    const recipient = await recoverClaudeRecipient(context, sessionId, taskId);
    assertRecipientClass(recipient, context.identity);
    if (!peer) {
      peerCwd = source.cwd;
      peer = peerFactory({ name: `antigravity-${process.pid}`, cwd: peerCwd, signalExit: false, env, protectSocket: protectCurrentUserPipe });
    }
    await peer.start();
    let msgId;
    try {
      const outcome = await peer.sendAndWait(recipient.socket, text, {
        timeoutMs: 0, permissionMode: context.identity.mode, transcriptSession: recipient, accountContext: context.accountContext,
        recipient: recipientPolicy(recipient), verifiedTaskId: taskId, actionText, agentSender: context.identity,
        beforeSend: async () => {
          await context.check();
          if(portLease())checkLink("antigravity","claude",source.cwd,context.cwd,recipient);
          if (sessionId !== recipient.sessionId) {
            savedClaudeTask(context, await listTasks(context.accounts.claude), recipient.sessionId, taskId);
            await context.check();
          }
          const current = claudeRecipient(context, recipient.sessionId, taskId);
          if (!sameClaudeDesktopRecipient(recipient, current) || !isDeepStrictEqual(recipientPolicy(recipient), recipientPolicy(current)))
            throw blocked("Claude session process, permissions or socket changed before delivery");
          if (sessionId !== recipient.sessionId) {
            const matches = listSessions().filter(item => item.alive && item.entrypoint === "claude-desktop" &&
              readContext(item, context.accounts.claude)?.taskId === taskId);
            if (matches.length !== 1 || !sameClaudeDesktopRecipient(current, matches[0]))
              throw blocked("The reopened Claude destination is no longer unique");
          }
          checkReturn(context, sessionId, taskId, current);
          assertRecipientClass(current, context.identity);
        },
      });
      msgId = outcome.msgId;
      receipts.set(msgId, { sender: context.identity, accountContext: context.accountContext, cwd: context.identity.cwd });
      await context.check();
      return { target, sessionId: recipient.sessionId, taskId, cwd: context.cwd, msgId, status: outcome.reply ? "reply_received" : outcome.delivery?.status ?? "sent_unconfirmed", completed: false, accountContext: context.accountContext };
    } catch (error) {
      // A blocked duplicate did not create a new native message. Never attach
      // a previous action's ID or eventual reply to this failed request.
      if (error.code === "PEER_REPLY_PENDING") delete error.msgId;
      else if (error.msgId) receipts.set(error.msgId, { sender: context.identity, accountContext: context.accountContext, cwd: context.identity.cwd });
      if (msgId) error.msgId = msgId;
      if (msgId || error.deliveryUncertain) error.deliveryState = "unknown";
      else if (!error.deliveryState) error.deliveryState = "not_sent";
      if (error.deliveryState === "unknown") error.accountContext = context.accountContext;
      throw error;
    }
  }

  async function read({ target, threadId, sessionId, taskId, cwd, msgId, sender, beforeSend } = {}) {
    const source=operation(sender,beforeSend);
    if(portLease()&&target==="claude")checkLink("antigravity","claude",source.cwd,cwd??source.cwd);
    const context=portLease()&&cwd!==undefined ? destination(source,cwd) : source;
    if (cwd !== undefined && !sameDirectory(captureDirectory(cwd).path, context.cwd)) throw blocked("Destination directory must match the verified Antigravity sender project");
    await context.check();
    if (target === "codex") {
      const recipient = await codexRecipient(context, threadId);
      const result = await request(context, "read_thread", { threadId, hostId: "local", turnLimit: 3, includeOutputs: false, maxOutputCharsPerItem: 4000 });
      threadRecord(result?.thread, threadId, { projectId: recipient.projectId }, context, false);
      return { target, threadId, cwd: context.cwd, result };
    }
    if (target !== undefined && target !== "claude") throw blocked("Target must be codex or claude");
    if (msgId === undefined) {
      const recipient = await recoverClaudeRecipient(context, sessionId, taskId, true);
      await context.check();
      if (recipient.status === "dormant") return recipient;
      return { target: "claude", sessionId: recipient.sessionId, taskId, cwd: context.cwd, title: recipient.desktop.title ?? null, permissionClass: recipient.desktop.permissionClass ?? null, inboundPolicy: recipient.inbound?.value ?? null };
    }
    const receipt = receipts.get(msgId);
    if (!receipt) throw Object.assign(blocked("The native receipt is unavailable in this bridge process"), { code: "ANTIGRAVITY_NATIVE_RECEIPT_UNAVAILABLE" });
    const original = receipt.sender.desktopRoute;
    if(portLease())checkLink("antigravity","claude",context.cwd,receipt.cwd,original?.receiver??context.cwd);
    const expected = original ? destination(context, original.receiver, original).identity : context.identity;
    if (!sameOwner(receipt.sender, expected) || !sameDirectory(receipt.cwd, context.cwd)) throw blocked("Receipt does not belong to this Antigravity conversation");
    assertAccounts(receipt.accountContext);
    const result = peer.readDelivery(msgId);
    await context.check();
    return result;
  }

  // Keep the verified Antigravity sender in its own project. Resolve the other
  // endpoint using the app's project inventory and native task ID independently.
  async function identifyCodexRecipient({sender,beforeSend,cwd,threadId}) {
    const source=operation(sender,beforeSend,true);
    const target=destination(source,cwd);
    demand(target!==source && UUID.test(threadId), "The destination must be an exact cross-project Codex task");
    await target.check();
    const row=await codexRecipient(target,threadId);
    await target.check();
    demand(row.threadId===threadId && row.cwd===target.cwd && UUID.test(row.projectId), "Native Codex project identity is unavailable");
    return row.projectId;
  }

  async function linkedCodex({ action, link, sender, beforeSend, accountContext, text, observation, prepared }) {
    const source = operation(sender, beforeSend, true);
    const { id: threadId, projectId, cwd } = link.codex;
    const nativeEnv = { ...env, CODEX_HOME: bridgeSettings.codexHome };
    const policy = () => {
      demand(!closed && !paused && source.accountContext.codex === link.account &&
        isDeepStrictEqual(source.accountContext, accountContext), "Linked recipient account changed");
      assertAccounts(accountContext);
      const route = messageRoute(source.cwd, cwd, roots);
      if (link.direct) {
        demand(isDeepStrictEqual(route, link.direct) && route.receiver === cwd && UUID.test(projectId) &&
          UUID.test(threadId) && link.antigravity.id === source.identity.id &&
          link.antigravity.projectId === source.identity.projectId && route.sender === link.antigravity.cwd &&
          !linksFor("antigravity", source.identity.id).some(item => item.codex.id === threadId),
          "The exact Desktop route or its owner changed");
      } else requireCurrentPair(link, source.identity, roots);
    };
    const check = async () => { policy(); await source.check(); policy(); };
    let executor;
    const query = async (name, args) => {
      const reply = await relay.requestDesktop(name, args, { accountContext, beforeSend: policy });
      policy();
      demand(UUID.test(reply.executorThreadId ?? "") &&
        (!executor || executor === reply.executorThreadId), "The Codex Desktop executor changed");
      executor = reply.executorThreadId;
      return reply.result;
    };
    async function inspect() {
      await check();
      const { projects } = await query("list_projects", {});
      const inventory = await query("list_threads", { limit: 50 });
      const rows = [...(inventory.threads ?? []), ...(inventory.pinnedThreads ?? [])].filter(t => t.id === threadId);
      function verifyTask(row, listed) {
        if (!link.direct) return assertNativeCodex(projects, row, link, roots, listed);
        const local = projects.filter(p => p.hostId === "local" && p.projectKind === "local");
        const matching = local.filter(p => {
          try { return sameDirectory(captureDirectory(p.path).path, cwd); } catch { return false; }
        });
        demand(matching.length === 1 && matching[0].projectId === projectId &&
          projects.filter(p => p.projectId === projectId).length === 1,
          "The native project cannot be identified uniquely");
        return threadRecord(row, threadId, matching[0], { cwd }, listed);
      }
      if (link.direct) demand(rows.length, "Select an exact recent or pinned Codex task");
      for (const row of rows) verifyTask(row, true);
      const task = await query("read_thread", { threadId, hostId: "local", turnLimit: 1, includeOutputs: false, maxOutputCharsPerItem: 1 });
      verifyTask(task.thread, false);
      return { thread: task.thread, latestTurnId: task.turns?.[0]?.id ?? null, executorThreadId: executor };
    }
    const desktopEvidence = await inspect();
    if (action === "inspect") {
      await check();
      return { target: "codex", threadId, projectId, cwd, hostId: "local", linked: true,
        title: desktopEvidence.thread.title ?? null, status: desktopEvidence.thread.status ?? null };
    }
    if (action === "observe") {
      demand(observation?.threadId === threadId && observation.expectedCwd === cwd &&
        observation.executorThreadId === executor && isDeepStrictEqual(observation.accountContext, accountContext),
        "The original dispatch cannot be verified for this Codex task");
      const result = resolveCodexNativeDispatchResponse({ ...observation, desktopEvidence }, { env: nativeEnv });
      const latest = await inspect();
      demand(latest.latestTurnId === desktopEvidence.latestTurnId, "The receiving task changed while reading the reply");
      await check();
      const state = { status: result.status, dispatchObserved: Boolean(result.dispatchObserved || result.replySha256),
        turnId: result.turnId ?? null, retrySafe: false };
      if (result.status === "completed" && result.text && result.replySha256 && result.turnId) {
        // A message arriving during an active task can share its final with
        // unrelated work. Only release a reply from a new, correlated turn.
        if (result.responseScope === "same_turn_final") return { ...state, status: "delivered", responseScope: result.responseScope };
        return { ...state, status: "reply_received", reply: result.text, replySha256: result.replySha256 };
      }
      return state;
    }
    demand(action === "send" && typeof prepared === "function" && executor !== threadId
      && typeof text === "string" && text.trim() && !text.includes("\0") && Buffer.byteLength(text) <= 65536,
      "A linked send requires a distinct, verified destination and a bounded message");
    const watermark = await captureActiveCodexWatermark({ threadId, expectedCwd: cwd, desktopEvidence }, { env: nativeEnv });
    if (watermark.status !== "available") {
      const reason=String(watermark.reason || "");
      const detail=/unstable|changed while|budget elapsed|incomplete final/i.test(reason) ? "active history changed while reading" :
        /turn evidence changed/i.test(reason) ? "destination turn changed" :
        /prefix|truncated/i.test(reason) ? "stored history changed" :
        /record.+limit/i.test(reason) ? "record exceeds the read limit" : "identity or history not verified";
      demand(false, "A stable native Codex reply boundary is unavailable (" + detail + ")");
    }
    const binding = { threadId, expectedCwd: cwd, executorThreadId: executor, previousTurnId: desktopEvidence.latestTurnId,
      accountContext, prompt: text, watermark };
    prepared(binding);
    let sent = false;
    try {
      const response = await relay.requestDesktop("send_message_to_thread", { threadId, prompt: text }, {
        accountContext, beforeSend: async () => {
          const final = await inspect();
          demand(final.latestTurnId === desktopEvidence.latestTurnId, "The destination turn changed before delivery");
          await check();
          sent = true;
        }
      });
      const result = response.result;
      if (response.executorThreadId !== executor || result?.threadId !== threadId || result.success === false ||
          result.isError === true || (result.status !== undefined && !["accepted", "sent"].includes(result.status)) ||
          (result.firstTurn && result.firstTurn.status !== "accepted")) {
        throw new Error("Native Codex acknowledgement is inconclusive. Check the original receipt without resending");
      }
      await check();
      return { target: "codex", threadId, projectId, cwd, status: "accepted", completed: false, accountContext };
    } catch (error) {
      error.deliveryState = !sent || error.sent === false || error.reachedCompanion === false ? "not_sent" : "unknown";
      throw error;
    }
  }

  async function close() {
    closed = true;
    peer?.stop();
    await peer?.closed;
  }

  const reloadReason = () => peer?.reloadReason() ?? null;

  async function quiesce() {
    const reason = reloadReason();
    if (reason) throw new Error(reason);
    paused = true;
    await peer?.quiesce();
  }

  function exportReloadState() {
    if (!paused || reloadReason()) throw new Error("Quiesce Antigravity targets before exporting reload state");
    return cloneReloadState({ receipts: [...receipts], peer: peer ? { cwd: peerCwd, state: peer.exportReloadState() } : null });
  }

  function restoreReloadState(input) {
    if (peer || receipts.size || closed) throw new Error("Antigravity reload state requires empty targets");
    const state = cloneReloadState(input);
    if (!state || !Array.isArray(state.receipts) || state.receipts.length > 100000
      || state.peer !== null && (!state.peer || typeof state.peer.cwd !== "string" || !path.isAbsolute(state.peer.cwd))) {
      throw new Error("Invalid Antigravity target reload state");
    }
    const restored = new Map();
    for (const pair of state.receipts) {
      if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string" || !pair[0] || restored.has(pair[0])) throw new Error("Invalid Antigravity receipt reload record");
      const record = pair[1];
      const identity = senderIdentity(record?.sender, true);
      if (typeof record.cwd !== "string" || !path.isAbsolute(record.cwd) || typeof identity.cwd !== "string" || !sameDirectory(record.cwd, identity.cwd)
        || !record.accountContext || typeof record.accountContext.codex !== "string" || !record.accountContext.codex
        || typeof record.accountContext.claude !== "string" || !record.accountContext.claude) throw new Error("Invalid Antigravity receipt ownership reload record");
      restored.set(pair[0], { ...record, sender: identity });
    }
    if (!state.peer && restored.size) throw new Error("Antigravity receipts require their native peer state");
    if (state.peer) {
      const nativeMessages = state.peer.state?.sentMessages;
      if (!Array.isArray(nativeMessages) || nativeMessages.length !== restored.size || nativeMessages.some(([id]) => !restored.has(id))) throw new Error("Antigravity receipt ownership does not match native peer state");
      for (const [id, sent] of nativeMessages) {
        const owner = restored.get(id);
        if (!sent || sent.replyThreadId != null ||
            !isDeepStrictEqual(sent.accountContext, owner.accountContext) ||
            (owner.sender.directoryKey !== undefined ? !isDeepStrictEqual(sent.agentSender, owner.sender) : sent.agentSender !== undefined))
          throw new Error("Antigravity native receipt sender or account changed");
      }
      const candidate = peerFactory({ name: `antigravity-${process.pid}`, cwd: state.peer.cwd, signalExit: false, env, protectSocket: protectCurrentUserPipe });
      candidate.restoreReloadState(state.peer.state);
      peer = candidate;
      peerCwd = state.peer.cwd;
    }
    for (const [id, record] of restored) receipts.set(id, record);
  }

  async function activate() {
    if (closed) throw new Error("Antigravity targets are closed");
    await peer?.resume();
    paused = false;
  }

  return { list, send, read, createCodex, identifyCodexRecipient, linkedCodex, close, reloadReason, quiesce, exportReloadState, restoreReloadState, activate };
}
