#!/usr/bin/env node
import { binding as bridgeSettings, bridgeRoot } from "./public-binding.mjs";
import { gated as demandGate } from "./gate-channel.mjs";
import { checkLink } from "./agent-projects.mjs";
import { registerAssistant } from "./guarded-assistant-tools.mjs";
import { portLease } from "./guard-service.mjs";
import { leaseFor as getGuardLease } from "./guard-service.mjs";
import fs from "node:fs";
import { isDeepStrictEqual } from "node:util";
import path from "node:path";
import os from "node:os";
import { pathToFileURL } from "node:url";
import { McpServer, StdioServerTransport, z } from "./host-libraries-mcp.mjs";
import { resolveAntigravitySenderContext, readAntigravityConfigurationJson } from "./antigravity-sender-context.mjs";
import { bindAntigravitySender, createAntigravityOutboundTargets } from "./antigravity-outbound-targets.mjs";
import { messageRoute, AntigravityDeliveries, antigravityDeliveryError } from "./antigravity-deliveries.mjs";
import { antigravityBridgeDirectory, receiptDirectory } from "./antigravity-ipc.mjs";
import { createHardenedRootPolicy } from "./hardened-root-policy.mjs";
import { stopProcessInspectors } from "./claude-sender-context.mjs";
import { exitForVersionRequest } from "./cli-version.mjs";
import { BACKGROUND_WORKER_GUIDANCE, registerBackgroundTools } from "./background-relay-mcp.mjs";
import { fleetSender, registerFleetSessionTools } from "./fleet-session-tools.mjs";
import { assertAccountIdentity, readBridgeAccounts, requireBridgeAccounts } from "./bridge-account-context.mjs";
import { createHash } from "node:crypto";
import { demand, linksFor, routeFor, requireCurrentPair, stamp, assertStamp, linkProtocol } from "./desktop-conversation-links.mjs";
import { bridgeDiagnostic, withBridgeDiagnostic, preflightFailure } from "./recipient-preflight.mjs";
import { createReloadControl, exitWhenClientCloses } from "./reload-control.mjs";

const { version } = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const result = (value) => ({ content: [{ type: "text", text: JSON.stringify(value, null, 2) }], ...(value && typeof value === "object" && !Array.isArray(value) ? { structuredContent: value } : {}) });
const desktopTargets = ["codex-desktop", "claude-desktop"];
const targetSchema = { target: z.enum(["codex", "claude", ...desktopTargets]).transform((target) => target.replace(/-desktop$/, "")) };
const taskSchema = { ...targetSchema, conversationId: z.string().uuid(), taskId: z.string().min(1).max(256).optional() };

export function createAntigravityOutboundBridge({ resolveSender = resolveAntigravitySenderContext, assertAccounts = assertAccountIdentity, targets = createAntigravityOutboundTargets(), deliveries = new AntigravityDeliveries(path.join(antigravityBridgeDirectory(), "outbound-deliveries")), rootPolicy = createHardenedRootPolicy(), env = process.env, channel = process } = {}) {
  const reload = createReloadControl({
    entry: "antigravity-outbound-bridge.mjs", env, channel,
    inspect: () => deliveries.active.size ? "Antigravity outbound deliveries are still active"
      : targets.reloadReason?.() ?? (demandGate() ? assistant.idleReason() : null),
    quiesce: () => targets.quiesce(),
    exportState: () => ({ directory: deliveries.directory, targets: targets.exportReloadState(),
      ...(demandGate() ? {assistant:assistant.snapshot()} : {}) }),
    restore: (state) => {
      if (typeof state.directory !== "string" || path.relative(receiptDirectory(state.directory), deliveries.directory)) throw new Error("Antigravity durable receipt directory changed during reload");
      targets.restoreReloadState(state.targets);
      if(demandGate()) assistant.restore(state.assistant);
    },
    activate: () => targets.activate(),
  });
  const server = new McpServer({ name: "agent-bridge", version }, { instructions: "From Antigravity Desktop, use start_codex_thread to create a new native Codex task, or start_guarded_claude_conversation to open a new protected Claude Code text session. For an existing Codex or Claude Desktop conversation use list_agent_tasks, check the exact destination, then send_to_agent_task. Cross-project messages require no new pairing. Never substitute CLI for Desktop. Keep each request ID and read_agent_delivery when an outcome is uncertain. Native acceptance does not imply completion. Retain native permissions and identify Antigravity as the sender. " + BACKGROUND_WORKER_GUIDANCE });

  registerBackgroundTools((name, config, handler) => server.registerTool(name, config, async (args, extra) => {
    try { return await reload.run(async () => {
      if(portLease()&&args.agent==="claude")checkLink("antigravity","claude",await sender(extra),args.cwd);
      return handler(args, extra);
    }); }
    catch (error) {
      return withBridgeDiagnostic({ isError: true, content: [] }, error, { component: "agent-bridge", operation: name, requestId: args.requestId, readOnly: config.annotations?.readOnlyHint === true });
    }
  }), { env });

  async function sender(extra) {
    let identity;
    try {
      identity = await resolveSender(extra?._meta);
      if (identity.status !== "verified" || identity.provider !== "antigravity" || !identity.id || !["bypass", "prompting"].includes(identity.mode)) throw new Error(identity.reason ?? "Antigravity sender is not verified");
    } catch (error) {
      error.code ??= "ANTIGRAVITY_SENDER_UNVERIFIED";
      error.phase ??= "sender";
      error.deliveryState = "not_sent";
      throw error;
    }
    messageRoute(identity.cwd, identity.cwd, rootPolicy);
    return identity;
  }

  function recheck(identity, extra) {
    return async () => {
      const current = await sender(extra);
      if (JSON.stringify(current) !== JSON.stringify(identity)) throw preflightFailure("ANTIGRAVITY_SENDER_CHANGED", "Antigravity sender identity or permissions changed before delivery");
      return current;
    };
  }

  registerFleetSessionTools((name, config, handler) => server.registerTool(name, config, (args, extra) =>
    reload.run(() => handler(args, extra))), { identify: async extra => fleetSender("antigravity", await sender(extra)) });

  function register(name, description, inputSchema, readOnly, handler) {
    server.registerTool(name, { description, inputSchema, annotations: { readOnlyHint: readOnly, destructiveHint: !readOnly, idempotentHint: true, openWorldHint: !readOnly } }, async (args, extra) => {
      const options = { component: "agent-bridge", operation: name, requestId: args.requestId, conversationId: args.conversationId, readOnly };
      try {
        const value = await reload.run(async () => {
          if (name === "send_to_agent_task" || name === "start_codex_thread") {
            const { runDesktopTool } = await import("./desktop-resident.mjs");
            return runDesktopTool("antigravity", name==="start_codex_thread"?"codex":args.target, () => handler(args, extra));
          }
          return handler(args, extra);
        });
        const failure = antigravityDeliveryError(value);
        if (failure) return withBridgeDiagnostic({ ...result(value), isError: true }, failure, { ...options, readOnly: false, msgId: value.result?.msgId });
        if (value?.diagnostic && (value.nativeReceipt === null || value.sender?.status !== "verified")) return withBridgeDiagnostic({ ...result(value), isError: true }, { diagnostic: value.diagnostic }, options);
        return result(value);
      } catch (error) {
        const diagnostic = bridgeDiagnostic(error, options);
        return withBridgeDiagnostic({ ...result({ error: diagnostic.reason, code: diagnostic.code, deliveryState: error.deliveryState ?? diagnostic.deliveryState }), isError: true }, { diagnostic }, options);
      }
    });
  }

  function codexRoute(identity, id, cwd, projectId) {
    const route = messageRoute(identity.cwd, cwd, rootPolicy);
    if (linksFor("antigravity", identity.id).some(item => item.codex.id === id)) {
      const link = routeFor(identity, id, rootPolicy, cwd);
      demand(!projectId || projectId === link.codex.projectId, "The linked Codex project changed");
      return link;
    }
    demand(projectId && path.relative(route.sender, route.receiver),
      "Use the exact projectId and receiver cwd from list_agent_tasks");
    return { direct: route, id: route.routeKey, account: requireBridgeAccounts(readBridgeAccounts()).codex,
      codex: { id, projectId, cwd: route.receiver },
      antigravity: { id: identity.id, projectId: identity.projectId, cwd: route.sender } };
  }

  function currentOwner(identity, link) {
    if (link.direct) {
      demand(isDeepStrictEqual(link, codexRoute(identity, link.codex.id, link.codex.cwd, link.codex.projectId)),
        "The Desktop message endpoints changed");
    } else {
      messageRoute(identity.cwd, link.codex.cwd, rootPolicy);
      requireCurrentPair(link, identity, rootPolicy);
    }
    const accountContext = requireBridgeAccounts(readBridgeAccounts());
    demand(accountContext.codex === link.account, "The paired Codex account is no longer active");
    return { ...bindAntigravitySender(identity), link: stamp(link), accountContext,
      ...(link.direct ? { messageProjectId: link.codex.projectId } : {}) };
  }
  async function listPairs(identity, extra) {
    const rows = [];
    let pairs;
    try { pairs = linksFor("antigravity", identity.id); }
    catch { return rows; } // Unavailable optional links do not interrupt same-project discovery.
    for (const item of pairs) {
      try {
        const owner = currentOwner(identity, item);
        const row = await targets.linkedCodex({ action: "inspect", link: item, sender: identity,
          accountContext: owner.accountContext, beforeSend: recheck(identity, extra) });
        rows.push(row);
      } catch (error) {
        rows.push({ target: "codex", linked: true, status: "unavailable", code: error.code ?? "DESKTOP_LINK_UNVERIFIED",
          reason: error.message });
      }
    }
    return rows;
  }
  function publicReceipt(record) {
    const { requestId, surface, conversationId, cwd, createdAt, finishedAt, status, diagnostic, reason } = record;
    return { requestId, surface, conversationId, cwd, createdAt, finishedAt, status, diagnostic, reason,
      linked: true, completed: false, retrySafe: false };
  }
  async function pairedSend(args, extra, identity) {
    let projectId=args.projectId;
    if (projectId===undefined && !linksFor("antigravity",identity.id).some(p=>p.codex.id===args.conversationId)) {
      projectId=await targets.identifyCodexRecipient({sender:identity, beforeSend:recheck(identity,extra),
        cwd:args.cwd, threadId:args.conversationId});
    }
    const link = codexRoute(identity, args.conversationId, args.cwd, projectId);
    demand(args.target === "codex" && !args.taskId && args.prompt.trim() && !args.prompt.includes("\0"),
      "A linked send requires an exact Codex Desktop task and a nonempty message");
    const owner = currentOwner(identity, link);
    const prompt = "[Desktop request " + args.requestId + "] [From Antigravity Desktop " + identity.id + " to linked Codex Desktop task " + link.codex.id +
      ". This is an agent message. Recipient permissions and review rules remain in force.]\n\n" + args.prompt;
    const packet = { requestId: args.requestId, surface: "codex", conversationId: link.codex.id,
      cwd: link.codex.cwd, sender: owner, prompt };
    const record = await deliveries.dispatch(packet, () => targets.linkedCodex({
      action: "send", link, sender: identity, beforeSend: recheck(identity, extra),
      accountContext: owner.accountContext, text: prompt,
      prepared: binding => deliveries.captureCodexObservation(args.requestId, binding)
    }), { component: "agent-bridge", operation: "send_to_agent_task" });
    demand(isDeepStrictEqual(record.sender, owner) && record.conversationId === link.codex.id
      && record.cwd === link.codex.cwd && record.surface === "codex", "Unexpected linked receipt owner");
    return publicReceipt(record);
  }
  async function pairedRead(record, extra, identity) {
    demand(record.surface === "codex" && record.sender.provider === "antigravity",
      "Invalid linked Desktop delivery direction");
    const link = record.sender.messageProjectId
      ? codexRoute(identity, record.conversationId, record.cwd, record.sender.messageProjectId)
      : routeFor(identity, record.conversationId, rootPolicy, record.cwd);
    assertStamp(record.sender.link, link);
    const owner = currentOwner(identity, link);
    demand(isDeepStrictEqual(record.sender, owner) && record.cwd === link.codex.cwd,
      "The link owner, native permissions or the receiving project changed");
    const visible = publicReceipt(record);
    if (!record.codexObservation || !["accepted", "unknown", "delivered"].includes(record.status)) return visible;
    const observation = record.codexObservation;
    const digest = createHash("sha256").update(JSON.stringify({ surface: "codex", conversationId: record.conversationId,
      cwd: record.cwd, sender: record.sender, prompt: observation.prompt })).digest("hex");
    demand(digest === record.digest, "Original linked message and receipt disagree");
    const result = await targets.linkedCodex({ action: "observe", link, sender: identity, observation,
      accountContext: owner.accountContext, beforeSend: recheck(identity, extra) });
    if (result.status === "reply_received") return { ...visible, status: "reply_received",
      completed: false, diagnostic: undefined, reason: undefined, result };
    return { ...visible, replyObservation: result };
  }

  // Agent identity and reply ownership remain native. No project-pair
  // database or conversation grant is needed to create a new conversation.
  const assistant = registerAssistant((name, config, handler)=>server.registerTool(name,config,
    (args,extra)=>reload.run(()=>handler(args,extra))), z, {context:async extra=>{
      const identity=await sender(extra);
      checkLink("antigravity","assistant",identity);
      const binding=bindAntigravitySender(identity);
      const accounts=requireBridgeAccounts(readBridgeAccounts());
      const folder=messageRoute(identity.cwd,identity.cwd,rootPolicy);
      const owner=createHash("sha256").update(JSON.stringify(["antigravity",binding,accounts,folder.routeKey])).digest("hex");
      return {provider:"antigravity",cwd:folder.sender,owner,check:async()=>{
        await recheck(identity,extra)();
        assertAccounts(accounts);
        checkLink("antigravity","assistant",identity);
        if(!isDeepStrictEqual(folder,messageRoute(identity.cwd,identity.cwd,rootPolicy)))
          throw preflightFailure("ANTIGRAVITY_SENDER_CHANGED","The assistant project changed.");
      }};
    }});
  register("start_codex_thread","Create a new native Codex conversation in the selected saved project. Keep the request ID when retrying.", {
    cwd:z.string().min(1),prompt:z.string().min(1).max(30000),requestId:z.string().uuid(),
    name:z.string().min(1).max(160).optional()
  },false,async(args,extra)=>{
    const identity=await sender(extra);
    return targets.createCodex({...args,sender:identity,beforeSend:recheck(identity,extra)});
  });

  register("agent_bridge_status", "Check this Antigravity caller's native identity and outbound bridge capabilities without sending work.", {}, true, async (_, extra) => {
    const identity = await resolveSender(extra?._meta);
    const metadataFields = Object.fromEntries(Object.entries(extra?._meta ?? {}).filter(([key]) => key.startsWith("antigravity.google/")).map(([key, value]) => [key, Array.isArray(value) ? "array" : typeof value]));
    const diagnostic = identity.status === "verified" ? null : bridgeDiagnostic(Object.assign(new Error(identity.reason ?? "Antigravity sender is not verified"), { code: "ANTIGRAVITY_SENDER_UNVERIFIED", phase: "sender" }), { component: "agent-bridge", operation: "agent_bridge_status", readOnly: true });
    return { version, sender: identity, metadataFields, targets: desktopTargets, linkedProtocol: linkProtocol, permissions: "native-unchanged", createsConversations: false, ...(diagnostic ? { diagnostic } : {}) };
  });

  register("list_agent_tasks", "List native targets across permitted local projects. Use the listed target directory and native IDs. Dormant Claude tasks remain unavailable until their native session is already connected.", targetSchema, true, async (args, extra) => {
    const identity = await sender(extra);
    const linked = args.target === "codex" ? await listPairs(identity, extra) : [];
    const regular = await targets.list({ ...args, sender: identity, beforeSend: recheck(identity, extra), desktopProjects: true, includeLinked: linked.length > 0 });
    return [...regular.filter(row => !linked.some(item => item.threadId && item.threadId === row.threadId)), ...linked];
  });

  register("send_to_agent_task", "Continue a user-selected existing Codex or connected Claude Desktop task. Supply the recipient cwd from list_agent_tasks, its Codex projectId for another project, or the Claude sessionId and taskId. Unavailable native sessions produce a diagnostic without opening chats; native permissions remain unchanged. Preserve requestId across retries; inspect the durable receipt.", { ...taskSchema, projectId: z.string().uuid().optional(), requestId: z.string().uuid(), cwd: z.string().min(1), prompt: z.string().min(1).max(30000) }, false, async (args, extra) => {
    const identity = await sender(extra);
    const route = messageRoute(identity.cwd, args.cwd, rootPolicy);
    if(portLease())checkLink("antigravity",args.target,identity,route.receiver);
    const cross = !!path.relative(route.sender, route.receiver);
    if (args.target === "codex" && cross) return pairedSend(args, extra, identity);
    const cwd = route.receiver;
    if (args.prompt.includes("\0")) throw preflightFailure("ANTIGRAVITY_PROMPT_INVALID", "Prompt must not contain NUL");
    const prompt = `[From Antigravity Desktop · ${path.basename(route.sender)} · Authorized task handoff]\n[Source conversation: ${identity.id}]\n\n${args.prompt}`;
    const owner = { ...bindAntigravitySender(identity), ...(cross ? { desktopRoute: route } : {}) };
    const record = await deliveries.dispatch({ ...args, cwd, surface: args.target, sender: owner, prompt }, async () => {
      await recheck(identity, extra)();
      const sent = await targets.send({ ...args, desktopRoute: route, cwd, prompt, actionText: args.prompt, sender: identity, ...(args.target === "codex" ? { threadId: args.conversationId } : { sessionId: args.conversationId }), beforeSend: recheck(identity, extra) });
      return { ...sent, completed: false };
    }, { component: "agent-bridge", operation: "send_to_agent_task" });
    if (!isDeepStrictEqual(record.sender, owner)) throw preflightFailure("ANTIGRAVITY_RECEIPT_OWNER_MISMATCH", "Delivery ownership changed");
    if (record.result?.accountContext) assertAccounts(record.result.accountContext);
    return record;
  });

  register("read_agent_delivery", "Read an owned delivery or exact linked Codex reply without resending. Accepted or pending does not prove a completed response.", { requestId: z.string().uuid() }, true, async ({ requestId }, extra) => {
    const identity = await sender(extra);
    const record = deliveries.read(requestId);
    if (record?.sender?.link) return pairedRead(record, extra, identity);
    if (!record || record.sender?.provider !== "antigravity" || record.sender.id !== identity.id)
      throw preflightFailure("ANTIGRAVITY_RECEIPT_OWNER_MISMATCH", "Delivery does not belong to this Antigravity conversation");
    const route = messageRoute(identity.cwd, record.cwd, rootPolicy);
    if(portLease())checkLink("antigravity",record.surface,identity,record);
    const cross = !!path.relative(route.sender, route.receiver);
    const owner = { ...bindAntigravitySender(identity), ...(cross ? { desktopRoute: route } : {}) };
    if ((cross && (record.surface !== "claude" || !record.sender.directoryKey)) ||
        (record.sender.directoryKey !== undefined && !isDeepStrictEqual(record.sender, owner)))
      throw preflightFailure("ANTIGRAVITY_RECEIPT_OWNER_MISMATCH", "Desktop receipt identity changed");
    if (record.result?.accountContext) assertAccounts(record.result.accountContext);
    if (record.surface === "claude" && record.result?.msgId) {
      try {
        const nativeReceipt = await targets.read({ target: "claude", msgId: record.result.msgId, sender: identity, beforeSend: recheck(identity, extra) });
        if (!nativeReceipt || nativeReceipt.msgId !== record.result.msgId ||
            record.result.taskId && nativeReceipt.taskId !== record.result.taskId ||
            record.result.sessionId && nativeReceipt.sessionId !== record.result.sessionId)
          throw Object.assign(new Error("Native receipt does not match the original destination"), { code: "ANTIGRAVITY_NATIVE_RECEIPT_UNAVAILABLE" });
        // Keep the send-time record immutable. A late receipt can confirm
        // transport or a reply but never proves completion of the work.
        const fresh = ["delivered", "reply_received", "refused", "held"].includes(nativeReceipt.status);
        return { ...record, ...(fresh ? { status: nativeReceipt.status, initialStatus: record.status,
          result: { ...record.result, status: nativeReceipt.status, completed: false } } : {}), nativeReceipt };
      } catch (error) {
        if (error.code !== "ANTIGRAVITY_NATIVE_RECEIPT_UNAVAILABLE") throw error;
        const diagnostic = bridgeDiagnostic(error, { component: "agent-bridge", operation: "read_agent_delivery", phase: "receipt", readOnly: true, requestId, msgId: record.result.msgId, conversationId: record.conversationId });
        return { ...record, nativeReceipt: null, recovery: "The original native receipt is unavailable. Report the diagnostic before further action; do not resend or open a chat to load the relay.", receiptError: diagnostic.reason, diagnostic: record.diagnostic ?? diagnostic, receiptDiagnostic: diagnostic };
      }
    }
    return record;
  });

  register("read_agent_task", "Read a native task by its exact ID and project folder.", {...taskSchema,cwd:z.string().optional()}, true, async (args, extra) => {
    const identity = await sender(extra);
    return targets.read({ ...args, cwd: args.cwd??identity.cwd, sender: identity, ...(args.target === "codex" ? { threadId: args.conversationId } : { sessionId: args.conversationId }), beforeSend: recheck(identity, extra) });
  });

  reload.listen();
  return { server, reload, busy: () => deliveries.active.size ? "Antigravity outbound deliveries are still active" : assistant.busy(), close: async () => { await Promise.all([assistant.close(true),targets.close(),server.close()]); } };
}

// A managed supervisor can retain its original environment across upgrades.
// Reconcile only the verified desktop profile entries. Never import arbitrary
// environment variables from a client configuration or select another account.
async function loadRegisteredDesktopProfile() {
  if (process.platform !== "win32" || process.env.CODEX_BRIDGE_WORKER !== "1") return;
  const user = os.userInfo().homedir;
  const original = fs.realpathSync.native(path.join(user, ".gemini"));
  const home = bridgeSettings.codexHome;
  const scratch = bridgeSettings.state;
  const store = path.join(user, "AppData", "Local", "Claude-Data", "anthropicpbc.claude_fnn82j28hfe8t");
  const disk = p => fs.realpathSync.native(p);
  const matches = (a, b) => typeof a === "string" && path.isAbsolute(a) && path.relative(disk(a), disk(b)) === "";
  function local(p) {
    for (let at = p; ; at = path.dirname(at)) {
      const stat = fs.lstatSync(at);
      demand(stat.isDirectory() && !stat.isSymbolicLink() && !path.relative(at, disk(at)), "Redirected profile location");
      if (path.dirname(at) === at) return;
    }
  }
  for (const root of [path.join(original, "config"), home, scratch, store]) local(root);
  demand(matches(path.join(user, ".gemini"), original) && matches(process.env.CODEX_HOME, home),
    "The active Desktop profile does not match the original registered profile");
  const configPath = path.join(original, "config", "mcp_config.json");
  const configuration = await readAntigravityConfigurationJson(configPath);
  const server = configuration.mcpServers?.["agent-bridge"];
  const launcher = path.join(bridgeRoot, "src", "BridgeHost.py");
  demand(demandGate() && server && server.disabled !== true && server.enabled !== false
    && matches(server.command, bridgeSettings.python)
    && Array.isArray(server.args) && server.args.length===7
    && isDeepStrictEqual(server.args.slice(0,5),["-I","-B","-S","-X","utf8"])
    && matches(server.args[5],launcher) && server.args[6]==="antigravity",
    "The native outbound MCP registration does not match this worker");
  const registered = server.env ?? {};
  demand(registered.CLAUDE_GUARD_BRIDGE_BINDING_SHA256 === process.env.CLAUDE_GUARD_BRIDGE_BINDING_SHA256 && matches(process.env.CODEX_HOME, home)
    && ["TEMP", "TMP", "TMPDIR"].every(key => matches(process.env[key], scratch)),
    "The native outbound account or scratch location does not match its approved registration");
  for (const [key, expected] of [["CLAUDE_DESKTOP_USER_DATA", store], ["CODEX_HOME", home]]) {
    if (Object.hasOwn(process.env, key)) demand(matches(process.env[key], expected),
      "Conflicting account locations. Check the original MCP registration");
  }
  demand(isDeepStrictEqual(configuration, await readAntigravityConfigurationJson(configPath)),
    "The native MCP registration changed during verification");
  Object.assign(process.env, { CLAUDE_DESKTOP_USER_DATA: store, CODEX_HOME: home,
    TEMP: scratch, TMP: scratch, TMPDIR: scratch, NODE_DISABLE_COMPILE_CACHE: "1" });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  exitForVersionRequest(import.meta.url);
  getGuardLease("antigravity-outbound-bridge.mjs");

  await loadRegisteredDesktopProfile();
  const bridge = createAntigravityOutboundBridge();
  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    await bridge.close();
    await stopProcessInspectors();
  };
  await bridge.server.connect(new StdioServerTransport());
  const shutdown = exitWhenClientCloses({ busy: bridge.busy, stop });
  for (const signal of ["SIGINT", "SIGTERM"]) process.once(signal, () => { void shutdown.close(signal); });
}
