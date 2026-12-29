#!/usr/bin/env node
import { checkLink, claudeEndpoint, checkArguments } from "./agent-projects.mjs";
import { portLease } from "./guard-service.mjs";
import { leaseFor as getGuardLease } from "./guard-service.mjs";
import { matchDedicated, sidecarProject } from "./antigravity-project.mjs";
import fs from "node:fs";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";
import { demand, linksFor, routeFor, requireCurrentPair, assertNativeCodex, assertNativeAntigravity,
  linkProtocol, stamp } from "./desktop-conversation-links.mjs";
import { McpServer, StdioServerTransport, z } from "./host-libraries-mcp.mjs";
import { resolveCodexSenderContext } from "./codex-sender-context.mjs";
import { readClaudeSenderContext, requireClaudeSenderContext, stopProcessInspectors } from "./claude-sender-context.mjs";
import { readClaudeAccountContext } from "./desktop-account-context.mjs";
import { readCodexAccountContext } from "./codex-account-context.mjs";
import { createHardenedRootPolicy } from "./hardened-root-policy.mjs";
import { antigravityBridgeDirectory, callAntigravityDesktop } from "./antigravity-ipc.mjs";
import { messageRoute, checkMessageRoute, AntigravityDeliveries, antigravityDeliveryError, claudeReceiptSender, ownsClaudeDesktopReceipt, sameLiveSender as sameSender } from "./antigravity-deliveries.mjs";
import { observeAntigravityDelivery } from "./antigravity-desktop.mjs";
import { AntigravityCliSession } from "./antigravity-cli.mjs";
import { exitForVersionRequest } from "./cli-version.mjs";
import { NativeDesktopRelay, desktopTaskSocketPath, accountRelaySocketPath } from "./native-relay.mjs";
import { requireBridgeAccounts, readBridgeAccounts, assertAccountIdentity } from "./bridge-account-context.mjs";
import { bridgeDiagnostic, withBridgeDiagnostic, preflightFailure } from "./recipient-preflight.mjs";
import { createReloadControl, exitWhenClientCloses } from "./reload-control.mjs";

exitForVersionRequest(import.meta.url);
getGuardLease("antigravity-bridge.mjs");

const { version } = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const rootPolicy = createHardenedRootPolicy();
const directory = antigravityBridgeDirectory();
const deliveries = new AntigravityDeliveries(path.join(directory, "cli-deliveries"));
const sessions = new Map();
// Keep ownership separate from addressable conversations. A failed startup
// can leave a live child without a conversation ID.
const ownedSessions = new Set();
function trackSession(session) {
  ownedSessions.add(session);
  session.closed.then(() => {
    ownedSessions.delete(session);
    if (sessions.get(session.conversationId)?.session === session) sessions.delete(session.conversationId);
  });
}
let startingSessions = 0;
const caller = process.env.ANTIGRAVITY_BRIDGE_CALLER;
const senderRelay = new NativeDesktopRelay({ socketPath: desktopTaskSocketPath(), accountSocketPath: accountRelaySocketPath() });
const result = (value) => ({ content: [{ type: "text", text: JSON.stringify(value, null, 2) }], ...(value && typeof value === "object" && !Array.isArray(value) ? { structuredContent: value } : {}) });
const schema = { requestId: z.string().uuid(), cwd: z.string().min(1), prompt: z.string().min(1).max(65536) };
const reloadReason = () => startingSessions ? "Antigravity CLI sessions are still starting"
  : deliveries.active.size ? "Antigravity deliveries are still active"
    : ownedSessions.size ? "Open Antigravity CLI sessions retain process pipes and cannot migrate" : null;
const reload = createReloadControl({
  entry: "antigravity-bridge.mjs",
  inspect: reloadReason,
  exportState: () => ({ caller: caller ?? null, directory }),
  restore: (state) => {
    if (state.caller !== (caller ?? null) || typeof state.directory !== "string" || path.relative(state.directory, directory)) {
      throw new Error("Antigravity caller or durable receipt directory changed during reload");
    }
  },
});

async function identifySender(extra, paired = false) {
  if (caller === "codex") {
    const account = readCodexAccountContext();
    const context = await resolveCodexSenderContext(extra?._meta, { inspectUnclassifiedDesktop: true, inspectDesktopTask: async (threadId) => {
      const accounts = requireBridgeAccounts(readBridgeAccounts());
      const { result } = await senderRelay.requestDesktop("read_thread", { threadId, hostId: "local", turnLimit: 1, includeOutputs: false, maxOutputCharsPerItem: 1 }, { accountContext: accounts, beforeSend: () => assertAccountIdentity(accounts) });
      assertAccountIdentity(accounts);
      return { thread: result?.thread, latestTurnId: result?.turns?.[0]?.id ?? null };
    } });
    if (context.status !== "verified") throw new Error(context.reason ?? "Unverified Codex sender");
    const current = readCodexAccountContext();
    if (account.status !== "verified" || current.status !== "verified" || !/^[a-f0-9]{64}$/.test(account.fingerprint ?? "")) throw new Error("The calling Codex account is not verified");
    if (current.fingerprint !== account.fingerprint) throw new Error("The calling Codex account changed during sender verification");
    const verified = { provider: "codex", id: context.threadId, cwd: context.cwd, accountFingerprint: account.fingerprint };
    if (!paired) return verified;
    return { ...verified, turnId: context.turnId, mode: context.mode, approvalPolicy: context.approvalPolicy,
      permissionProfile: context.permissionProfile, approvalsReviewer: context.approvalsReviewer };
  }
  if (caller === "claude") {
    const context = requireClaudeSenderContext(await readClaudeSenderContext({ account: readClaudeAccountContext() }));
    const current = readClaudeAccountContext();
    if (current.status !== "verified" || !/^[a-f0-9]{64}$/.test(context.accountFingerprint ?? "") || current.fingerprint !== context.accountFingerprint) throw new Error("The calling Claude account changed during sender verification");
    if(portLease())claudeEndpoint(context);
    return claudeReceiptSender(context);
  }
  throw new Error("Install this bridge for Codex or Claude; unknown callers cannot read conversations or send work");
}

async function sender(extra, paired = false) {
  try { return await identifySender(extra, paired); }
  catch (error) {
    error.code ??= "ANTIGRAVITY_SENDER_UNVERIFIED";
    error.phase ??= "sender";
    error.deliveryState = "not_sent";
    throw error;
  }
}

function sameCwd(expected, actual) {
  try {
    if (!path.isAbsolute(expected) || !path.isAbsolute(actual)) throw new Error("Expected an absolute project directory");
    const left = fs.realpathSync.native(expected);
    const right = fs.realpathSync.native(actual);
    if (path.relative(left, right)) throw new Error("Antigravity destination must match the verified sender's project directory");
    rootPolicy.assert(left, "Antigravity project");
    return left;
  } catch (error) {
    error.code ??= "ANTIGRAVITY_PROJECT_SCOPE_INVALID";
    error.phase ??= "scope";
    error.deliveryState = "not_sent";
    throw error;
  }
}

function regularRoute(identity, cwd, conversationId) {
  if(portLease())checkLink(identity.provider,"antigravity",identity,cwd);
  const route = messageRoute(identity.cwd, cwd, rootPolicy);
  if (!portLease() && identity.provider === "codex" && path.relative(route.sender, route.receiver) &&
      linksFor("codex", identity.id).some(row => row.antigravity.id === conversationId)) {
    throw preflightFailure("DESKTOP_LINK_REQUIRED", "Use the linked call for this owner-designated pair");
  }
  return route;
}

function owns(record, identity, request, readOnly = false) {
  if (!record || record.sender?.link || record.requestId !== request.requestId || record.surface !== request.surface
      || (!readOnly && record.conversationId !== request.conversationId) || record.sender?.provider !== identity.provider) {
    throw preflightFailure("ANTIGRAVITY_RECEIPT_OWNER_MISMATCH", "Delivery does not match this request and sender");
  }
  if (Object.hasOwn(record.sender, "accountFingerprint") && record.sender.accountFingerprint !== identity.accountFingerprint) throw preflightFailure("ANTIGRAVITY_RECEIPT_ACCOUNT_MISMATCH", "Delivery does not belong to the currently signed-in sending account");
  if(record.sender.nativeProject) {
    matchDedicated(record,identity);
    return record;
  }
  const owner = identity.provider === "claude"
    ? (request.surface !== "desktop" || ownsClaudeDesktopReceipt(record, identity))
      && ((readOnly && request.surface === "desktop") || sameSender(record.sender, identity))
    : record.sender.id === identity.id;
  if (!owner) throw preflightFailure("ANTIGRAVITY_RECEIPT_OWNER_MISMATCH", "Delivery does not belong to this sending conversation");
  if (request.surface === "desktop") {
    checkMessageRoute(record, identity, rootPolicy);
    if (!readOnly && path.relative(record.cwd, fs.realpathSync.native(request.cwd))) throw preflightFailure("ANTIGRAVITY_RECEIPT_OWNER_MISMATCH", "Different native recipient directory");
  } else if(portLease())regularRoute(identity,record.cwd,record.conversationId);
  else sameCwd(identity.cwd, record.cwd);
  return record;
}

function accountUnboundReceipt(record) {
  const recovered = record.status === "reply_received" || record.result?.status === "reply_received" || record.replyObservation?.status === "reply_received";
  const status = recovered ? "unknown" : record.status;
  const { response, reply, ...originalResult } = record.result ?? {};
  return { ...record, status,
    result: recovered ? { conversationId: record.conversationId, surface: "desktop", status, completed: false } : originalResult,
    replyObservation: { status: "unavailable", code: "ANTIGRAVITY_RECEIPT_ACCOUNT_UNBOUND", source: "native-transcript", retrySafe: false,
      reason: "The original delivery did not record its sending account. Recovered reply text is withheld; retain the original receipt and do not resend." } };
}

function handoff(prompt, identity) {
  return `[Agent handoff from ${identity.provider} conversation ${identity.id}. Native Antigravity permissions remain in effect.]\n\n${prompt}`;
}

const server = new McpServer({ name: "antigravity-bridge", version }, { instructions: "Choose Antigravity Desktop or CLI explicitly. Start a native Desktop conversation in its dedicated project with start_antigravity_desktop_conversation, or create an independent CLI session in a selected local project with start_antigravity_cli_session. For an existing conversation, use the exact directory, conversation and project returned by the list. No pairing is needed. The optional linked tools still work for saved pairs. Preserve the request ID and read_antigravity_delivery before retrying. An accepted message is not a reply. Native tool permissions remain in effect. Antigravity Desktop can reach Codex or Claude through agent-bridge." });

function register(name, description, inputSchema, readOnly, handler) {
  server.registerTool(name, { description, inputSchema, annotations: { readOnlyHint: readOnly, destructiveHint: !readOnly, idempotentHint: true, openWorldHint: !readOnly } }, async (args, extra) => {
    const options = { component: "antigravity-bridge", operation: name, requestId: args.requestId, conversationId: args.conversationId, readOnly };
    try {
      const value = await reload.run(async () => {
        if(portLease()&&caller==="claude")checkArguments(args);
        if (name==="start_antigravity_desktop_conversation" || (name === "send_to_antigravity_conversation" && args.surface === "desktop")
            || name === "send_to_linked_antigravity_conversation") {
          const { runDesktopTool } = await import("./desktop-resident.mjs");
          if (caller === "claude") {
            const origin = requireClaudeSenderContext(await readClaudeSenderContext({account:readClaudeAccountContext()}));
            if(origin.surface==="cli") return runDesktopTool("claude-cli", "antigravity", () => handler(args, extra), origin);
          }
          return runDesktopTool(caller, "antigravity", () => handler(args, extra));
        }
        return handler(args, extra);
      });
      const failure = antigravityDeliveryError(value);
      if (failure) return withBridgeDiagnostic({ ...result(value), isError: true }, failure, { ...options, readOnly: false, msgId: value.result?.msgId });
      if (value?.desktop?.available === false) return withBridgeDiagnostic({ ...result(value), isError: true }, { diagnostic: value.desktop.diagnostic }, options);
      return result(value);
    } catch (error) {
      const diagnostic = bridgeDiagnostic(error, options);
      return withBridgeDiagnostic({ ...result({ error: diagnostic.reason, code: diagnostic.code, deliveryState: error.deliveryState ?? diagnostic.deliveryState }), isError: true }, { diagnostic }, options);
    }
  });
}

register("antigravity_bridge_status", "Inspect native sidecar connectivity and supported inbound/outbound routes without sending prompts. Outbound readiness must be checked with agent_bridge_status inside Antigravity Desktop.", {}, true, async () => {
  let desktop;
  try { desktop = await callAntigravityDesktop({ operation: "status" }, { timeoutMs: 5000 }); }
  catch (cause) {
    const error = Object.assign(new Error("The native Antigravity sidecar could not be reached. This does not prove that the App is closed. Inspect its codex-bridge sidecar configuration and include the diagnostic in the report; do not open a chat to load the relay."), { code: "ANTIGRAVITY_SIDECAR_UNAVAILABLE", phase: cause.phase ?? "connect", cause });
    const diagnostic = bridgeDiagnostic(error, { component: "antigravity-bridge", operation: "antigravity_bridge_status", readOnly: true });
    desktop = { available: false, code: diagnostic.code, reason: diagnostic.reason, diagnostic };
  }
  return {
    version,
    caller: caller ?? "unconfigured",
    desktop,
    cli: { transport: "stream-json", activeSessions: ownedSessions.size, permissionPolicy: "native-unchanged", interactiveTerminalAttachment: false },
    outbound: {
      supported: true,
      server: "agent-bridge",
      surface: "desktop",
      targets: ["codex-desktop", "claude-desktop"],
      scope: "exact-native-desktop-conversations",
      linkedDesktop: caller === "codex" && desktop.linkedProtocol === linkProtocol,
      readiness: "not_checked",
      statusTool: "agent_bridge_status",
      cliSupported: false,
      automaticReplyForwarding: false,
    },
  };
});

// The host supplies the Codex caller and turn. A client cannot supply a source
// thread, infer a link from a project name or import an unrelated receipt.
if (caller === "codex") {
  const pairedSender = async extra => {
    const identity = await sender(extra, true);
    demand(identity.provider === "codex" && identity.turnId && ["prompting", "bypass"].includes(identity.mode),
      "Linked calls require an active Codex Desktop turn");
    return identity;
  };
  async function inspectOrigin(identity, link) {
    const accounts = requireBridgeAccounts(readBridgeAccounts());
    demand(accounts.codex === identity.accountFingerprint, "Codex account changed during native verification");
    const check = () => { assertAccountIdentity(accounts); requireCurrentPair(link, identity, rootPolicy); };
    const query = async (operation, args) => {
      const response = await senderRelay.requestDesktop(operation, args, { accountContext: accounts, beforeSend: check });
      check();
      return response.result;
    };
    const { projects } = await query("list_projects", {});
    const inventory = await query("list_threads", { limit: 50 });
    const rows = [...(inventory.threads ?? []), ...(inventory.pinnedThreads ?? [])].filter(t => t.id === identity.id);
    for (const row of rows) assertNativeCodex(projects, row, link, rootPolicy, true);
    const task = await query("read_thread", { threadId: identity.id, hostId: "local", turnLimit: 1, includeOutputs: false, maxOutputCharsPerItem: 1 });
    assertNativeCodex(projects, task.thread, link, rootPolicy);
    demand(task.turns?.[0]?.id === identity.turnId, "The active native Codex turn changed");
  }
  async function pairedRequest(operation, args, extra, identity) {
    const link = routeFor(identity, args.conversationId, rootPolicy, args.cwd);
    const dest = link.antigravity;
    messageRoute(identity.cwd, dest.cwd, rootPolicy);
    if (args.projectId !== undefined) demand(args.projectId === dest.projectId, "Antigravity project ID changed");
    const { turnId, ...owner } = identity;
    const tagged = { ...owner, projectId: link.codex.projectId, link: stamp(link) };
    const confirm = async () => {
      const current = await pairedSender(extra);
      demand(isDeepStrictEqual(current, identity), "Original Codex thread, turn, account or permissions changed");
      requireCurrentPair(link, current, rootPolicy);
    };
    const status = await callAntigravityDesktop({ operation: "status" }, { timeoutMs: 5000 });
    demand(status.available === true && status.linkedProtocol === linkProtocol, "This native sidecar does not support linked conversations");
    const { instanceId } = await callAntigravityDesktop({ operation: "fleet-status" }, { timeoutMs: 5000 });
    demand(typeof instanceId === "string" && instanceId.length === 36, "Missing native sidecar identity");
    const target = { instanceId, conversationId: dest.id, expectedProjectId: dest.projectId, cwd: dest.cwd, sender: tagged };
    const call = (op, fields = {}) => callAntigravityDesktop({ ...target, operation: op, ...fields });
    await inspectOrigin(identity, link);
    let sending = false;
    try {
      if (operation !== "linked-receipt") {
        const row = await call("linked-inspect");
        assertNativeAntigravity(row, link, rootPolicy);
        await confirm();
        if (operation === "linked-inspect") return row;
        // The sidecar returns duplicate receipts before it checks idle state on a new dispatch.
      } else await confirm();
      const fields = { requestId: args.requestId };
      if (operation === "linked-send") {
        demand(args.prompt.trim() && !args.prompt.includes("\0"), "A nonempty message is required");
        fields.prompt = handoff("[Desktop request " + args.requestId + "]\n" + args.prompt, identity);
        demand(fields.prompt.length <= 30000, "Message is too long after adding the original sender");
        sending = true;
      }
      const receipt = await call(operation, fields);
      demand(receipt?.requestId === args.requestId && receipt.surface === "desktop"
        && receipt.conversationId === dest.id && receipt.cwd === dest.cwd && isDeepStrictEqual(receipt.sender, tagged)
        && (!receipt.nativeObservation || receipt.nativeObservation.projectId === dest.projectId),
        "Invalid linked delivery ownership");
      await confirm();
      return receipt;
    } catch (error) {
      if (sending && !error.diagnostic) {
        error.deliveryState = "unknown";
        error.phase = "receipt";
      }
      throw error;
    }
  }
  register("list_linked_antigravity_conversations",
    "Verify only the Antigravity Desktop conversations explicitly paired with this Codex Desktop chat across projects. Use the returned IDs and destination cwd.",
    {}, true, async (_, extra) => {
      const identity = await pairedSender(extra);
      const results = [];
      for (const link of linksFor("codex", identity.id)) {
        if (link.account !== identity.accountFingerprint) continue;
        try {
          results.push(await pairedRequest("linked-inspect", { conversationId: link.antigravity.id }, extra, identity));
        } catch (error) {
          results.push({ status: "unavailable", code: error.code ?? "DESKTOP_LINK_UNVERIFIED", reason: error.message });
        }
      }
      return results;
    });
  register("send_to_linked_antigravity_conversation",
    "Send one user-authorized message to the selected Antigravity Desktop conversation in its own project. Use list_linked_antigravity_conversations first. Keep the requestId. Never resend automatically.",
    { ...schema, conversationId: z.string().uuid(), projectId: z.string().uuid() }, false,
    async (args, extra) => pairedRequest("linked-send", args, extra, await pairedSender(extra)));
  register("read_linked_antigravity_delivery",
    "Read an original paired Desktop receipt and correlated reply from this exact sending Codex chat. This does not send anything. Acceptance alone does not prove a reply.",
    { requestId: z.string().uuid(), conversationId: z.string().uuid() }, true,
    async (args, extra) => pairedRequest("linked-receipt", args, extra, await pairedSender(extra)));
}

register("list_antigravity_conversations", "List exact native Desktop recipients across projects or owned CLI sessions. Desktop results include the recipient cwd and projectId.", { surface: z.enum(["desktop", "cli"]) }, true, async ({ surface }, extra) => {
  const identity = await sender(extra);
  const records = surface === "desktop" ? await callAntigravityDesktop({ operation: "list" }) : [...sessions.values()].map((entry) => ({ ...entry.session.read(), sender: entry.sender }));
  if (surface === "desktop") {
    messageRoute(identity.cwd, identity.cwd, rootPolicy);
    return records.filter(row => {
      try {
        if (row.surface !== "desktop" || !row.projectId || !row.conversationId) return false;
        if(portLease())checkLink(identity.provider,"antigravity",identity,row);
        regularRoute(identity, row.cwd, row.conversationId);
        return true;
      } catch { return false; }
    });
  }
  return records.filter((record) => {
    try { if(portLease())regularRoute(identity,record.cwd,record.conversationId);else sameCwd(identity.cwd, record.cwd); return surface !== "cli" || sameSender(record.sender, identity); }
    catch { return false; }
  });
});

async function dedicatedCall({requestId,prompt,conversationId=null,projectId},extra) {
  const identity=await sender(extra);
  const bound=sidecarProject(identity);
  const route=await callAntigravityDesktop({operation:"native-project",sender:identity});
  const live=await sender(extra);
  if(!sameSender(identity,live) || (projectId && projectId!==bound.projectId) ||
     route.projectId!==bound.projectId || route.digest!==bound.digest ||
     !isDeepStrictEqual(sidecarProject(live),bound))
    throw preflightFailure("ANTIGRAVITY_PROJECT_SCOPE_INVALID","The native sender or dedicated project changed.");
  const receipt=await callAntigravityDesktop({operation:"native-conversation",...route,requestId,
    conversationId,sender:live,prompt:handoff(prompt,live)});
  try {
    const current=await sender(extra);
    if(!sameSender(live,current))throw preflightFailure("ANTIGRAVITY_SENDER_CHANGED","Sending conversation changed.");
    owns(receipt,current,{requestId,surface:"desktop"},true);
    matchDedicated(receipt,current);
    return {...receipt,projectId:bound.projectId};
  } catch (error) { error.deliveryState="unknown"; error.retrySafe=false; throw error; }
}

register("start_antigravity_desktop_conversation",
  "Start a native Antigravity Desktop conversation in the receiver's dedicated project. Read the receipt with the same request ID. Never substitute a CLI session.",
  {requestId:z.string().uuid(),prompt:z.string().min(1).max(29000)},false,dedicatedCall);

register("send_to_antigravity_conversation", "Send one message to an existing conversation. Use the destination folder and project ID for Desktop. Only a conversation in the receiver's own dedicated project may omit cwd. Keep the request ID for delivery checks.",
  {...schema,cwd:z.string().min(1).optional(),surface:z.enum(["desktop","cli"]),projectId:z.string().uuid().optional(),conversationId:z.string().uuid()},false,async(args,extra)=>{
  if(!args.cwd){
    if(args.surface!=="desktop"||!args.projectId)throw preflightFailure("ANTIGRAVITY_PROJECT_SCOPE_INVALID","Specify a directory or the exact dedicated Desktop project ID.");
    return dedicatedCall(args,extra);
  }
  const identity = await sender(extra);
  const route = args.surface === "desktop" ? regularRoute(identity, args.cwd, args.conversationId) : null;
  const cliRoute=!route && portLease()?regularRoute(identity,args.cwd,args.conversationId):null;
  const cwd = route?.receiver ?? cliRoute?.receiver ?? sameCwd(identity.cwd, args.cwd);
  const prompt = handoff(args.prompt, identity);
  if (args.surface === "desktop" && (prompt.length > 30000 || prompt.includes("\0"))) throw preflightFailure("ANTIGRAVITY_PROMPT_INVALID", "Desktop handoff must fit within 30000 characters and contain no NUL");
  if (args.surface === "desktop") {
    const cross = Boolean(path.relative(route.sender, route.receiver));
    let owner = identity;
    if (cross || args.projectId !== undefined) {
      const records = await callAntigravityDesktop({ operation: "list" });
      const matches = records.filter(row => row.surface === "desktop" && row.conversationId === args.conversationId);
      if (matches.length !== 1 || matches[0].projectId !== args.projectId || !args.projectId ||
          !isDeepStrictEqual(regularRoute(identity, matches[0].cwd, args.conversationId), route))
        throw preflightFailure("ANTIGRAVITY_PROJECT_SCOPE_INVALID", "Use the exact conversation, project ID and destination directory from the Desktop list");
      if (cross) owner = { ...identity, desktopRoute: { ...route, conversationId: args.conversationId, projectId: args.projectId } };
    }
    const live = await sender(extra);
    if (!sameSender(identity, live) || !isDeepStrictEqual(regularRoute(live, args.cwd, args.conversationId), route)) {
      throw preflightFailure("ANTIGRAVITY_SENDER_CHANGED", "Sender or destination changed before Desktop delivery");
    }
    const receipt = await callAntigravityDesktop({ operation: "send", ...args, cwd, prompt, sender: owner, expectedProjectId: args.projectId });
    try {
      const current = await sender(extra);
      if (!sameSender(current, identity)) throw preflightFailure("ANTIGRAVITY_SENDER_CHANGED", "Sender changed while inspecting the native delivery receipt");
      owns(receipt, current, args);
      if (!isDeepStrictEqual(receipt.sender?.desktopRoute, owner.desktopRoute)) throw preflightFailure("ANTIGRAVITY_RECEIPT_OWNER_MISMATCH", "The returned route does not match the request");
      return Object.hasOwn(receipt.sender, "accountFingerprint") ? receipt : accountUnboundReceipt(receipt);
    } catch (error) {
      error.phase = "receipt";
      error.deliveryState = "unknown";
      throw error;
    }
  }
  const entry = sessions.get(args.conversationId);
  if (!entry || !sameSender(entry.sender, identity)) throw preflightFailure("ANTIGRAVITY_SESSION_OWNER_MISMATCH", "CLI session is not owned by this sender and bridge process");
  sameCwd(cwd, entry.session.read().cwd);
  return deliveries.dispatch({ ...args, cwd, sender: identity, prompt }, async () => {
    const current = await sender(extra);
    if(cliRoute) {
      if(!isDeepStrictEqual(regularRoute(current,args.cwd,args.conversationId),cliRoute))throw preflightFailure("ANTIGRAVITY_SENDER_CHANGED","Project changed during delivery");
    } else sameCwd(cwd, current.cwd);
    if (!sameSender(current, identity)) throw preflightFailure("ANTIGRAVITY_SENDER_CHANGED", "Sender changed before delivery");
    return entry.session.send(prompt);
  }, { component: "antigravity-bridge", operation: "send_to_antigravity_conversation" });
});

register("start_antigravity_cli_session", "Create a new bridge-owned Antigravity CLI streaming session for new work in the chosen project; sends the initial prompt and returns a durable delivery receipt.", schema, false, async (args, extra) => {
  const identity = await sender(extra);
  const cliRoute=portLease()?regularRoute(identity,args.cwd):null;
  const cwd = cliRoute?.receiver ?? sameCwd(identity.cwd, args.cwd);
  if (ownedSessions.size >= 4) throw preflightFailure("ANTIGRAVITY_SESSION_CAPACITY", "At most four CLI sessions may be open in one bridge");
  return deliveries.dispatch({ ...args, cwd, sender: identity, surface: "cli" }, async () => {
    if (ownedSessions.size >= 4) throw preflightFailure("ANTIGRAVITY_SESSION_CAPACITY", "CLI session capacity reached");
    startingSessions++;
    let reserved = true;
    let session;
    let sending = false;
    try {
      const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(?:CODEX_|CLAUDE|ANTHROPIC_|MCP_)/i.test(name)));
      session = new AntigravityCliSession({ cwd, env });
      trackSession(session);
      const started = await session.start();
      if (session.exited || sessions.has(started.conversationId))
        throw preflightFailure("ANTIGRAVITY_SESSION_CHANGED", "The CLI session closed or its identity is already in use.");
      deliveries.identify(args.requestId, started.conversationId);
      sessions.set(started.conversationId, { session, sender: identity });
      startingSessions--;
      reserved = false;
      const current = await sender(extra);
      if(cliRoute) {
        if(!isDeepStrictEqual(regularRoute(current,args.cwd),cliRoute))throw preflightFailure("ANTIGRAVITY_SENDER_CHANGED","Project changed during creation");
      } else sameCwd(cwd, current.cwd);
      if (!sameSender(current, identity)) throw preflightFailure("ANTIGRAVITY_SENDER_CHANGED", "Sender changed before delivery");
      sending = true;
      return await session.send(handoff(args.prompt, identity));
    } catch (error) {
      if (!sending) {
        error.code ??= "ANTIGRAVITY_CLI_START_FAILED";
        error.phase ??= "startup";
        error.deliveryState = "not_sent";
      }
      // Retain the handle through real exit even when initialization failed
      // or the tool stopped observing a turn that has not finished.
      session?.retire();
      throw error;
    } finally {
      if (reserved) startingSessions--;
    }
  }, { component: "antigravity-bridge", operation: "start_antigravity_cli_session" });
});

register("read_antigravity_delivery", "Read the original receipt without resending. Desktop accepted means native acceptance; reply_received requires a final reply correlated to the original message and execution.", { surface: z.enum(["desktop", "cli"]), requestId: z.string().uuid() }, true, async (args, extra) => {
  const identity = await sender(extra);
  const record = args.surface === "desktop" ? await callAntigravityDesktop({ operation: "receipt", requestId: args.requestId, sender: identity }) : deliveries.read(args.requestId);
  if(portLease()&&record?.cwd)checkLink(identity.provider,"antigravity",identity,record);
  owns(record, identity, args, true);
  if (args.surface !== "desktop") return record;
  const observed = record.sender.nativeProject ? record : Object.hasOwn(record.sender, "accountFingerprint") ? await observeAntigravityDelivery(record) : accountUnboundReceipt(record);
  const current = await sender(extra);
  if (!sameSender(current, identity)) throw preflightFailure("ANTIGRAVITY_SENDER_CHANGED", "Sender changed while inspecting the original delivery");
  return owns(observed, current, args, true);
});

register("close_antigravity_cli_session", "Close an idle bridge-owned CLI session belonging to the caller.", { conversationId: z.string().uuid() }, false, async ({ conversationId }, extra) => {
  const identity = await sender(extra);
  const entry = sessions.get(conversationId);
  if (!entry || !sameSender(entry.sender, identity)) throw preflightFailure("ANTIGRAVITY_SESSION_OWNER_MISMATCH", "CLI session is not owned by this sender");
  if(portLease())regularRoute(identity,entry.session.read().cwd,args.conversationId);
  else sameCwd(identity.cwd, entry.session.read().cwd);
  if (entry.session.awaitingResult || ["running", "starting"].includes(entry.session.read().status)) throw preflightFailure("ANTIGRAVITY_SESSION_BUSY", "Wait for the active CLI delivery before closing");
  const closed = await entry.session.close();
  return { closed: closed.status !== "closing", conversationId, status: closed.status };
});

let stopping = false;
async function stop() {
  if (stopping) return;
  stopping = true;
  const results = await Promise.allSettled([...ownedSessions].map(session => session.drain()));
  try { await stopProcessInspectors(); }
  finally { await server.close(); }
  return ownedSessions.size === 0 && results.every(result => result.status === "fulfilled" && result.value === true);
}
await server.connect(new StdioServerTransport());
const shutdown = exitWhenClientCloses({ busy: () => startingSessions || deliveries.active.size ? "Antigravity deliveries are still active" : null, stop });
for (const signal of ["SIGINT", "SIGTERM"]) process.once(signal, () => { void shutdown.close(signal); });
reload.listen();
