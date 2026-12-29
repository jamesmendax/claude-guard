#!/usr/bin/env node
import { binding as bridgeSettings } from "./public-binding.mjs";
import { sidecarProject, matchDedicated, nativeConversation } from "./antigravity-project.mjs";
import { sameLiveSender, ownsClaudeDesktopReceipt } from "./antigravity-deliveries.mjs";
import { checkLink } from "./agent-projects.mjs";
import { leaseFor as getGuardLease } from "./guard-service.mjs";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";
import { createHardenedRootPolicy } from "./hardened-root-policy.mjs";
import { routeFor, requireCurrentPair, assertNativeAntigravity, assertStamp, demand, linkProtocol } from "./desktop-conversation-links.mjs";
import { randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";
import { antigravityBridgeDirectory, serveAntigravityDesktop } from "./antigravity-ipc.mjs";
import { AntigravityDeliveries, checkMessageRoute, messageRoute } from "./antigravity-deliveries.mjs";
import { listAntigravityConversations, observeAntigravityDelivery, runAgentApi, sanitizeAntigravityMetadata } from "./antigravity-desktop.mjs";
import { exitForVersionRequest } from "./cli-version.mjs";
import { readProcessAncestry } from "./claude-sender-context.mjs";
import { recheckCheckoutScope } from "./project-scope.mjs";
import { HUMAN_SENDER, humanDeliveryInput, humanReceipt, humanWorkspace } from "./antigravity-human.mjs";

export async function createAntigravityParentGuard({ parentPid = process.ppid, inspect = readProcessAncestry } = {}) {
  if (!Number.isSafeInteger(parentPid) || parentPid <= 1 || parentPid > 0xffffffff) throw new Error("Antigravity sidecar parent is unavailable; relaunch it from the native app");
  const read = async () => {
    const rows = await inspect({ parentPid, maxDepth: 1 });
    const row = rows?.[0];
    return rows?.length === 1 && row?.pid === parentPid && typeof row.processStart === "string" && row.processStart ? { pid: row.pid, processStart: row.processStart } : null;
  };
  let initial;
  try { initial = await read(); } catch {}
  if (!initial) throw new Error("Antigravity sidecar parent is unavailable; relaunch it from the native app");
  let unavailable = false;
  let pending;
  return async () => {
    if (!unavailable) {
      pending ??= (async () => {
        try {
          const current = await read();
          unavailable = !current || current.pid !== initial.pid || current.processStart !== initial.processStart;
        } catch { unavailable = true; }
      })();
      await pending;
      pending = undefined;
    }
    if (unavailable) throw Object.assign(new Error("Antigravity sidecar parent exited or changed; relaunch it from the native app"), { deliveryState: "not_sent" });
  };
}

export async function startAntigravitySidecar({ directory = antigravityBridgeDirectory(), env = process.env, createParentGuard = createAntigravityParentGuard, serve = serveAntigravityDesktop, parentCheckIntervalMs = 5000, onParentLost = () => {}, list = listAntigravityConversations, runNative = runAgentApi, observeDelivery = observeAntigravityDelivery, projectRead } = {}) {
  if (!env.ANTIGRAVITY_AGENTAPI_EXE || !env.ANTIGRAVITY_LS_ADDRESS) throw new Error("Antigravity must launch this sidecar. Do not run it as a replacement app server.");
  const assertParent = await createParentGuard();
  const instanceId = randomUUID();
  const pairedPolicy = createHardenedRootPolicy(env);
  const deliveries = new AntigravityDeliveries(path.join(directory, "desktop-deliveries"));
  const sending = new Set();
  let sidecar;
  let timer;
  let closing;
  let closed = false;
  let parentLost = false;
  const close = () => {
    closed = true;
    clearTimeout(timer);
    return closing ??= Promise.resolve().then(async()=>{
      try { await deliveries.drain(); } finally { await sidecar?.close(); }
    });
  };
  const checkParent = async () => {
    try { await assertParent(); }
    catch (error) {
      if (!parentLost) { parentLost = true; void close().then(onParentLost); }
      throw error;
    }
  };
  const lease=process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href ? getGuardLease("antigravity-sidecar.mjs") : null;
  const handleRequest=async (request) => {
    if(closed) throw Object.assign(new Error("The native receiver is stopping"),{deliveryState:"not_sent"});
    await checkParent();
    if (!request || typeof request !== "object") throw new Error("Invalid sidecar request");
    if (request.instanceId !== undefined && request.instanceId !== instanceId) throw Object.assign(new Error("The selected Antigravity sidecar changed"), { deliveryState: "not_sent" });
    if (request.operation === "fleet-status") return { instanceId };
    if (request.operation === "status") return { available: true, transport: "native-agentapi", permissionPolicy: "native-unchanged", humanDispatchVersion: 1, linkedProtocol: linkProtocol };
    if (request.operation==="native-project") {
      return {instanceId,...sidecarProject(request.sender,projectRead)};
    }
    if (request.operation==="native-conversation") {
      demand(request.instanceId===instanceId,"The native desktop receiver changed.");
      return nativeConversation({request,deliveries,read:projectRead,runNative,checkParent,env,sending});
    }
    demand(!request.sender?.nativeProject,"Use native-conversation for the original dedicated project.");
    if (["linked-inspect", "linked-send", "linked-receipt"].includes(request.operation)) {
      const { operation, sender, conversationId, requestId } = request;
      demand(sender?.provider === "codex" && request.instanceId === instanceId,
        "A paired call requires the original Desktop sender and live sidecar");
      messageRoute(sender.cwd, request.cwd, pairedPolicy);
      const link = routeFor(sender, conversationId, pairedPolicy, request.cwd);
      assertStamp(sender.link, link);
      demand(sender.projectId === link.codex.projectId && ["prompting", "bypass"].includes(sender.mode)
        && typeof sender.permissionProfile === "string" && typeof sender.approvalPolicy === "string"
        && typeof sender.approvalsReviewer === "string", "Missing linked Codex project or approval evidence");
      const destination = link.antigravity;
      demand(request.expectedProjectId === destination.projectId && request.cwd === destination.cwd,
        "Unexpected Antigravity destination project");
      const validate = async () => {
        await checkParent();
        requireCurrentPair(link, sender, pairedPolicy);
      };
      const inspect = async () => {
        await validate();
        const matches = (await list({ surface: "desktop", limit: 1000 })).filter(item => item.conversationId === conversationId);
        demand(matches.length === 1, "The registered Antigravity Desktop conversation is unavailable or ambiguous");
        assertNativeAntigravity(matches[0], link, pairedPolicy);
        const metadata = sanitizeAntigravityMetadata(await runNative({ command: "metadata", conversationId, env }), conversationId);
        assertNativeAntigravity(metadata, link, pairedPolicy);
        await validate();
        return { conversationId, projectId: destination.projectId, cwd: destination.cwd, surface: "desktop",
          title: matches[0].title ?? null, status: matches[0].status };
      };
      const owned = record => {
        demand(record?.requestId === requestId && record.surface === "desktop"
          && record.conversationId === conversationId && record.cwd === destination.cwd
          && isDeepStrictEqual(record.sender, sender)
          && (!record.nativeObservation || record.nativeObservation.projectId === destination.projectId),
          "Paired receipt does not belong to this sender and exact target");
        return record;
      };
      if (operation === "linked-inspect") return inspect();
      if (operation === "linked-receipt") {
        owned(deliveries.read(requestId));
        await inspect();
        const result = owned(await deliveries.refresh(requestId, observeDelivery));
        await validate();
        return result;
      }
      demand(typeof request.prompt === "string" && request.prompt.trim() && !request.prompt.includes("\0")
        && request.prompt.length <= 30000, "Invalid linked Desktop message");
      // The complete owner and link stamp are part of the regular Desktop
      // digest. The observer and duplicate check therefore use the same bytes.
      const record = await deliveries.dispatch({ requestId, surface: "desktop", conversationId, cwd: destination.cwd,
        sender, prompt: request.prompt }, async () => {
        await validate();
        demand(!sending.has(conversationId), "Another delivery is pending for the linked conversation");
        sending.add(conversationId);
        try {
          return await runNative({ command: "send", conversationId, expectedCwd: destination.cwd, prompt: request.prompt, env,
            beforeDispatch: async observation => {
              demand(observation?.projectId === destination.projectId && observation.status === "ready",
                "The native destination changed or no reliable reply boundary is available");
              await validate();
              deliveries.captureObservation(requestId, observation);
            } });
        } finally { sending.delete(conversationId); }
      });
      return owned(record);
    }
    if (["human-inspect", "human-send", "human-receipt"].includes(request.operation)) {
      const operation = request.operation.slice("human-".length);
      const target = humanDeliveryInput(request, operation);
      if (target.cwd) messageRoute(target.cwd, target.cwd, pairedPolicy);
      if (operation === "receipt") return humanReceipt(deliveries.read(target.requestId), target);
      const inspect = async () => {
        await checkParent();
        const records = (await list({ surface: "desktop", limit: 1000 })).filter((record) => record.conversationId === target.conversationId);
        if (records.length !== 1 || records[0].surface !== "desktop" || humanWorkspace(records[0].cwd) !== target.cwd) throw Object.assign(new Error("Exact Antigravity conversation and workspace are unavailable"), { code: "ANTIGRAVITY_RECIPIENT_MISSING", deliveryState: "not_sent" });
        const record = records[0];
        if (record.status !== "CASCADE_RUN_STATUS_IDLE") throw Object.assign(new Error("Antigravity conversation is busy; no message was sent"), { code: "ANTIGRAVITY_RECIPIENT_BUSY", deliveryState: "not_sent" });
        const metadata = sanitizeAntigravityMetadata(await runNative({ command: "metadata", conversationId: target.conversationId, env }), target.conversationId);
        if (humanWorkspace(metadata.cwd) !== target.cwd || metadata.projectId !== record.projectId) throw Object.assign(new Error("Native Antigravity workspace or project changed"), { code: "ANTIGRAVITY_METADATA_MISMATCH", deliveryState: "not_sent" });
        await checkParent();
        return { ...record, ...metadata, available: true };
      };
      if (operation === "inspect") return inspect();
      return deliveries.dispatch({ ...target, surface: "desktop", sender: HUMAN_SENDER }, async () => {
        await checkParent();
        if (sending.has(target.conversationId)) throw Object.assign(new Error("Another delivery is pending for this conversation"), { deliveryState: "not_sent" });
        sending.add(target.conversationId);
        try {
          await inspect();
          return await runNative({ command: "send", conversationId: target.conversationId, expectedCwd: target.cwd, prompt: target.prompt, env });
        } finally { sending.delete(target.conversationId); }
      });
    }
    if (request.operation === "list") return (await list({ surface: "desktop", limit: 1000 })).filter(row => {
      try { messageRoute(row.cwd, row.cwd); return true; } catch { return false; }
    });
    if (request.operation === "read") {
      const records = await listAntigravityConversations({ surface: "desktop" });
      const record = records.find((item) => item.conversationId === request.conversationId);
      if (!record) throw new Error("Exact Antigravity Desktop conversation not found");
      messageRoute(record.cwd, record.cwd, pairedPolicy);
      const native = sanitizeAntigravityMetadata(await runAgentApi({ command: "metadata", conversationId: request.conversationId, env }), request.conversationId);
      return { ...record, ...native };
    }
    if (request.operation === "receipt") {
      const prior = deliveries.read(request.requestId);
      demand(!prior?.sender?.link, "Use the linked Desktop receipt tool");
      if(prior?.sender?.nativeProject) {
        matchDedicated(prior,request.sender,projectRead);
        const refreshed=await deliveries.refresh(request.requestId,observeDelivery);
        matchDedicated(refreshed,request.sender,projectRead);
        return refreshed;
      }
      if(lease && prior?.sender?.accountFingerprint) {
        demand(sameLiveSender(prior.sender,request.sender) || ownsClaudeDesktopReceipt(prior,request.sender),
          "The receipt must belong to the original sender.");
      }
      if (prior?.surface === "desktop" && prior?.sender?.cwd && !prior.sender.fleet) {
        if(lease)checkLink(prior.sender.provider,"antigravity",prior.sender,prior);
        if (prior.sender.desktopRoute) checkMessageRoute(prior, prior.sender, pairedPolicy);
        else messageRoute(prior.sender.cwd, prior.cwd, pairedPolicy);
      }
      return deliveries.refresh(request.requestId, observeDelivery);
    }
    demand(!request.sender?.link, "Use the linked Desktop operation for a registered pair");
    if (request.operation !== "send" || typeof request.prompt !== "string" || !request.prompt.trim() || request.prompt.length > 30000 || request.prompt.includes("\0")
      || typeof request.cwd !== "string" || !path.isAbsolute(request.cwd) || !request.sender || !["codex", "claude", "antigravity"].includes(request.sender.provider)
      || typeof request.sender.id !== "string" || !request.sender.id) throw new Error("Invalid Antigravity delivery request");
    if(lease)checkLink(request.sender.provider,"antigravity",request.sender,request.cwd);
    const initialRoute = messageRoute(request.sender.cwd ?? request.cwd, request.cwd, pairedPolicy);
    const checkDispatch = () => {
      const current = messageRoute(request.sender.cwd ?? request.cwd, request.cwd, pairedPolicy);
      if(lease)checkLink(request.sender.provider,"antigravity",request.sender,current.receiver);
      demand(isDeepStrictEqual(current, initialRoute), "The sender or destination folder changed before delivery");
      if (request.sender.desktopRoute) {
        checkMessageRoute(request, request.sender, pairedPolicy);
        demand(request.sender.desktopRoute.projectId && request.expectedProjectId === request.sender.desktopRoute.projectId,
          "Missing verified Antigravity project ID");
      } else if (!request.projectScope) {
        demand(!path.relative(current.sender, current.receiver), "A different Desktop folder requires a verified message binding");
      }
    };
    checkDispatch();
    return deliveries.dispatch({ requestId: request.requestId, surface: "desktop", conversationId: request.conversationId, cwd: request.cwd, sender: request.sender, prompt: request.prompt }, async () => {
      await checkParent();
      if (sending.has(request.conversationId)) throw Object.assign(new Error("Another delivery is pending for this conversation"), { deliveryState: "not_sent" });
      sending.add(request.conversationId);
      try { return await runNative({ command: "send", conversationId: request.conversationId, expectedCwd: request.cwd, prompt: request.prompt, env,
        beforeDispatch: (observation) => {
          checkDispatch();
          if (request.expectedProjectId !== undefined && observation?.projectId !== request.expectedProjectId) throw Object.assign(new Error("The selected Antigravity project changed"), { deliveryState: "not_sent" });
          if (request.projectScope) {
            if (request.cwd !== request.projectScope.recipient?.path) throw Object.assign(new Error("The Antigravity worktree does not match the selected checkout"), { deliveryState: "not_sent" });
            recheckCheckoutScope(request.projectScope);
          }
          return deliveries.captureObservation(request.requestId, observation);
        } }); }
      finally { sending.delete(request.conversationId); }
    });
  };
  sidecar=await serve(request=>lease?lease.use(()=>handleRequest(request)):handleRequest(request), { directory });
  try { await checkParent(); } catch (error) { await close(); throw error; }
  const schedule = () => {
    if (closed) return;
    timer = setTimeout(async () => {
      try { await checkParent(); } catch { return; }
      schedule();
    }, parentCheckIntervalMs);
    timer.unref();
  };
  // The Guard dispatcher holds the original Windows parent handle. Do not
  // launch a process inspector on an idle timer. Keep all delivery-time checks.
  if(!lease)schedule();
  return { ...sidecar, close };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  exitForVersionRequest(import.meta.url);
  const guardLease=getGuardLease("antigravity-sidecar.mjs");

  if (process.platform === "win32") {
    const { lstatSync, realpathSync } = await import("node:fs");
    const temp = bridgeSettings.state;
    for (let q = temp; ; q = path.dirname(q)) {
      const stat = lstatSync(q);
      if (!stat.isDirectory() || stat.isSymbolicLink() || path.relative(q, realpathSync.native(q)))
        throw new Error("Antigravity bridge requires the verified local scratch directory");
      if (path.dirname(q) === q) break;
    }
    Object.assign(process.env, { TEMP: temp, TMP: temp, TMPDIR: temp, NODE_DISABLE_COMPILE_CACHE: "1" });
    delete process.env.NODE_COMPILE_CACHE;
  }
  const sidecar = await startAntigravitySidecar({ onParentLost: () => guardLease ? guardLease.stop() : process.exit(0) });
  if(guardLease) guardLease.bind(async()=>{await guardLease.drain(); await sidecar.close();});
  for (const signal of ["SIGINT", "SIGTERM"]) process.once(signal, () => { if(guardLease) void guardLease.stop(); else void sidecar.close().then(() => process.exit(0)); });
}
