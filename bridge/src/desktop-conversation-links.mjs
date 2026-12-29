import { binding } from "./public-binding.mjs";
// Explicit, revocable Desktop conversation pairs. A pair authorizes messages and
// their own receipts. It never grants access to a project tree or a chat history.
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { readCodexAccountContext } from "./codex-account-context.mjs";
import { createHardenedRootPolicy } from "./hardened-root-policy.mjs";

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const digest = /^[0-9a-f]{64}$/;
const home = binding.codexHome;
const linkHome = path.join(home, "antigravity-bridge");
export const linkFile = path.join(linkHome, "ConversationLinks.json");
export const linkProtocol = "desktop-pair-v1";
const fingerprint = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const keys = (value, names) => value && typeof value === "object" && !Array.isArray(value)
  && isDeepStrictEqual(Object.keys(value).sort(), [...names].sort());
export function demand(ok, reason) {
  if (!ok) throw Object.assign(new Error(reason), {
    code: "DESKTOP_LINK_UNVERIFIED", phase: "scope", deliveryState: "not_sent"
  });
}
export function stableDirectory(input) {
  demand(process.platform === "win32" && typeof input === "string" && /^[A-Za-z]:[\\/]/.test(input)
    && !input.slice(2).includes(":") && !input.includes("\0"), "A local Windows project folder is required");
  const cwd = fs.realpathSync.native(input);
  const stat = fs.lstatSync(cwd, { bigint: true });
  demand(/^[A-Za-z]:\\/.test(cwd) && cwd !== path.parse(cwd).root && stat.isDirectory()
    && !stat.isSymbolicLink() && stat.ino > 0n, "Project folder identity is unavailable");
  const directoryKey = fingerprint([stat.dev, stat.ino, stat.birthtimeNs].map(String));
  return { cwd, directoryKey };
}
export function verifyStorage() {
  demand(process.platform === "win32", "A local Windows Codex profile is required");
  for (let dir = linkHome; ; dir = path.dirname(dir)) {
    const s = fs.lstatSync(dir, { throwIfNoEntry: dir !== linkHome });
    if (s) demand(s.isDirectory() && !s.isSymbolicLink() &&
      dir.toLowerCase() === fs.realpathSync.native(dir).toLowerCase(), "The local conversation registry was redirected");
    if (path.dirname(dir) === dir) break;
  }
}
export function activeAccount() {
  verifyStorage();
  const result = readCodexAccountContext({ root: home });
  demand(result.status === "verified" && digest.test(result.fingerprint),
    "A verified local Codex account is required for linked conversations");
  return result.fingerprint;
}
function validEnd(end) {
  return keys(end, ["id", "projectId", "cwd", "directoryKey"]) && uuid.test(end.id)
    && uuid.test(end.projectId) && digest.test(end.directoryKey) && typeof end.cwd === "string"
    && /^[A-Za-z]:\\/.test(end.cwd) && !end.cwd.slice(2).includes(":") && path.normalize(end.cwd) === end.cwd && !end.cwd.includes("\0");
}
export function validateRegistry(data) {
  demand(keys(data, ["schemaVersion", "links"]) && data.schemaVersion === 1
    && Array.isArray(data.links) && data.links.length <= 1024, "Unsupported conversation registry");
  const ids = new Set(), pairs = new Set();
  for (const link of data.links) {
    demand(keys(link, ["id", "account", "codex", "antigravity"]) && uuid.test(link.id)
      && digest.test(link.account) && validEnd(link.codex) && validEnd(link.antigravity),
      "Invalid link or missing conversation identity");
    const pair = (link.codex.id + "/" + link.antigravity.id).toLowerCase();
    demand(!ids.has(link.id.toLowerCase()) && !pairs.has(pair), "Duplicate conversation link");
    ids.add(link.id.toLowerCase());
    pairs.add(pair);
  }
  return data;
}

export function registryText() {
  verifyStorage();
  const entry = fs.lstatSync(linkFile, { throwIfNoEntry: false, bigint: true });
  if (!entry) return null;
  const valid = s => s.isFile() && !s.isSymbolicLink() && s.nlink === 1n
    && s.size > 0n && s.size <= 1048576n && s.dev === entry.dev && s.ino === entry.ino
    && s.size === entry.size && s.ctimeNs === entry.ctimeNs && s.mtimeNs === entry.mtimeNs;
  demand(valid(entry) && fs.realpathSync.native(linkFile) === linkFile, "Unsafe conversation registry");
  const fd = fs.openSync(linkFile, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  try {
    demand(valid(fs.fstatSync(fd, { bigint: true })), "Registry changed while opening");
    const raw = Buffer.alloc(Number(entry.size) + 1);
    let offset = 0;
    while (offset < raw.length) {
      const n = fs.readSync(fd, raw, offset, raw.length - offset, offset);
      if (!n) break;
      offset += n;
    }
    demand(offset === Number(entry.size) && valid(fs.fstatSync(fd, { bigint: true }))
      && valid(fs.lstatSync(linkFile, { bigint: true })), "Registry changed during verification");
    return raw.subarray(0, offset).toString("utf8");
  } finally { fs.closeSync(fd); }
}
export function readRegistry() {
  const raw = registryText();
  return raw === null ? { schemaVersion: 1, links: [] } : validateRegistry(JSON.parse(raw));
}
export function linksFor(provider, id) {
  demand(["antigravity", "codex"].includes(provider) && uuid.test(id), "Expected a Desktop conversation ID");
  return readRegistry().links.filter(link => link[provider].id === id);
}
export function assertEnd(end, cwd, policy, label) {
  const current = stableDirectory(cwd);
  demand(current.directoryKey === end.directoryKey && !path.relative(current.cwd, end.cwd),
    label + " changed its assigned folder or the folder was replaced");
  policy.assert(current.cwd, label);
  return current;
}
export function checkPair(link, policy = createHardenedRootPolicy()) {
  validateRegistry({ schemaVersion: 1, links: [link] });
  demand(link.account === activeAccount(), "The linked account is no longer active");
  for (const name of ["codex", "antigravity"]) assertEnd(link[name], link[name].cwd, policy, name + " project");
  demand(path.relative(link.codex.cwd, link.antigravity.cwd), "Use ordinary tools for one project");
  return link;
}
export function routeFor(identity, recipientId, policy, suppliedCwd) {
  const source = identity?.provider;
  const target = source === "codex" ? "antigravity" : "codex";
  const matches = linksFor(source, identity.id).filter(link => link[target].id === recipientId);
  demand(matches.length === 1, "No owner-designated link for this exact pair of Desktop conversations");
  const link = checkPair(matches[0], policy);
  if (source === "codex") demand(identity.accountFingerprint === link.account, "Codex account changed");
  else demand(identity.surface === "desktop" && identity.projectId === link.antigravity.projectId
    && identity.conversationId === identity.id && digest.test(identity.permissionFingerprint)
    && ["prompting", "bypass"].includes(identity.mode), "Expected verified Antigravity Desktop project and permissions");
  assertEnd(link[source], identity.cwd, policy, "Sending project");
  if (suppliedCwd !== undefined) assertEnd(link[target], suppliedCwd, policy, "Destination project");
  return link;
}
export function requireCurrentPair(link, identity, policy) {
  const other = identity.provider === "codex" ? "antigravity" : "codex";
  const current = routeFor(identity, link[other].id, policy, link[other].cwd);
  demand(isDeepStrictEqual(current, link), "Conversation link was revoked or changed");
  return current;
}
export function stamp(link) {
  return { protocol: linkProtocol, linkId: link.id, binding: fingerprint(link) };
}
export function assertStamp(value, link) {
  demand(isDeepStrictEqual(value, stamp(link)), "This receipt belongs to a different or revoked link");
}
export function assertNativeAntigravity(row, link, policy) {
  const dest = link.antigravity;
  demand(row?.conversationId === dest.id && row.surface === "desktop" && row.projectId === dest.projectId,
    "The registered Antigravity conversation or project changed");
  assertEnd(dest, row.cwd, policy, "Antigravity conversation");
}
export function assertNativeCodex(projects, thread, link, policy, fromList = false) {
  const dest = link.codex;
  demand(Array.isArray(projects), "Local Codex project inventory is unavailable");
  const hits = projects.filter(p => p.projectId === dest.projectId);
  demand(hits.length === 1 && hits[0].projectKind === "local" && hits[0].hostId === "local",
    "The selected Codex project is unavailable or ambiguous");
  assertEnd(dest, hits[0].path, policy, "Codex project");
  const sameFolder = projects.filter(p => {
    if (p.projectKind !== "local" || p.hostId !== "local") return false;
    try { return stableDirectory(p.path).directoryKey === dest.directoryKey; } catch { return false; }
  });
  demand(sameFolder.length === 1 && sameFolder[0].projectId === dest.projectId,
    "The linked project directory does not uniquely identify one local Codex project");
  demand(thread?.id === dest.id && thread.kind === "codex" && thread.hostId === "local"
    && (!fromList && thread.projectId === undefined || thread.projectId === dest.projectId),
    "The selected Codex task does not belong to the linked local project");
  assertEnd(dest, thread.cwd, policy, "Codex task");
}
