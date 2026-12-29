// Desktop messages use exact, independently verified endpoints. This policy
// confers no file access, session creation, transcript access or account rights.
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

function deny(code, message) {
  throw Object.assign(new Error(message), {code, phase:"scope", deliveryState:"not_sent", sent:false});
}

function unverified() {
  deny("DESKTOP_FOLDER_UNVERIFIED", "Select an existing local project directory with a stable identity.");
}


function validateName(value) {
  if (typeof value !== "string" || !value.trim() || value.includes("\0")) unverified();
  if (!path.isAbsolute(value)) unverified();
  if (process.platform === "win32" && (!/^[A-Za-z]:[\\/]/.test(value) || value.slice(2).includes(":"))) unverified();
}

function identify(value) {
  validateName(value);
  let real, stat;
  try {
    real = fs.realpathSync.native(value);
    validateName(real);
    stat = fs.statSync(real, {bigint:true});
    if (!stat.isDirectory() || stat.ino <= 0n) unverified();
    if (path.relative(real, fs.realpathSync.native(value))) unverified();
    const now = fs.statSync(value, {bigint:true});
    if (now.dev !== stat.dev || now.ino !== stat.ino || now.birthtimeNs !== stat.birthtimeNs) unverified();
  } catch (err) {
    if (err?.code?.startsWith("DESKTOP_")) throw err;
    unverified();
  }
  // Keep explicit opt-outs authoritative even when a desktop host does not
  // enable the more restrictive policy for workers and file operations.
  const policy = process.env.CODEX_BRIDGE_PROJECT_POLICY;
  if (policy) {
    try {
      const st = fs.lstatSync(policy);
      if (!st.isFile() || st.isSymbolicLink() || st.size > 1048576) unverified();
      const rules = JSON.parse(fs.readFileSync(policy, "utf8"));
      if (rules.version !== 1 || !Array.isArray(rules.denies)) unverified();
      for (const row of rules.denies) {
        for (const block of [row, ...(row.worktrees ?? [])]) {
          if (!path.isAbsolute(block.path)) unverified();
          const rel = path.relative(block.path, real);
          if (!rel || (!path.isAbsolute(rel) && rel !== ".." && !rel.startsWith(".." + path.sep)))
            deny("DESKTOP_ROUTE_DENIED", "Messaging for this folder has been explicitly denied.");
        }
      }
    } catch (err) {
      if (err?.code?.startsWith("DESKTOP_")) throw err;
      unverified();
    }
  }
  return {path:real, key:[real, stat.dev, stat.ino, stat.birthtimeNs].map(String)};
}

export function desktopFolder(cwd) { return identify(cwd).path; }
export function canRouteFolder(cwd) {
  try { desktopFolder(cwd); return true; }
  catch { return false; }
}
export function desktopRoute(from, to) {
  const a = identify(from), b = identify(to);
  const routeKey = createHash("sha256").update(JSON.stringify([a.key,b.key])).digest("hex");
  return Object.freeze({sender:a.path, receiver:b.path, routeKey});
}
