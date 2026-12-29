// Policy and native peer discovery must resolve the same effective user profile.
import fs from "node:fs";
import path from "node:path";
import {homeDir} from "./platform.mjs";
import {readWindowsClaudeConfigDir} from "./windows-runtime-info.mjs";

let current;
export function claudeConfigDir({env=process.env,home=homeDir(),platform=process.platform}={}) {
  let configured=env.CLAUDE_CONFIG_DIR;
  if (configured===undefined && platform==="win32" && env.CODEX_BRIDGE_WORKER==="1") {
    current ??= readWindowsClaudeConfigDir();
    configured=current;
  }
  const root=configured || path.join(home,".claude");
  if (platform==="win32" && env.CODEX_BRIDGE_WORKER==="1") {
    // Resolve a user profile compatibility link before doing any registration.
    // Never try a profile on a different volume after a failed lookup.
    const physical=fs.realpathSync.native(root);
    if (!/^[A-Za-z]:\\/.test(physical) || physical.slice(2).includes(":") || !fs.statSync(physical).isDirectory()) throw Error("Expected a local fixed-drive profile");
    for (const leaf of ["sessions","projects"]) {
      const q=path.join(physical,leaf);
      const s=fs.lstatSync(q,{throwIfNoEntry:false});
      if (s && (s.isSymbolicLink() || !s.isDirectory() || path.relative(q,fs.realpathSync.native(q))!==""))
        throw Error("The Claude registration directory is not direct");
    }
    return physical;
  }
  return root;
}

export function configuredClaudeProfile() {
  if (process.env.CLAUDE_CONFIG_DIR !== undefined) return process.env.CLAUDE_CONFIG_DIR || null;
  if (process.platform !== "win32" || process.env.CODEX_BRIDGE_WORKER !== "1") return null;
  current ??= readWindowsClaudeConfigDir();
  return current || null;
}
