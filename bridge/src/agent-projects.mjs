import { binding } from "./public-binding.mjs";
// Apply the owner-configured Claude restrictions to verified physical project folders.
import fs from "node:fs";
import path from "node:path";

const win = path.win32;
const claudePeers = new Set(["claude", "claude-cli", "claude-desktop", "claude-code", "assistant"]);
export const excludedForClaude = Object.freeze(binding.excludedProjects.map(value => Object.freeze({ path: clean(value) })));
export function involvesClaude(...peers) {
  return peers.some(peer=>claudePeers.has(String(peer || "").trim().toLowerCase()));
}
function deny(){
  throw Object.assign(new Error("Claude cannot use Bridge in this project."),{
    code:"CLAUDE_PROJECT_EXCLUDED",phase:"scope",sent:false,deliveryState:"not_sent",retrySafe:false
  });
}
function clean(value) {
  if (typeof value!=="string" || !value || value.includes("\0")) deny();
  const normal=value.replaceAll("/","\\").replace(/^(?:\\\\\?\\|\\\?\?\\)/,"");
  if(!/^[A-Za-z]:\\/.test(normal)||normal.slice(2).includes(":")) deny();
  return win.resolve(normal).split("\\").map(part=>part.replace(/[ .]+$/g,"")).join("\\");
}
function withinExcluded(value) {
  const canonical = clean(value);
  for (const item of excludedForClaude) {
    for (const excluded of [item.path, clean(physicalPath(item.path))]) {
      const tail = win.relative(excluded, canonical);
      if (!tail || (!win.isAbsolute(tail) && tail !== ".." && !tail.startsWith("..\\"))) return true;
    }
  }
  return false;
}
function physicalPath(input) {
  // For a requested new directory, verify the nearest existing parent as well.
  // An inaccessible junction must not turn into a positive authorization.
  const suffix=[];
  for (let at=input;;at=win.dirname(at)) {
    try { return win.join(fs.realpathSync.native(at),...suffix); }
    catch(error) {
      if(error.code!=="ENOENT"||at===win.dirname(at))deny();
      try { if (fs.lstatSync(at,{throwIfNoEntry:false})?.isSymbolicLink()) deny(); }
      catch {deny();}
      suffix.unshift(win.basename(at));
    }
  }
}
export function claudeProjectId(id) {
  return id;
}
export function claudeFolder(value, resolve=physicalPath) {
  if(withinExcluded(value))deny();
  const final=resolve(value);
  if(withinExcluded(final))deny();
  return value;
}
export function claudeEndpoint(item) {
  if (typeof item==="string") return claudeFolder(item);
  if(!item || typeof item!=="object")deny();
  claudeProjectId(item.projectId);
  claudeProjectId(item.project_id);
  if(item.projectKind || item.path)claudeProjectId(item.id);
  const cwd=item.cwd ?? item.path ?? item.projectPath;
  claudeFolder(cwd);
  if(item.path&&item.cwd&&item.path!==item.cwd)claudeFolder(item.path);
  for(const other of [item.originalCwd,item.expectedCwd,item.resolvedCwd]) if(other)claudeFolder(other);
  return item;
}
export function claudeVisible(item) {
  try { claudeEndpoint(item); return true; } catch { return false; }
}
export function checkLink(from, to, ...endpoints) {
  if(involvesClaude(from,to))for(const endpoint of endpoints)claudeEndpoint(endpoint);
}
export function visibleInventory(response) {
  if(!response || typeof response!=="object")return response;
  const safe={...response};
  for(const list of ["threads","pinnedThreads","projects","sessions"]){
    if(Array.isArray(response[list]))safe[list]=response[list].filter(claudeVisible);
  }
  if(response.thread)claudeEndpoint(response.thread);
  if (Array.isArray(response.turns) && !response.thread) {
    for(const item of response.turns) if(item?.cwd||item?.path)claudeEndpoint(item);
  }
  return safe;
}
export function checkArguments(args) {
  if(!args||typeof args!=="object")return;
  claudeProjectId(args.projectId);
  claudeProjectId(args.target?.projectId);
  for(const key of ["cwd","projectPath","expectedCwd","workingDirectory","workspaceRoot","sourceCwd","targetCwd"])
    if(args[key]!=null)claudeFolder(args[key]);
}
