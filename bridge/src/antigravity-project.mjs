import os from "node:os";
// The native agent chooses one project for the installed sidecar. It is
// independent of the caller's folder and need not have a workspace at all.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { checkLink, claudeProjectId } from "./agent-projects.mjs";
import { desktopRoute } from "./desktop-route-policy.mjs";

const uuid=/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i;
function activeConfig(){ return path.join(fs.realpathSync.native(path.join(os.userInfo().homedir, ".gemini")),"config"); }
function verify(ok) {
  if (!ok) throw Object.assign(new Error("The native desktop project or sender changed. Check the original receipt."),{
    code:"ANTIGRAVITY_SIDECAR_PROJECT_CHANGED",phase:"scope",deliveryState:"not_sent",sent:false
  });
}
function local(file) {
  for(let at=path.dirname(file);;at=path.dirname(at)) {
    const info=fs.lstatSync(at);
    verify(info.isDirectory()&&!info.isSymbolicLink()&&!path.relative(at,fs.realpathSync.native(at)));
    if(path.dirname(at)===at)break;
  }
  const before=fs.lstatSync(file,{bigint:true});
  verify(before.isFile()&&!before.isSymbolicLink()&&before.nlink===1n&&before.size<4194304n);
  const fd=fs.openSync(file,"r");
  try {
    const bytes=fs.readFileSync(fd);
    const after=fs.fstatSync(fd,{bigint:true});
    verify(after.dev===before.dev&&after.ino===before.ino&&after.ctimeNs===before.ctimeNs&&
      after.mtimeNs===before.mtimeNs&&BigInt(bytes.length)===before.size);
    return JSON.parse(bytes.toString("utf8").replace(/^\uFEFF/,""));
  } finally { fs.closeSync(fd); }
}
export function sidecarProject(sender, read=local) {
  verify(sender && ["codex","claude"].includes(sender.provider) && typeof sender.id==="string" &&
    sender.id && /^[a-f0-9]{64}$/.test(sender.accountFingerprint) && !sender.link && !sender.desktopRoute);
  const senderKey=desktopRoute(sender.cwd,sender.cwd).routeKey;
  checkLink(sender.provider,"antigravity",sender);
  const selection=read(path.join(activeConfig(),"config.json")).sidecars?.["codex-bridge"];
  verify(selection?.enabled===true&&uuid.test(selection.projectId));
  const projectId=selection.projectId;
  const project=read(path.join(activeConfig(),"projects",projectId+".json"));
  verify(project.id===projectId&&project.sidecar?.sidecarId==="codex-bridge");
  if(sender.provider==="claude")claudeProjectId(projectId);
  const resources=project.projectResources??{};
  const folders=[];
  const scan=(item,depth=0)=>{
    verify(depth<16);
    if(item && typeof item==="object") {
      for(const [key,value] of Object.entries(item)) {scan(key,depth+1);scan(value,depth+1);}
    } else if(typeof item==="string") {
      const folder=/^file:/i.test(item)?fileURLToPath(item):path.isAbsolute(item)?item:null;
      if(folder){
        checkLink(sender.provider,"antigravity",folder);
        folders.push(desktopRoute(sender.cwd,folder).routeKey);
      }
    }
  };
  scan(resources);
  const digest=createHash("sha256").update(JSON.stringify([senderKey,resources,folders])).digest("hex");
  return {projectId,digest};
}
export function matchDedicated(record,sender,read=local) {
  const saved=record?.sender?.nativeProject;
  verify(record?.surface==="desktop" && record.cwd===null && saved &&
    record.sender.provider===sender?.provider && record.sender.id===sender.id &&
    record.sender.accountFingerprint===sender.accountFingerprint &&
    !path.relative(record.sender.cwd,sender.cwd));
  verify(isDeepStrictEqual(sidecarProject(sender,read),saved));
  if(record.nativeObservation)verify(record.nativeObservation.projectId===saved.projectId);
  return saved;
}
export async function nativeConversation({request, deliveries, read=local, runNative, checkParent, env, sending}) {
  const {sender,prompt,requestId,conversationId=null}=request;
  verify(!sender?.nativeProject && typeof prompt==="string" && prompt.trim() &&
    !prompt.includes("\0") && prompt.length<=30000 && uuid.test(requestId) &&
    (conversationId===null||uuid.test(conversationId)));
  const nativeProject=sidecarProject(sender,read);
  verify(nativeProject.projectId===request.projectId && nativeProject.digest===request.digest);
  const owner={...sender,nativeProject};
  const input={requestId,surface:"desktop",conversationId,cwd:null,sender:owner,prompt};
  const op=conversationId?"native-followup":"native-start";
  return deliveries.dispatch(input, async()=>{
    const lock=conversationId??requestId;
    verify(!sending.has(lock));
    sending.add(lock);
    try {
      await checkParent();
      matchDedicated(input,sender,read);
      return await runNative({command:op,conversationId,expectedProjectId:nativeProject.projectId,
        prompt,env,beforeDispatch:async observation=>{
          await checkParent();
          matchDedicated(input,sender,read);
          verify(observation?.projectId===nativeProject.projectId);
          deliveries.captureObservation(requestId,observation);
        }});
    } finally {sending.delete(lock);}
  },{operation:op});
}
