// Guard keeps a read-only handle on this file and the extracted runtime.
import fs from "node:fs";
import path from "node:path";
import {createHash} from "node:crypto";
import {fileURLToPath} from "node:url";
export const bridgeRoot=path.resolve(path.dirname(fileURLToPath(import.meta.url)),"..");
const config=path.join(bridgeRoot,"binding.json");
const demand=x=>{if(!x)throw new Error("Check the Bridge installation in Claude Guard.");};
const hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
export function direct(target,folder=false){
  demand(typeof target==="string"&&/^[A-Za-z]:\\/.test(target)&&path.resolve(target)===target&&!target.slice(2).includes(":"));
  for(let key=target;;key=path.dirname(key)){
    const st=fs.lstatSync(key);
    demand(!st.isSymbolicLink()&&!path.relative(fs.realpathSync.native(key),key));
    demand(key!==target||folder?st.isDirectory():st.isFile()&&st.nlink===1);
    if(key===path.dirname(key))return target;
  }
}
function bytes(){
  demand(fs.statSync(direct(config)).size<=65536);
  return fs.readFileSync(config);
}
const hash=x=>createHash("sha256").update(x).digest("hex");
const text=bytes();
const local=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(text));
export const bindingHash=hash(text);
export const unchanged=()=>hash(bytes())===bindingHash;
export function checkDigest(file,expected) {
  demand(hex(expected)&&fs.statSync(direct(file)).size<=536870912);
  const digest=createHash("sha256"),handle=fs.openSync(file,"r"),part=Buffer.allocUnsafe(65536);
  try {
    for(;;){const size=fs.readSync(handle,part,0,part.length,null);if(!size)break;digest.update(part.subarray(0,size));}
  } finally {fs.closeSync(handle);}
  demand(digest.digest("hex")===expected);
  return file;
}
demand(process.platform==="win32"&&process.arch==="x64"&&local.schema===1&&local.version==="2.1.36");
demand(/^ClaudeGuardBridge-[0-9a-f]{32}$/.test(local.channel)&&hex(local.bundleSha256));
for(const role of ["desktop","console","python","node","cli"]){
  if(role==="cli"&&local.cli===""&&local.cliSha256==="")continue;
  direct(local[role]);demand(hex(local[role+"Sha256"]));
}
for(const role of ["codexHome","state"])direct(local[role],true);
demand(Array.isArray(local.excludedProjects)&&local.excludedProjects.length<=64);
for(const selected of local.excludedProjects)direct(selected,true);
for(const item of ["BridgePipeInfo.exe","BridgeReceiptAccess.exe","BridgeRuntimeInfo.exe","guard_identity.py",
  "assistant_queue.py","assistant_session.py","desktop_resident.py","native_discovery.py","BridgeHost.py"])demand(hex(local.helperHashes[item]));
const expected=process.env.CLAUDE_GUARD_BRIDGE_BINDING_SHA256;
demand(expected===bindingHash||(!expected&&process.argv[2]==="antigravity-sidecar.mjs"&&process.argv.length===3));
demand(!path.relative(local.node,process.execPath));
checkDigest(path.join(bridgeRoot,"BridgePort.mjs"),local.portSha256);
process.env.CLAUDE_GUARD_BRIDGE_BINDING_SHA256=bindingHash;
Object.freeze(local.helperHashes);Object.freeze(local.excludedProjects);
export const binding=Object.freeze(local);
