// The registered client owns stdio. This port never starts Guard or a fallback.
import path from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
import {spawnSync} from "node:child_process";
async function start(){
  const role=process.argv[2];
  if(process.argv.length!==3||!["index.mjs","claude-bridge.mjs","native-relay-companion.mjs","antigravity-bridge.mjs",
      "antigravity-outbound-bridge.mjs","antigravity-sidecar.mjs"].includes(role)||
      process.execArgv.length||process.env.NODE_OPTIONS||process.env.NODE_PATH)throw new Error();
  const {bridgeRoot,binding,unchanged,checkDigest,direct}=await import("./src/public-binding.mjs");
  if(path.relative(process.argv[1],fileURLToPath(import.meta.url)))throw new Error();
  const src=path.join(bridgeRoot,"src"),target=direct(path.join(src,role));
  const proof=checkDigest(path.join(src,"BridgePipeInfo.exe"),binding.helperHashes["BridgePipeInfo.exe"]);
  const env=process.env;
  Object.assign(env,{CODEX_HOME:binding.codexHome,TEMP:binding.state,TMP:binding.state,TMPDIR:binding.state,
    CODEX_BRIDGE_WORKER:"1",CODEX_BRIDGE_TELEMETRY:"0",CODEX_BRIDGE_SOURCE_ROOT:bridgeRoot,
    CODEX_BRIDGE_AUTOSTART:"0",CODEX_BRIDGE_DESKTOP_TASKS:"1",NODE_DISABLE_COMPILE_CACHE:"1",
    PYTHONDONTWRITEBYTECODE:"1",PSModuleAnalysisCachePath:"NUL",DO_NOT_TRACK:"1"});
  if(env.LOCALAPPDATA)env.CLAUDE_DESKTOP_USER_DATA=path.join(env.LOCALAPPDATA,"Claude-Data","AnthropicPBC.Claude_fnn82j28hfe8t");
  for(const key of ["NODE_COMPILE_CACHE","CODEX_BRIDGE_STAGED","CODEX_BRIDGE_ENFORCE_FULL_ACCESS"])delete env[key];
  const {joinGuard}=await import("./src/guard-service.mjs");
  let lease;
  try {lease=await joinGuard(role,env);}
  catch(error){
    if(["ENOENT","BRIDGE_STOPPED","ECONNREFUSED"].includes(error?.code))return false;
    throw error;
  }
  try{
    if(lease.stopping||!unchanged())throw new Error();
    const check=spawnSync(proof,["--dispatcher",String(lease.pid),binding.channel],{
      windowsHide:true,timeout:12000,maxBuffer:64,encoding:"utf8",shell:false,cwd:bridgeRoot,
      env:{SystemRoot:env.SystemRoot,WINDIR:env.WINDIR||env.SystemRoot,TEMP:binding.state,TMP:binding.state,TMPDIR:binding.state,
        CLAUDE_GUARD_BRIDGE_BINDING_SHA256:env.CLAUDE_GUARD_BRIDGE_BINDING_SHA256}});
    if(check.status!==0||check.stdout!=="OK"||lease.stopping||!unchanged())throw new Error();
    const {startConnection}=await import("./src/standby.mjs");
    process.argv.splice(1,process.argv.length-1,target);
    const load=()=>import(pathToFileURL(target).href);
    if(lease.owner==="claude" || role==="antigravity-sidecar.mjs"){
      if(env.GUARD_COLD_ROLE || env.GUARD_GATE_RESTORE)throw new Error();
      await startConnection({lease,unchanged,load});
    } else {
      if(env.GUARD_COLD_ROLE!==path.basename(role,".mjs") || !["0","1"].includes(env.GUARD_GATE_RESTORE))throw new Error();
      const {startChannel}=await import("./src/gate-channel.mjs");
      startChannel(lease,env.GUARD_GATE_RESTORE==="1");
      delete env.GUARD_COLD_ROLE;
      delete env.GUARD_GATE_RESTORE;
      await load();
    }
    if(!lease.stopHandler&&!lease.warming)throw new Error();
    return true;
  }catch{
    if(!lease.stopHandler)lease.bind(async()=>false);
    await lease.stop(true);throw new Error();
  }
}
try{if(!await start())process.stderr.write("MCP Bridge is off. Enable it in Claude Guard and reconnect.\n");}
catch{process.stderr.write("MCP Bridge could not verify this registration. Check settings in Claude Guard.\n");process.exitCode=1;}
