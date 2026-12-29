import { binding } from "./public-binding.mjs";
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const binaryDigest = binding.helperHashes["BridgeRuntimeInfo.exe"];
const binaryFile = fileURLToPath(new URL('./BridgeRuntimeInfo.exe', import.meta.url));
const moduleFile = fileURLToPath(import.meta.url);
const scratch = binding.state;

function check(condition) {
  if (!condition) throw new Error('Windows runtime information unavailable');
}

function direct(input, directory) {
  check(/^[A-Za-z]:[\\/]/.test(input) && !input.slice(2).includes(':'));
  check(!input.split(/[\\/]/).some(part => part === '.' || part === '..'));
  const file = path.resolve(input);
  for (let p = file; ; p = path.dirname(p)) {
    const stat = lstatSync(p);
    check(!stat.isSymbolicLink() && realpathSync.native(p).toLowerCase() === p.toLowerCase());
    if (p === file && !directory) check(stat.isFile() && stat.nlink === 1);
    else check(stat.isDirectory());
    if (path.dirname(p) === p) return file;
  }
}

function invoke(args) {
  check(process.platform === 'win32');
  direct(moduleFile, false);
  const executable = direct(binaryFile, false);
  const temp = direct(scratch, true);
  check(createHash('sha256').update(readFileSync(executable)).digest('hex') === binaryDigest);
  const result = spawnSync(executable, args, {
    cwd: temp, shell: false, windowsHide: true, timeout: 5000, maxBuffer: 131072,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      SystemRoot: direct(process.env.SystemRoot, true), WINDIR: direct(process.env.SystemRoot, true),
      TEMP: temp, TMP: temp, TMPDIR: temp, HOME: temp, USERPROFILE: temp, APPDATA: temp,
      LOCALAPPDATA: temp, XDG_CACHE_HOME: temp, DOTNET_CLI_HOME: temp,
      NODE_DISABLE_COMPILE_CACHE: '1', DOTNET_CLI_TELEMETRY_OPTOUT: '1', COMPlus_EnableDiagnostics: '0'
    }
  });
  check(!result.error && result.status === 0 && !result.signal && result.stderr?.length === 0);
  const value = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(result.stdout);
  check(!/[\u0000-\u001f\u007f-\u009f\ufeff]/.test(value) && value.trim() === value);
  return value;
}

// Never cache a PID. Windows can reuse one after a process exits.
export function readWindowsProcessStart(pid) {
  if (arguments.length !== 1 || !Number.isInteger(pid) || pid <= 0 || pid > 2147483647) return null;
  try {
    const value = invoke(['--process-start', String(pid)]);
    if (!/^[1-9][0-9]{0,18}$/.test(value) || BigInt(value) > 2650467743999999999n) return null;
    return value;
  } catch {
    return null;
  }
}

// Only an absent or empty setting is allowed to select the caller's default.
export function readWindowsClaudeConfigDir() {
  try {
    check(arguments.length === 0);
    const value = invoke(['--claude-config-dir']);
    if (value !== '') direct(value, true);
    return value;
  } catch {
    throw new Error('Unable to verify the Windows Claude configuration directory');
  }
}
