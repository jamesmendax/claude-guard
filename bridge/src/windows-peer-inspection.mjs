import { binding } from "./public-binding.mjs";
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const binaryDigest = binding.helperHashes["BridgePipeInfo.exe"];
const binaryFile = fileURLToPath(new URL('./BridgePipeInfo.exe', import.meta.url));
const moduleFile = fileURLToPath(import.meta.url);
const scratch = binding.state;

function check(condition) {
  if (!condition) throw new Error('Windows peer inspection unavailable');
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

const execute = promisify(execFile);

async function inspect(args, timeout, run = execute) {
  check(process.platform === 'win32');
  direct(moduleFile, false);
  const executable = direct(binaryFile, false);
  const temp = direct(scratch, true);
  check(createHash('sha256').update(readFileSync(executable)).digest('hex') === binaryDigest);
  let result;
  try {
    result = await run(executable, args, {
      cwd: temp, shell: false, windowsHide: true, timeout, maxBuffer: 1572864, encoding: 'utf8',
      env: {
        SystemRoot: direct(process.env.SystemRoot, true), WINDIR: direct(process.env.SystemRoot, true),
        TEMP: temp, TMP: temp, TMPDIR: temp, HOME: temp, USERPROFILE: temp, APPDATA: temp,
        LOCALAPPDATA: temp, XDG_CACHE_HOME: temp, DOTNET_CLI_HOME: temp,
        NODE_DISABLE_COMPILE_CACHE: '1', DOTNET_CLI_TELEMETRY_OPTOUT: '1', COMPlus_EnableDiagnostics: '0'
      }
    });
  } catch {
    throw new Error('Windows peer identity or pipe protection could not be verified');
  }
  check(!result?.stderr && typeof result?.stdout === 'string');
  return result.stdout;
}

// Only the actual parent of the caller is eligible as the first link. The
// helper binds each PID, time, parent and optional image to one live handle.
export async function readWindowsPeerAncestry({ parentPid = process.ppid, maxDepth = 8, includeImages = false } = {}) {
  if (!Number.isInteger(parentPid) || parentPid <= 0 || parentPid > 0xffffffff) return [];
  check(parentPid === process.ppid && typeof includeImages === 'boolean');
  const limit = Number.isInteger(maxDepth) && maxDepth > 0 ? Math.min(maxDepth, 8) : 8;
  const output = await inspect([includeImages ? '--images' : '--parents', String(parentPid), String(limit)], 5000);
  if (!output) return [];
  const lines = output.split('\n');
  check(lines.length <= limit);
  let next = parentPid, childStart;
  const seen = new Set([process.pid]);
  return lines.map(line => {
    const fields = line.split(':');
    check(fields.length === (includeImages ? 4 : 3));
    const [pidText, parentText, processStart, encoded] = fields;
    const pid = Number(pidText), parentPid = Number(parentText);
    check(pid > 0 && pid === next && String(pid) === pidText && !seen.has(pid));
    seen.add(pid);
    check(Number.isInteger(parentPid) && parentPid >= 0 && parentPid <= 0xffffffff &&
      String(parentPid) === parentText && !seen.has(parentPid));
    check(/^[1-9][0-9]{0,18}$/.test(processStart));
    const started = BigInt(processStart);
    check(started <= 2650467743999999999n && (childStart === undefined || started <= childStart));
    next = parentPid;
    childStart = started;
    const row = { pid, parentPid, processStart };
    if (includeImages) {
      const bytes = Buffer.from(encoded, 'base64');
      check(bytes.toString('base64') === encoded);
      row.executable = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
      check(/^[a-z]:\\/i.test(row.executable) && !/[\u0000-\u001f\u007f\ufeff]/.test(row.executable));
    }
    return row;
  });
}

export async function restrictWindowsPeerPipe(name, pid, run) {
  check(pid === process.pid && typeof name === 'string' && name.length <= 240 &&
    /^LOCAL\\(?:(?:codex-native-relay|codex-bridge|cc-msg)-[A-Za-z0-9_.-]+|minhspark-agent-relay-[a-f0-9]{24})$/.test(name));
  return inspect(['--protect', String(pid), name], 15000, run);
}
