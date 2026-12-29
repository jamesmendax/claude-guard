import { IS_WINDOWS } from "./platform.mjs";
import { restrictWindowsPeerPipe } from "./windows-peer-inspection.mjs";

export function bridgePipeName(socketPath) {
  const prefix = "\\\\.\\pipe\\";
  if (typeof socketPath !== "string" || !socketPath.startsWith(prefix)) throw new Error("A Windows ACL may only protect a named pipe");
  return socketPath.slice(prefix.length);
}

export async function protectCurrentUserPipe(socketPath, { pid = process.pid, run } = {}) {
  if (!IS_WINDOWS) return { skipped: true };
  const name = bridgePipeName(socketPath);
  const stdout = await restrictWindowsPeerPipe(name, pid, run);
  let result;
  try { result = JSON.parse(stdout.trim()); } catch { throw new Error("Windows pipe ACL helper returned invalid readback"); }
  if (result?.serverMatches !== true || result?.serverUserMatches !== true || result?.ownerMatches !== true || result?.protected !== true || result?.aceCount !== 1
      || result?.rights !== 2032031 || result?.anonymousDenied !== true || result?.readError !== 5 || result?.duplexError !== 5) {
    throw new Error("Windows pipe ACL readback did not prove exact current-user FullControl and anonymous denial");
  }
  return result;
}
