// The only caller of these controls is the verified parent of this node
// worker. Standard MCP messages never expose the private control framing.
import { PassThrough } from "node:stream";
import { once } from "node:events";
import { createInterface } from "node:readline";

const LIMIT = 8 * 1024 * 1024;
const prefix = "\x1e";
let active;

export function startChannel(lease, restore, input=process.stdin, output=process.stdout) {
  if (active || !lease || lease.stopping) throw Error("Unavailable tool stream");
  const stream = new PassThrough();
  const armed = Promise.withResolvers();
  const state = active = { lease, restore, stream, output, armed, consumed: false, bound: false };
  const tell = (obj) => {
    const data = prefix + JSON.stringify(obj) + "\n";
    if (Buffer.byteLength(data)>LIMIT) throw Error("Live state is too large to move");
    return new Promise((resolve,reject) => {
      output.write(data, e=>e ? reject(e) : resolve());
    });
  };
  const processControl = async line => {
    const command = JSON.parse(line.slice(1));
    if (lease.stopping) return;
    const controller = await armed.promise;
    if (command.op==="restore" && state.restore && Object.keys(command).length===2) {
      await controller.control("restore", command.state);
      await controller.control("activate");
      state.restore = false;
      return tell({op:"restored"});
    }
    if (command.op!=="park" || Object.keys(command).length!==1 || state.restore)
      throw Error("Invalid transition");
    // The receiver, a late reply, a live CLI client, or work still in
    // flight takes priority over the timer. No new input enters the SDK
    // while the original connection decides whether to retire.
    if (lease.active || lease.leader || !controller.inspect().reloadable)
      return tell({op:"held"});
    let snapshot;
    try {
      if (lease.role!=="native-relay-companion.mjs") {
        snapshot = (await controller.control("quiesce")).state;
        if (lease.active || Buffer.byteLength(JSON.stringify(snapshot)) > LIMIT / 2)
          throw Error("State changed while pausing");
      }
    } catch {
      if (controller.inspect().phase === "quiesced") await controller.control("resume");
      return tell({op:"held"});
    }
    await tell({op:"parked", state:snapshot});
    state.retired=true;
  };
  const consume = async () => {
    const reader = createInterface({input, crlfDelay:Infinity, terminal:false});
    try {
      for await (const line of reader) {
        if (lease.stopping) break;
        if (state.retired || Buffer.byteLength(line)>LIMIT) throw Error("Invalid tool frame");
        if (line.startsWith(prefix)) await processControl(line);
        else if (!stream.write(line + "\n")) await once(stream,"drain");
      }
      stream.end();
      if (!lease.stopping) await lease.stop();
    } catch {
      stream.destroy();
      await lease.stop(true);
    } finally {reader.close();}
  };
  void consume();
}

export function channelStreams() {
  if (!active) return [];
  if (active.consumed) throw Error("Tool stream already assigned");
  active.consumed=true;
  return [active.stream, active.output];
}

export function restoring() { return active?.restore === true; }
export function gated() { return active !== undefined; }

export function bindChannel(controller) {
  if (!active) return;
  if (active.bound) throw Error("Tool controls already assigned");
  active.bound = true;
  active.armed.resolve(controller);
}
