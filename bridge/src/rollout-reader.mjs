import fs from "node:fs";
import { createHash } from "node:crypto";
import zlib from "node:zlib";
import { fileIdentity } from "./file-identity.mjs";

const CHUNK_BYTES = 256 * 1024;
const COMPRESSED_SUFFIX = ".zst";
const VERSION_FIELDS = ["size", "mtimeNs", "ctimeNs", "ino", "dev"];
const sameVersion = (a, b) => VERSION_FIELDS.every((key) => a[key] === b[key]);
const versionKey = (version) => VERSION_FIELDS.map((key) => String(version[key])).join(":");
const VANISHED_CODES = new Set(["ENOENT", "ENOTDIR"]);
const COMPRESSED_SCAN_CACHE_ENTRIES = 16;
const compressedScans = new Map();

export const MAX_DECOMPRESSED_ROLLOUT_BYTES = 256 * 1024 * 1024;

export function isCompressedRollout(file) {
  return typeof file === "string" && file.endsWith(`.jsonl${COMPRESSED_SUFFIX}`);
}

export function rolloutBasePath(file) {
  return isCompressedRollout(file) ? file.slice(0, -COMPRESSED_SUFFIX.length) : file;
}

export function asRolloutChange(error, message = "The rollout changed while reading") {
  return VANISHED_CODES.has(error?.code) ? new Error(message) : error;
}

function zstdUnsupported() {
  return new Error(`Reading a compressed Codex rollout (.jsonl.zst) requires Node.js with zstd support (22.15+ or 23.8+); this runtime is ${process.version} [check=rollout_zstd_unsupported]`);
}

function recordParser(size, { maxRecordBytes, onRecord, onChunk }, start = 0) {
  let parts = [], length = 0;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  return {
    push(chunk, position) {
      const count = chunk.length;
      onChunk(chunk, position);
      let offset = 0;
      while (offset < count) {
        const newline = chunk.indexOf(0x0a, offset);
        const end = newline < 0 ? count : newline;
        length += end - offset;
        if (length > maxRecordBytes) throw new Error(`The rollout record at byte ${start} exceeds the ${maxRecordBytes}-byte per-record read limit (file: ${size} bytes)`);
        parts.push(chunk.subarray(offset, end));
        if (newline < 0) break;
        if (length) {
          const record = JSON.parse(decoder.decode(parts.length === 1 ? parts[0] : Buffer.concat(parts, length)));
          if (!record || typeof record !== "object" || Array.isArray(record) || !record.payload || typeof record.payload !== "object" || Array.isArray(record.payload)) {
            throw new Error("The rollout contains an invalid record");
          }
          onRecord(record, start, position + newline + 1 - start);
        }
        parts = []; length = 0;
        offset = newline + 1;
        start = position + offset;
      }
    },
    finish() {
      if (start !== size) throw new Error("The rollout has an incomplete final record");
    },
  };
}

function readExactly(descriptor, size) {
  const buffer = Buffer.allocUnsafe(size);
  for (let position = 0; position < size;) {
    const count = fs.readSync(descriptor, buffer, position, size - position, position);
    if (!count) throw new Error("The rollout changed while reading");
    position += count;
  }
  return buffer;
}

function decompressRollout(descriptor, storedSize, { zstdDecompress, maxDecompressedBytes }) {
  if (storedSize > maxDecompressedBytes) throw new Error(`The compressed rollout exceeds the ${maxDecompressedBytes}-byte decompression limit [check=rollout_zstd_limit]`);
  const stored = readExactly(descriptor, storedSize);
  try {
    return zstdDecompress(stored, { maxOutputLength: maxDecompressedBytes });
  } catch (error) {
    if (error?.code === "ERR_BUFFER_TOO_LARGE") throw new Error(`The compressed rollout expands beyond the ${maxDecompressedBytes}-byte decompression limit [check=rollout_zstd_limit]`);
    throw new Error(`The compressed rollout could not be decompressed (${error?.code ?? "invalid data"}) [check=rollout_zstd_invalid]`);
  }
}

// Some zstd decoders accept a complete frame followed by a partial one.
// A sender must account for every byte of its immutable archive as well.
export function decompressSenderFrame(stored, options) {
  if (typeof zlib.zstdDecompressSync !== "function") throw zstdUnsupported();
  const { buffer, engine } = zlib.zstdDecompressSync(stored, { ...options, info: true });
  if (engine.bytesWritten !== stored.length) throw new Error("Unconsumed compressed sender data");
  return buffer;
}

function scanContent(descriptor, size, parser, start = 0) {
  for (let position = start; position < size;) {
    const buffer = Buffer.allocUnsafe(Math.min(CHUNK_BYTES, size - position));
    const count = fs.readSync(descriptor, buffer, 0, buffer.length, position);
    if (!count) throw new Error("The rollout changed while reading");
    parser.push(buffer.subarray(0, count), position);
    position += count;
  }
}

// A live sender can append tool events while the first JSONL scan is running.
// Keep only line boundaries and a content digest. Every follow-up pass hashes
// every old byte and re-parses all selected evidence from those same bytes.
// No cached payload or cached permission decision can attest a caller.
const SENDER_ID_FIELDS = ["dev", "ino", "birthtimeNs", "mode", "uid", "gid", "nlink"];
const senderFileId = (stat) => SENDER_ID_FIELDS.map((key) => String(stat[key])).join(":");
const SENDER_VERSION_FIELDS = [...new Set([...VERSION_FIELDS, ...SENDER_ID_FIELDS])];
// Five short appends may race an active tool. The sixth pass must be stable.
// No attempt may extend the overall read budget or move the original boundary.
const SENDER_READ_PASSES = 6;

function indexSenderPass(descriptor, size, previous, { maxRecordBytes, classify, checkTime, makeNative, prefixSize, probe }, protectedEnd) {
  const hash = createHash("sha256");
  const rows = new Map(), state = Object.create(null);
  const native = makeNative?.();
  // Hash every old byte on every accepted pass. Split once at the last sent
  // boundary so a checked reply never needs a second digest of the file.
  let prefixSha256;
  function feed(bytes, offset) {
    probe(bytes, offset);
    if (prefixSize !== undefined && prefixSha256 === undefined && offset + bytes.length >= prefixSize) {
      const cut = prefixSize - offset;
      if (!Number.isSafeInteger(cut) || cut < 0) throw new Error("Invalid native reply boundary");
      hash.update(bytes.subarray(0, cut));
      prefixSha256 = hash.copy().digest("hex");
      hash.update(bytes.subarray(cut));
    } else hash.update(bytes);
  }
  const scratch = previous && Buffer.allocUnsafe(Math.min(CHUNK_BYTES, previous.size));
  function hashGap(start, end) {
    for (let offset = start; offset < end;) {
      checkTime();
      const length = fs.readSync(descriptor, scratch, 0, Math.min(scratch.length, end - offset), offset);
      if (!length) throw new Error("The rollout changed while reading");
      feed(scratch.subarray(0, length), offset);
      offset += length;
    }
  }
  function parse(start, end) {
    if (start === end) return;
    const parser = recordParser(end, {
      maxRecordBytes,
      onChunk(chunk, offset) { checkTime(); feed(chunk, offset); },
      onRecord(record, offset, length) {
        if (native) {
          // A fresh collector owns all selected records for this pass.
          // Only offsets survive. Never cache text, credentials or a decision.
          const selected = native.onRecord(record, offset, length);
          const session = record.type === "session_meta";
          const context = record.type === "turn_context";
          if (offset >= protectedEnd && (context || session || native.changesTurn(record))) {
            throw new Error("The native turn evidence changed during verification");
          }
          if (selected) rows.set(offset, { offset, length });
          else if (session || context) rows.set(record.type, { offset, length });
          return;
        }
        const kind = classify(record);
        if (!kind) return;
        if (kind === "session" && state.session) throw new Error("The sender rollout repeats its session identity");
        if (offset >= protectedEnd) throw new Error("The calling turn evidence changed during verification");
        rows.set(kind, { offset, length });
        state[kind] = record.payload;
      },
    }, start);
    scanContent(descriptor, end, parser, start);
    parser.finish();
  }
  let offset = 0;
  if (previous) {
    for (const row of previous.rows) {
      hashGap(offset, row.offset);
      parse(row.offset, row.offset + row.length);
      offset = row.offset + row.length;
    }
    hashGap(offset, previous.size);
    if (hash.copy().digest("hex") !== previous.digest) throw new Error("The rollout prefix no longer matches the validated bytes");
    offset = previous.size;
  }
  parse(offset, size);
  checkTime();
  const digest = hash.digest("hex");
  if (native) state.native = native.finish({ size, storedSize: size, compressed: false, prefixSha256: prefixSha256 ?? digest });
  return { state, index: { size, digest, rows: [...rows.values()].sort((a, b) => a.offset - b.offset) } };
}

// Yield the worker event loop on repeated growth. No tool call is
// delivered by this helper. The private cursor is not a new baseline.
export async function readDuringActivity(scope, read) {
  const cursor = scope.activity = {};
  try {
    const outcome = read();
    if (!cursor.file || outcome?.status !== "unavailable") return outcome;
    const until = Math.min(scope.deadline - 250, performance.now() + 2200);
    let quiet = performance.now();
    while (performance.now() < until && performance.now() - quiet < 320) {
      await new Promise(done => setTimeout(done, 85));
      let next;
      try { next = fs.lstatSync(cursor.file, { bigint: true }); } catch { return outcome; }
      if (!next.isFile() || senderFileId(next) !== cursor.id || next.size < cursor.before.size) return outcome;
      if (next.size > cursor.before.size) quiet = performance.now();
      else if (!sameVersion(cursor.before, next)) return outcome;
      cursor.before = next;
    }
    return performance.now() < scope.deadline ? read() : outcome;
  } finally { delete scope.activity; }
}

export function scanSenderRollout(file, options) {
  const { maxRecordBytes, checkTime, initial } = options;
  let previous = options.previous;
  if (!Number.isSafeInteger(maxRecordBytes) || maxRecordBytes < 1 || isCompressedRollout(file)) throw new Error("Invalid plain sender rollout options");
  let descriptor;
  try {
    const named = fs.lstatSync(file, { bigint: true });
    if (!named.isFile() || named.isSymbolicLink() || named.nlink !== 1n) throw new Error("The sender rollout is not a regular single-link file");
    const id = senderFileId(named);
    if (previous && (id !== previous.id || previous.maxRecordBytes !== maxRecordBytes)) throw new Error("The sender rollout identity or record limit changed");
    descriptor = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
    let before = fs.fstatSync(descriptor, { bigint: true });
    if (!before.isFile() || senderFileId(before) !== id || !sameVersion(named, before)) throw new Error("The rollout changed while opening");
    if (senderFileId(initial) !== id || (before.size <= initial.size && !sameVersion(initial, before))) throw new Error("The sender segment changed during discovery");
    const protectedEnd = Number(initial.size);
    const overtaken = Symbol("append");
    let tail;
    const activity = options.activity;
    const resumed = activity?.file === file;
    if (resumed) {
      if (activity.id !== id || before.size < activity.before.size ||
          (before.size === activity.before.size && !sameVersion(activity.before, before)))
        throw new Error("History changed during the append pause");
      previous = activity.previous;
      tail = activity.tail;
    }
    for (let pass = resumed ? activity.pass : 0; pass < SENDER_READ_PASSES; pass++) {
      if (activity && !activity.file && pass === 3 && previous && previous.size >= 16 * 1024 * 1024) {
        Object.assign(activity, { file, id, previous, before, tail, pass });
        throw new Error("The rollout is growing during verification");
      }
      checkTime();
      const size = Number(before.size);
      if (!Number.isSafeInteger(size)) throw new Error("The rollout exceeds the safe size range");
      if (!size) throw new Error("The rollout is empty (0 bytes)");
      if (previous && size < previous.size) throw new Error("The sender rollout has been truncated");
      const anchored = previous && previous.size >= protectedEnd && size >= 16 * 1024 * 1024;
      const fast = anchored && size - previous.size <= 1024 * 1024 && pass + 1 < SENDER_READ_PASSES;
      if (fast) {
        const bytes = Buffer.allocUnsafe(size - previous.size);
        for (let pos = 0; pos < bytes.length;) {
          checkTime();
          const n = fs.readSync(descriptor, bytes, pos, bytes.length - pos, previous.size + pos);
          if (!n) throw new Error("The observed tail was truncated");
          pos += n;
        }
        if (tail && !bytes.subarray(0, tail.length).equals(tail)) throw new Error("The observed tail changed");
        tail = bytes;
      }
      let at = 4 * 1024 * 1024;
      const probe = (bytes, offset) => {
        if (tail && offset >= previous.size && offset < previous.size + tail.length) {
          const start = offset - previous.size;
          const seen = tail.subarray(start, start + bytes.length);
          if (!bytes.subarray(0, seen.length).equals(seen)) throw new Error("The observed tail changed");
        }
        if (fast && offset >= at && offset < previous.size) {
          at = offset + 16 * 1024 * 1024;
          const now = fs.fstatSync(descriptor, { bigint: true });
          if (senderFileId(now) !== id || now.size < before.size) throw new Error("History identity or length changed");
          if (now.size > before.size) throw overtaken;
          if (!sameVersion(now, before)) throw new Error("History was rewritten");
        }
      };
      let result;
      try { result = indexSenderPass(descriptor, size, previous, { ...options, probe }, protectedEnd); }
      catch (e) { if (e !== overtaken) throw e; }
      const after = fs.fstatSync(descriptor, { bigint: true });
      const current = fs.lstatSync(file, { bigint: true });
      if (!current.isFile() || current.isSymbolicLink() || !after.isFile() || senderFileId(after) !== id || senderFileId(current) !== id
          || !sameVersion(after, current)) throw new Error("The rollout changed while reading");
      if (!result) {
        if (after.size <= before.size) throw new Error("Unstable history growth");
        before = after;
        continue;
      }
      const { state, index } = result;
      previous = { ...index, id, maxRecordBytes };
      tail = undefined;
      if (sameVersion(before, after)) {
        state.version = Object.fromEntries(SENDER_VERSION_FIELDS.map((key) => [key, String(after[key])]));
        if (state.native) Object.assign(state.native, { version: state.version, identity: fileIdentity(after) });
        return { state, index: previous };
      }
      // A changed scan may seed another validation pass only on strict
      // growth. No result can be returned from the changed pass itself.
      if (after.size <= before.size) throw new Error("The rollout changed while reading");
      before = after;
    }
    throw new Error("The rollout growth was unstable during verification");
  } catch (error) {
    if (error instanceof SyntaxError) throw new Error("The sender rollout contains invalid JSON");
    throw asRolloutChange(error);
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
  }
}

async function readHead(file, maxBytes, createZstdDecompress) {
  if (!isCompressedRollout(file)) {
    const descriptor = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
    try {
      const buffer = Buffer.alloc(maxBytes);
      return buffer.subarray(0, fs.readSync(descriptor, buffer, 0, maxBytes, 0));
    } finally { fs.closeSync(descriptor); }
  }
  if (typeof createZstdDecompress !== "function") throw zstdUnsupported();
  const decompressor = createZstdDecompress();
  const source = fs.createReadStream(file, { flags: fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0) });
  source.on("error", (error) => decompressor.destroy(error));
  const stream = source.pipe(decompressor);
  const parts = [];
  let length = 0;
  try {
    for await (const chunk of stream) {
      parts.push(chunk);
      length += chunk.length;
      if (length >= maxBytes || chunk.includes(0x0a)) break;
    }
  } finally {
    source.destroy();
    stream.destroy();
  }
  return Buffer.concat(parts, length).subarray(0, maxBytes);
}

export async function readRolloutFirstRecord(file, { maxBytes = 64 * 1024, createZstdDecompress = zlib.createZstdDecompress } = {}) {
  const named = fs.lstatSync(file);
  if (!named.isFile() || named.isSymbolicLink()) throw new Error("The rollout is not a regular file");
  const head = await readHead(file, maxBytes, createZstdDecompress);
  const newline = head.indexOf(0x0a);
  if (newline < 0) throw new Error("The rollout's first record is incomplete or exceeds its read limit");
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(head.subarray(0, newline)));
}

// Scan the complete history, but retain at most one bounded JSONL record.
// Skipping the middle of a rollout would miss duplicate identities or corruption.
export function scanRollout(file, options) {
  try {
    return scanRolloutOnce(file, options);
  } catch (error) {
    throw asRolloutChange(error);
  }
}

export function memoizeCompressedScan(file, key, scan, { keep = () => true } = {}) {
  if (!isCompressedRollout(file)) return scan();
  let named;
  try { named = fs.lstatSync(file, { bigint: true }); }
  catch (error) { throw asRolloutChange(error); }
  const entry = `${file}\0${key}`;
  const cached = compressedScans.get(entry);
  compressedScans.delete(entry);
  if (cached?.version === versionKey(named)) {
    compressedScans.set(entry, cached);
    return cached.value;
  }
  const value = scan();
  if (versionKey(value.version) === versionKey(named) && keep(value)) {
    compressedScans.set(entry, { version: versionKey(named), value });
    if (compressedScans.size > COMPRESSED_SCAN_CACHE_ENTRIES) compressedScans.delete(compressedScans.keys().next().value);
  }
  return value;
}

function scanRolloutOnce(file, { maxRecordBytes, onRecord, onChunk = () => {}, zstdDecompress = zlib.zstdDecompressSync, maxDecompressedBytes = MAX_DECOMPRESSED_ROLLOUT_BYTES }) {
  if (!Number.isSafeInteger(maxRecordBytes) || maxRecordBytes < 1) throw new Error("The rollout record read limit is invalid");
  if (!Number.isSafeInteger(maxDecompressedBytes) || maxDecompressedBytes < 1) throw new Error("The rollout decompression limit is invalid");
  const compressed = isCompressedRollout(file);
  if (compressed && typeof zstdDecompress !== "function") throw zstdUnsupported();
  const named = fs.lstatSync(file, { bigint: true });
  if (!named.isFile() || named.isSymbolicLink()) throw new Error("The rollout is not a regular file");
  const descriptor = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
  try {
    const before = fs.fstatSync(descriptor, { bigint: true });
    if (!before.isFile()) throw new Error("The opened rollout is not a regular file");
    if (!sameVersion(named, before)) throw new Error("The rollout changed while opening");
    if (before.size > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("The rollout exceeds the safe size range");
    const storedSize = Number(before.size);
    if (storedSize === 0) throw new Error("The rollout is empty (0 bytes)");
    const content = compressed ? decompressRollout(descriptor, storedSize, { zstdDecompress, maxDecompressedBytes }) : null;
    const size = content ? content.length : storedSize;
    if (size === 0) throw new Error("The rollout is empty (0 bytes)");
    const parser = recordParser(size, { maxRecordBytes, onRecord, onChunk });
    if (content) {
      for (let position = 0; position < size; position += CHUNK_BYTES) parser.push(content.subarray(position, Math.min(size, position + CHUNK_BYTES)), position);
    } else {
      scanContent(descriptor, size, parser);
    }
    parser.finish();
    const after = fs.fstatSync(descriptor, { bigint: true });
    const current = fs.lstatSync(file, { bigint: true });
    if (!current.isFile() || current.isSymbolicLink() || !sameVersion(before, after) || !sameVersion(after, current)) {
      throw new Error("The rollout changed while reading");
    }
    return { size, storedSize, compressed, identity: fileIdentity(before),
      version: Object.fromEntries(VERSION_FIELDS.map((key) => [key, String(before[key])])) };
  } finally {
    fs.closeSync(descriptor);
  }
}
