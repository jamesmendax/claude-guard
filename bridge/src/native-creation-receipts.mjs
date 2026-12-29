import { binding } from "./public-binding.mjs";
import fs from "node:fs";
import path from "node:path";
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { homeDir } from "./platform.mjs";
import { fileIdentity, sameFileIdentity } from "./file-identity.mjs";

const accessDigest = binding.helperHashes["BridgeReceiptAccess.exe"];

function directWindowsPath(file, directory) {
  if (!/^[A-Za-z]:\\/.test(file) || file.slice(2).includes(":") || path.resolve(file) !== file) throw Error("Unsafe Windows receipt location");
  for (let node = file; ; node = path.dirname(node)) {
    const stat = fs.lstatSync(node);
    if (stat.isSymbolicLink() || (node !== file || directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1)
        || fs.realpathSync.native(node).toLowerCase() !== node.toLowerCase()) throw Error("Unsafe Windows receipt location");
    if (path.dirname(node) === node) return file;
  }
}

function windowsReceiptDirectory(directory) {
  const root = path.dirname(directory);
  const leaf = path.basename(directory);
  if (root.toLowerCase() !== binding.codexHome.toLowerCase() ||
      !["bridge-native-creations", "bridge-remote-deliveries"].includes(leaf)) throw Error("Unexpected native receipt store");
  const file = path.join(directWindowsPath(root, true), leaf);
  if (fs.lstatSync(file, { throwIfNoEntry: false })) directWindowsPath(file, true);
  return file;
}

function verifyWindowsAccess(area, directory, key, initialize = false) {
  const module = directWindowsPath(fileURLToPath(import.meta.url), false);
  const exe = directWindowsPath(path.join(path.dirname(module), "BridgeReceiptAccess.exe"), false);
  const temp = directWindowsPath(binding.state, true);
  if (createHash("sha256").update(fs.readFileSync(exe)).digest("hex") !== accessDigest) throw Error("Native receipt helper integrity check failed");
  const root = path.dirname(directWindowsPath(area, true));
  const args = [initialize ? "--initialize" : "--verify", root, String(directory.ino)];
  if (key) args.push(String(key.ino));
  const result = spawnSync(exe, args, {
    cwd: temp, shell: false, windowsHide: true, timeout: 10000, maxBuffer: 1024, encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    env: {
      SystemRoot: directWindowsPath(process.env.SystemRoot, true), WINDIR: directWindowsPath(process.env.SystemRoot, true),
      CLAUDE_GUARD_BRIDGE_BINDING_SHA256: process.env.CLAUDE_GUARD_BRIDGE_BINDING_SHA256,
      TEMP: temp, TMP: temp, TMPDIR: temp,
      HOME: temp, USERPROFILE: temp, LOCALAPPDATA: temp, APPDATA: temp, XDG_CACHE_HOME: temp,
      DOTNET_CLI_HOME: temp, NODE_DISABLE_COMPILE_CACHE: "1", DOTNET_CLI_TELEMETRY_OPTOUT: "1",
      COMPlus_EnableDiagnostics: "0"
    }
  });
  if (result.error || result.status !== 0 || result.signal || result.stderr || result.stdout !== "verified") {
    throw Error("Unexpected native authority access (check " + (result.status ?? "unavailable") + ")");
  }
}

const sameFile = (left, right) => ["dev", "ino", "size", "mode", "uid", "nlink", "mtimeNs", "ctimeNs"].every(field => left[field] === right[field]);

export const creationIdValid = value => typeof value === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value);
export function creationRequestHash(args) {
  const canonical = value => Array.isArray(value) ? value.map(canonical) : value && typeof value === "object"
    ? Object.fromEntries(Object.keys(value).sort().filter(k => value[k] !== undefined).map(k => [k, canonical(value[k])])) : value;
  return createHash("sha256").update(JSON.stringify(canonical(args))).digest("hex");
}

// Stores only exact native creation requests and their results. A missing or
// pending receipt never permits dispatch again, including after a restart.
export class NativeCreationReceipts {
  #key;
  #keyBoundary;
  #keyDirectoryBoundary;
  #keyDirectory;
  constructor({ directory = path.join(process.platform === "win32" ? binding.codexHome : (process.env.CODEX_HOME ?? path.join(homeDir(), ".codex")), "bridge-native-creations"), accountProviders = ["claude", "codex"] } = {}) {
    if (!["claude,codex", "codex"].includes(accountProviders?.join())) throw Error("Invalid receipt account providers");
    this.accountProviders = Object.freeze([...accountProviders]);
    this.directory = path.resolve(directory);
    this.#keyDirectory = path.join(path.dirname(this.directory), "bridge-native-creation-authority");
  }
  #signingKey(create = false) {
    let newArea = false;
    if (create) {
      try {
        fs.mkdirSync(this.#keyDirectory, { mode: 0o700 });
        newArea = true;
      } catch (error) { if (error.code !== "EEXIST") throw error; }
    }
    const directory = fs.lstatSync(this.#keyDirectory, { bigint: true });
    if (process.platform === "win32") directWindowsPath(this.#keyDirectory, true);
    const canonical = fs.realpathSync.native(this.#keyDirectory);
    if (!directory.isDirectory() || directory.isSymbolicLink() ||
        process.platform !== "win32" && ((directory.mode & 0o077n) || directory.uid !== BigInt(process.getuid())) ||
        this.#keyDirectoryBoundary && (this.#keyDirectoryBoundary.path !== canonical || !sameFileIdentity(this.#keyDirectoryBoundary, fileIdentity(directory)))) {
      throw Error("Unsafe native creation authority directory");
    }
    if (process.platform === "win32" && create) verifyWindowsAccess(canonical, directory, null, newArea);
    this.#keyDirectoryBoundary ??= { path: canonical, ...fileIdentity(directory) };
    const file = path.join(canonical, "signing-key");
    if (create) {
      let created, createdBoundary;
      try {
        created = fs.openSync(file, "wx", 0o600);
        createdBoundary = fs.fstatSync(created, { bigint: true });
        if (process.platform === "win32") verifyWindowsAccess(canonical, directory, createdBoundary, true);
        fs.writeFileSync(created, randomBytes(32));
        fs.fsyncSync(created);
      }
      catch (error) {
        if (created !== undefined) {
          fs.closeSync(created);
          created = undefined;
          const failed = fs.lstatSync(file, { bigint: true });
          if (sameFileIdentity(fileIdentity(failed), fileIdentity(createdBoundary)) && !failed.isSymbolicLink()) fs.unlinkSync(file);
        }
        if (error.code !== "EEXIST") throw error;
      }
      finally { if (created !== undefined) fs.closeSync(created); }
    }
    const before = fs.lstatSync(file, { bigint: true });
    if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1n || before.size !== 32n ||
        process.platform !== "win32" && ((before.mode & 0o077n) || before.uid !== BigInt(process.getuid()))) throw Error("Unsafe native creation signing key");
    if (process.platform === "win32") verifyWindowsAccess(canonical, directory, before);
    const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
    let key;
    try {
      const opened = fs.fstatSync(fd, { bigint: true });
      if (!opened.isFile() || !sameFile(before, opened)) throw Error("Native creation signing key changed");
      const bytes = Buffer.alloc(33);
      let count = 0, read;
      while (count < bytes.length && (read = fs.readSync(fd, bytes, count, bytes.length - count, count))) count += read;
      key = bytes.subarray(0, count);
      const after = fs.fstatSync(fd, { bigint: true });
      const current = fs.lstatSync(file, { bigint: true });
      if (key.length !== 32 || current.isSymbolicLink() || !sameFile(opened, after) || !sameFile(after, current)) throw Error("Native creation signing key changed");
    } finally { fs.closeSync(fd); }
    if (this.#keyBoundary && (!sameFileIdentity(this.#keyBoundary, fileIdentity(before)) || !timingSafeEqual(this.#key, key))) throw Error("Native creation signing key changed");
    this.#keyBoundary ??= fileIdentity(before);
    this.#key ??= key;
    return this.#key;
  }
  #signature(row, create = false) {
    const { signature, ...payload } = row;
    return createHmac("sha256", this.#signingKey(create)).update("native-creation-receipt-v1\0").update(creationRequestHash(payload)).digest("hex");
  }
  file(id) {
    if (!creationIdValid(id)) throw Error("Invalid native creation receipt id");
    if (process.platform === "win32") {
      const directory = windowsReceiptDirectory(this.directory);
      if (this.boundary && this.boundary.path.toLowerCase() !== directory.toLowerCase()) throw Error("Native creation receipt directory changed");
      this.directory = directory;
      this.#keyDirectory = path.join(path.dirname(directory), "bridge-native-creation-authority");
    }
    fs.mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    if (process.platform === "win32") directWindowsPath(this.directory, true);
    const st = fs.lstatSync(this.directory, { bigint: true });
    if (!st.isDirectory() || st.isSymbolicLink()) throw Error("Unsafe native creation receipt directory");
    const canonical = fs.realpathSync.native(this.directory);
    if (this.boundary && (this.boundary.path !== canonical || !sameFileIdentity(this.boundary, fileIdentity(st)))) throw Error("Native creation receipt directory changed");
    this.boundary ??= { path: canonical, ...fileIdentity(st) };
    this.directory = canonical;
    return path.join(canonical, id + ".json");
  }
  read(id, accounts, hash) {
    const file = this.file(id);
    let fd, receiptFound = false;
    try {
      const before = fs.lstatSync(file, { bigint: true });
      receiptFound = true;
      if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1n || before.size > 1024n * 1024n) throw Error("Unsafe native creation receipt");
      fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
      const opened = fs.fstatSync(fd, { bigint: true });
      if (!opened.isFile() || !sameFile(before, opened)) throw Error("Native creation receipt changed");
      const bytes = Buffer.alloc(1024 * 1024 + 1);
      let count = 0, n;
      while ((n = fs.readSync(fd, bytes, count, bytes.length - count, count))) { count += n; if (count > 1024 * 1024) throw Error("Oversized native creation receipt"); }
      const after = fs.fstatSync(fd, { bigint: true });
      const current = fs.lstatSync(this.file(id), { bigint: true });
      if (current.isSymbolicLink() || !sameFile(opened, after) || !sameFile(after, current) || BigInt(count) !== opened.size) throw Error("Native creation receipt changed");
      const row = JSON.parse(bytes.subarray(0, count).toString());
      if (row.version !== 1 || row.id !== id || row.hash !== hash || creationRequestHash(row.args) !== hash ||
          !accounts || Object.keys(row.accounts ?? {}).sort().join() !== this.accountProviders.join() || this.accountProviders.some(k => !accounts[k] || row.accounts?.[k] !== accounts[k]) ||
          typeof row.executorThreadId !== "string" || !["pending", "completed", "failed"].includes(row.state)) throw Error("Native creation receipt binding mismatch");
      if (typeof row.signature !== "string" || !/^[a-f0-9]{64}$/.test(row.signature) ||
          !timingSafeEqual(Buffer.from(row.signature, "hex"), Buffer.from(this.#signature(row), "hex"))) throw Error("Native creation receipt signature is invalid; ownership recovery is blocked");
      return row;
    } catch (e) { if (e.code === "ENOENT" && !receiptFound) return null; throw e; }
    finally { if (fd !== undefined) fs.closeSync(fd); }
  }
  reserve(id, args, accounts, executorThreadId) {
    const row = { version: 1, id, hash: creationRequestHash(args), args, accounts, executorThreadId, state: "pending" };
    this.write(row, true); return row;
  }
  write(row, exclusive = false) {
    const file = this.file(row.id), tmp = exclusive ? file : file + "." + randomUUID() + ".pending";
    const bytes = JSON.stringify({ ...row, signature: this.#signature(row, exclusive) });
    if (Buffer.byteLength(bytes) > 1024 * 1024) throw Error("Oversized native creation receipt");
    const fd = fs.openSync(tmp, "wx", 0o600);
    try { fs.writeFileSync(fd, bytes); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    if (!exclusive) fs.renameSync(tmp, file);
  }
}
