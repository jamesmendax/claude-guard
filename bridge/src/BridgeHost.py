"""A discovery-only MCP endpoint. No permission to deliver or read conversations."""
import hashlib
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
import re
import ctypes as ct
from contextlib import closing, ExitStack
from types import ModuleType

kernel = ct.WinDLL("kernel32", use_last_error=True)
nt = ct.WinDLL("ntdll")
PROTOCOL = "guard-identity-v1"
SOURCE = Path(__file__).absolute().parent
BASE = SOURCE.parent
MODE = BASE.parent / "Enabled"
EXPECTED_BINDING = "CLAUDE_GUARD_BRIDGE_BINDING_SHA256"
IDENTITY_PIN = "44b506f86a9e9b832aa691d6d6ea34bbeadd9edd264e4be8cd158db2706f4cd1"
VERSION = "2.7.5+local.13"
SIDECAR = "antigravity-sidecar"
BINDING = BINDING_PIN = IDENTITY = None
RELAY = "native-relay-companion"
ROLES = {"codex": ("claude-bridge", "antigravity-bridge", RELAY),
         "receiver": (),
         "antigravity": ("antigravity-outbound-bridge",)}
VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
CATALOG_PIN = "87e7233a107d45883f95c605684fd7eee96a30d83c04fdc2d5434d1c8475d4be"
LIMIT = 8 * 1024 * 1024
MAX_PENDING = 64
IDLE = 60
CONTROL = b"\x1e"
INIT = "gate/init"
LIST = "gate/catalog"


def require(test):
    if not test:
        raise ValueError("Unverified Bridge connection")


def unique(items):
    obj = dict(items)
    require(len(obj) == len(items))
    return obj


def bad_number(_):
    raise ValueError("Malformed number")


def parse(raw):
    require(0 < len(raw) <= LIMIT)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_number)
    require(isinstance(value, dict))
    return value


def frame(value):
    data = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
    require(len(data) <= LIMIT)
    return data


def ident(value):
    return (type(value) is int and abs(value) <= 9007199254740991 or
            isinstance(value, str) and len(value) <= 1024)


def write(stream, data):
    block = memoryview(data)
    while block:
        amount = stream.write(block)
        require(amount and amount > 0)
        block = block[amount:]
    stream.flush()


def direct(path):
    require(re.fullmatch(r"[a-zA-Z]:\\", path.anchor) and ":" not in str(path)[2:] and path.is_absolute() and path.resolve(strict=True) == path)
    for part in (path, *path.parents):
        require(not part.lstat().st_file_attributes & 0x400)
    require(path.is_file() and path.stat().st_nlink == 1)
    return path


def enabled():
    # Unknown is never permission to start or send. A brief sharing violation
    # during the controller's durable one-byte write is not a manual Off.
    try:
        with direct(MODE).open("rb") as stream:
            value = stream.read(2)
        if value in (b"0", b"1"):
            return value == b"1"
    except FileNotFoundError:
        return False
    except (ValueError, OSError):
        pass
    return None

def load_module():
    # A native sidecar may lack an environment section. Pin the exact
    # verifier independently of the mutable local installation receipt.
    path = direct(SOURCE / "guard_identity.py")
    with path.open("rb") as stream:
        data = stream.read(131072)
    require(hashlib.sha256(data).hexdigest() == IDENTITY_PIN)
    module = ModuleType("host_guard_identity")
    module.__file__ = str(path)
    exec(compile(data, str(path), "exec"), module.__dict__)
    return module


def configure(owner):
    global BINDING, BINDING_PIN, IDENTITY
    require(BINDING is None and owner in ROLES)
    verifier = load_module()
    expected = os.environ.get(EXPECTED_BINDING)
    with ExitStack() as pins:
        binding_file = verifier.PinnedFile(BASE / "binding.json", pins)
        raw = binding_file.read(65536)
        if owner == "receiver" and expected is None:
            # Match this exact binding against the independently pinned
            # dispatcher before starting any native worker.
            expected = hashlib.sha256(raw).hexdigest()
        binding = verifier.parse_binding(raw, expected)
        require(binding.python == Path(sys.executable)
                and binding.state == BASE.parent / "State"
                and verifier.direct_path(binding.state).is_dir())
        declared = dict(binding.helper_hashes)
        require(declared["guard_identity.py"] == IDENTITY_PIN)
        for name in ("BridgeHost.py", "desktop_resident.py"):
            verifier.PinnedFile(SOURCE / name, pins).verify(declared[name])
        verifier.PinnedFile(binding.python, pins).verify(binding.python_sha256)
        verifier.PinnedFile(BASE / "BridgePort.mjs", pins).verify(binding.port_sha256)
        binding_file.check()
    IDENTITY, BINDING, BINDING_PIN = verifier, binding, expected


def selection():
    require(BINDING is not None and digest(BASE / "binding.json") == BINDING_PIN)
    with direct(SOURCE / "gate-tools.json").open("rb") as stream:
        data = stream.read(1048576)
    require(len(data) < 1048576 and hashlib.sha256(data).hexdigest() == CATALOG_PIN)
    return VERSION, SOURCE, parse(data)


def digest(path):
    with direct(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class Process:
    """Hold a Windows process handle. A recycled PID cannot resume a lease."""
    def __init__(self, pid):
        import _winapi as win
        self.handle = win.OpenProcess(0x101000, False, pid)
        try:
            self.image = Path(_image_name(self.handle))
            times = (ct.c_ulonglong * 4)()
            require(kernel.GetProcessTimes(ct.c_void_p(self.handle), *[ct.byref(times, i*8) for i in range(4)]))
            self.created = times[0]
            self.session = _session(pid)
            require(self.session == _session(os.getpid()) > 0 and self.created and self())
        except BaseException:
            self.close()
            raise

    def __call__(self):
        import _winapi as win
        return win.WaitForSingleObject(self.handle, 0) == win.WAIT_TIMEOUT

    def close(self):
        import _winapi as win
        win.CloseHandle(self.handle)

    def query(self, kind, buffer):
        length = ct.c_ulong()
        code = nt.NtQueryInformationProcess(ct.c_void_p(self.handle), kind, ct.byref(buffer),
                                            ct.sizeof(buffer), ct.byref(length))
        require(code == 0 and 0 < length.value <= ct.sizeof(buffer))
        return length.value

    def parent_pid(self):
        fields = (ct.c_size_t * 6)()
        require(self.query(0, fields) == ct.sizeof(fields))
        return fields[5]

    def arguments(self):
        class NativeString(ct.Structure):
            _fields_ = [("length", ct.c_ushort), ("capacity", ct.c_ushort), ("text", ct.c_void_p)]
        buffer = ct.create_string_buffer(65536 + 64)
        size = self.query(60, buffer)
        header = NativeString.from_buffer(buffer)
        start = ct.addressof(buffer)
        require(size >= ct.sizeof(header) and 0 < header.length <= header.capacity
                and header.length % 2 == 0 and header.text
                and start + ct.sizeof(header) <= header.text <= start + size - header.length)
        raw = ct.string_at(header.text, header.length).decode("utf-16-le")
        require(raw and not any(ord(ch) < 32 and ch != "\t" for ch in raw))
        parse_argv = ct.WinDLL("shell32").CommandLineToArgvW
        parse_argv.argtypes = [ct.c_wchar_p, ct.POINTER(ct.c_int)]
        parse_argv.restype = ct.POINTER(ct.c_wchar_p)
        count = ct.c_int()
        args = parse_argv(raw, ct.byref(count))
        require(bool(args))
        try:
            require(count.value == 8 and args[0])
            return list(args[:count.value])
        finally:
            kernel.LocalFree(ct.cast(args, ct.c_void_p))


def _image_name(handle):
    path = ct.create_unicode_buffer(32768)
    size = ct.c_ulong(len(path))
    require(kernel.QueryFullProcessImageNameW(ct.c_void_p(handle), 0, path, ct.byref(size)))
    return path.value


def _session(pid):
    session = ct.c_ulong()
    require(kernel.ProcessIdToSessionId(pid, ct.byref(session)))
    return session.value


def win_parent(owner):
    with closing(Process(os.getpid())) as own:
        parent = Process(own.parent_pid())
        try:
            require(parent.created < own.created and parent.image.name.lower() ==
                    ("codex.exe" if owner == "codex" else "language_server.exe") and parent())
            IDENTITY.check_user(parent.handle)
            return parent
        except BaseException:
            parent.close()
            raise


def authenticate(pipe, pid, source):
    resident = pipe.pins.enter_context(closing(Process(pid)))
    python = BINDING.python
    require(resident.image == python and resident.arguments() ==
            [str(python), "-I", "-B", "-S", "-X", "utf8", str(direct(source / "desktop_resident.py")), "--managed"])
    guard = pipe.pins.enter_context(closing(Process(resident.parent_pid())))
    IDENTITY.check_user(resident.handle)
    IDENTITY.check_user(guard.handle)
    require(0 < guard.created < resident.created and guard.image == BINDING.desktop)
    # Release the binding and image handles on detach. The dispatcher itself
    # holds the full approved bundle and both runtimes for its entire lease.
    installed = IDENTITY.PinnedGuard(SOURCE / "BridgeHost.py", BINDING_PIN, pipe.pins)
    require(installed.check_guard() == BINDING and resident() and guard())
    pipe.alive = lambda: resident() and guard()


def background(target, *args):
    thread = threading.Thread(target=target, args=args, daemon=True)
    thread.start()
    return thread


class LineReader:
    """Use raw descriptors so a shutdown never depends on a daemon's buffered I/O lock."""
    def __init__(self, events, owner, source):
        self.events, self.owner, self.source = events, owner, source

    def run(self):
        pending = bytearray()
        try:
            fd = self.source.fileno()
            source = self.owner
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                current = self.owner() if callable(self.owner) else self.owner
                if not pending:
                    source = current
                pending.extend(chunk)
                while True:
                    end = pending.find(b"\n")
                    if end < 0:
                        break
                    require(end < LIMIT)
                    raw = bytes(pending[:end]).rstrip(b"\r")
                    del pending[:end+1]
                    if raw:
                        self.events.put((source, raw))
                    source = current
                require(len(pending) < LIMIT)
        except (ValueError, OSError):
            pass
        finally:
            source = self.owner() if callable(self.owner) else self.owner
            if isinstance(source, Worker):
                # A closed stdout is not proof of process exit. Keep the host
                # event loop free for offline errors while Windows drains it.
                source.eof = True
                source.close()
                source.process.wait()
            self.events.put((source, None))


class Worker:
    """A lease-owning child. A forwarded request is never replayed across child exits."""
    def __init__(self, gate, name, process):
        self.name, self.process = name, process
        self.state = "init"
        self.deadline = gate.clock() + 30
        self.busy = set()
        self.by_client = {}
        self.by_worker = {}
        self.sequence = 0
        self.wait = []
        self.bytes = 0
        self.snapshot = None
        self.leader = False
        self.backcalls = set()
        self.broken = False
        self.eof = False
        self.reader = background(LineReader(gate.events, self, process.stdout).run)

    def send(self, obj, control=False):
        write(self.process.stdin, (CONTROL if control else b"") + frame(obj))

    def remember(self, request):
        delta = len(frame(request))
        require(len(self.wait) < MAX_PENDING and self.bytes + delta <= LIMIT)
        self.wait.append(request)
        self.bytes += delta

    def close(self):
        try:
            self.process.stdin.close()
        except (OSError, ValueError):
            pass


class Gate:
    def __init__(self, owner, catalog, launch, send, clock=time.monotonic, idle=IDLE, *, version):
        self.pipe = self.receiver = self.source = None
        self.version = version
        self.detaching = False
        self.owner, self.launch, self.output, self.clock = owner, launch, send, clock
        self.idle, self.events = idle, queue.Queue(32)
        self.hello = self.initialized = None
        self.ports, self.pending, self.callbacks = {}, {}, {}
        self.frozen = {}
        self.lead = self.closing = self.uncertain = False
        self.serial = 0
        self.book = {n: catalog[n] for n in ROLES[owner]}
        self.names = {}
        self.tools = []
        for name, entry in self.book.items():
            require(entry["init"]["serverInfo"]["version"] == version)
            for tool in entry["tools"]:
                require(isinstance(tool["name"], str) and tool["name"] not in self.names)
                self.names[tool["name"]] = name
                self.tools.append(tool)

    def answer(self, token, result):
        self.output({"jsonrpc": "2.0", "id": token, "result": result})

    def error(self, token, message, code=-32000):
        self.output({"jsonrpc": "2.0", "id": token, "error": {"code": code, "message": message}})

    def create(self, name):
        require(name in self.book and not self.closing and name not in self.ports)
        require(self.available() and enabled() is True)
        proc = self.launch(self.owner, name, name in self.frozen, self.source)
        try:
            child = Worker(self, name, proc)
        except Exception:
            proc.stdin.close()
            proc.stdout.close()
            proc.wait()
            raise
        self.ports[name] = child
        child.leader = name == RELAY and self.lead
        try:
            child.send(dict(self.hello, id=INIT))
        except (OSError, ValueError):
            self.fail(child)
        return child

    def route(self, request, name):
        token = request["id"]
        child = self.ports.get(name)
        if child and (child.broken or child.eof and child.state != "draining"):
            self.delivery_error(token)
            return
        if not child:
            try:
                child = self.create(name)
            except (OSError, ValueError):
                self.delivery_error(token)
                return
        self.pending[token] = name
        if child.state == "ready":
            self.forward(child, request)
        else:
            try:
                child.remember(request)
            except ValueError:
                del self.pending[token]
                self.error(token, "Bridge queue is full. Nothing was sent.")

    def forward(self, child, request):
        if not self.available() or enabled() is not True:
            self.pending.pop(request["id"], None)
            self.delivery_error(request["id"])
            return
        # A caller can reuse a cancelled request id immediately. Never
        # confuse an older late response with that caller's next message.
        token = request["id"]
        child.sequence += 1
        child.busy.add(token)
        child.by_client[token] = child.sequence
        child.by_worker[child.sequence] = token
        child.deadline = None
        try:
            child.send(dict(request, id=child.sequence))
        except (OSError, ValueError):
            self.fail(child)

    def client(self, msg, current=True):
        require(msg.get("jsonrpc") == "2.0")
        method, token = msg.get("method"), msg.get("id")
        params = msg.get("params", {})
        if "method" not in msg:
            link = self.callbacks.pop(token, None)
            if link:
                child, original = link
                child.backcalls.discard(token)
                if not self.detaching and not child.eof and not child.broken:
                    try:
                        child.send(dict(msg, id=original))
                        self.schedule(child)
                    except (OSError, ValueError):
                        self.fail(child)
                elif not child.busy and not child.backcalls:
                    child.close()
            return
        if not isinstance(params, dict):
            if ident(token):
                self.error(token, "Invalid parameters.", -32602)
            return
        if method == "notifications/initialized" and "id" not in msg:
            require(self.hello and not self.initialized)
            self.initialized = msg
            if self.lead:
                self.promote()
            return
        if method == "notifications/cancelled" and "id" not in msg:
            req = params.get("requestId")
            if not ident(req):
                return
            child = self.ports.get(self.pending.get(req))
            if child and req in child.busy:
                number = child.by_client.pop(req)
                del child.by_worker[number]
                child.busy.remove(req)
                del self.pending[req]
                # A cancelled SDK operation may never reply. The worker's
                # independent busy checks still protect real unfinished work.
                try:
                    child.send(dict(msg, params=dict(params, requestId=number)))
                    self.schedule(child)
                except (ValueError, OSError):
                    self.fail(child)
            elif child:
                child.wait[:] = [m for m in child.wait if m["id"] != req]
                child.bytes = sum(len(frame(m)) for m in child.wait)
                self.pending.pop(req, None)
            return
        if "id" not in msg:
            return
        if not ident(token) or token in self.pending:
            self.error(None, "Invalid or repeated request identifier.", -32600)
        elif method == "initialize" and not self.hello:
            require(isinstance(params.get("protocolVersion"), str) and
                    isinstance(params.get("capabilities"), dict) and
                    isinstance(params.get("clientInfo"), dict))
            version = params["protocolVersion"]
            if version not in VERSIONS:
                version = "2025-11-25"
            self.hello = dict(msg, params=dict(params, protocolVersion=version))
            if self.owner == "codex":
                details = dict(serverInfo={"name": "mcp-bridge", "version": self.version},
                               capabilities={"tools": {"listChanged": True}},
                               instructions="One local Bridge for Claude, Antigravity and the Codex native relay. "
                               "Keep the caller, destination, account and project of each request. "
                               "An uncertain result must be checked before any resend.")
            else:
                details = dict(next(iter(self.book.values()))["init"])
            self.answer(token, dict(details, protocolVersion=version))
        elif method == "ping":
            self.answer(token, {})
        elif not self.initialized:
            self.error(token, "Initialize the Bridge first.", -32002)
        elif method == "tools/list":
            self.answer(token, {"tools": self.tools})
        elif method == "tools/call" and isinstance(params.get("name"), str) and params["name"] in self.names:
            if not current or not self.available() or enabled() is not True:
                self.delivery_error(token)
            elif len(self.pending) >= MAX_PENDING:
                self.error(token, "Bridge queue is full. Nothing was sent.")
            else:
                self.route(msg, self.names[params["name"]])
        else:
            self.error(token, "Unknown tool or method.", -32601)

    def promote(self):
        require(self.owner == "codex")
        self.lead = True
        if not self.available() or not self.initialized or self.clock() < self.worker_retry:
            return
        child = self.ports.get(RELAY)
        if not child:
            try:
                child = self.create(RELAY)
            except (OSError, ValueError):
                self.defer_worker()
                return
        child.leader = True
        if child.state == "ready":
            child.deadline = None

    def schedule(self, child):
        if child.state == "ready":
            child.deadline = None if self.detaching or child.leader or child.busy or child.backcalls else self.clock() + self.idle

    def ready(self, child):
        child.state = "ready"
        self.frozen.pop(child.name, None)
        self.schedule(child)
        while child.wait and child.state == "ready" and self.available():
            request = child.wait.pop(0)
            self.forward(child, request)
        child.bytes = 0

    def control(self, child, msg):
        action = msg.get("op")
        if child.state == "resume" and action == "restored":
            self.ready(child)
        elif child.state == "parking" and action == "held":
            had_waiters = bool(child.wait)
            self.ready(child)
            if not had_waiters and child.deadline is not None:
                child.deadline = self.clock() + min(5, self.idle)
        elif child.state == "parking" and action == "parked":
            require(not child.busy and not child.backcalls)
            child.snapshot = msg.get("state")
            child.state = "draining"
            child.deadline = None
            child.close()
        else:
            raise ValueError("Unexpected worker state")

    def response(self, child, msg):
        if self.detaching and child.state != "ready":
            return
        require(msg.get("jsonrpc") == "2.0")
        token = msg.get("id")
        if "method" in msg:
            if "id" in msg:
                require(child.state == "ready" and ident(token) and len(self.callbacks) < MAX_PENDING)
                self.serial += 1
                alias = "gate/callback/" + str(self.serial)
                self.callbacks[alias] = child, token
                child.backcalls.add(alias)
                child.deadline = None
                msg = dict(msg, id=alias)
            if child.state == "ready":
                self.output(msg)
            return
        require(ident(token))
        expected = self.book[child.name]
        if child.state == "init":
            expected_init = dict(expected["init"], protocolVersion=self.hello["params"]["protocolVersion"])
            require(token == INIT and msg.get("result") == expected_init and "error" not in msg)
            child.state = "list"
            child.send(self.initialized)
            child.send(dict(jsonrpc="2.0", id=LIST, method="tools/list", params={}))
            return
        if child.state == "list":
            require(token == LIST and "error" not in msg and msg.get("result", {}).get("tools") == expected["tools"]
                    and not msg["result"].get("nextCursor"))
            if child.name in self.frozen:
                child.state = "resume"
                child.send({"op": "restore", "state": self.frozen[child.name]}, True)
            else:
                self.ready(child)
            return
        require(type(token) is int and 0 < token <= child.sequence)
        if token not in child.by_worker:
            return  # Suppressed, cancelled or duplicate result.
        original = child.by_worker.pop(token)
        require(child.state == "ready" and original in child.busy and self.pending.get(original) == child.name)
        del child.by_client[original]
        child.busy.remove(original)
        del self.pending[original]
        self.output(dict(msg, id=original))
        self.schedule(child)

    def fail(self, child):
        child.state = "failed"
        child.broken = True
        child.deadline = None
        child.close()

    def ended(self, child):
        code = child.process.wait()
        child.process.stdout.close()
        child.close()
        require(self.ports.pop(child.name) is child)
        for alias in child.backcalls:
            self.callbacks.pop(alias, None)
        if self.available() and not code and child.state == "draining" and not child.broken:
            if child.snapshot is not None:
                self.frozen[child.name] = child.snapshot
            if self.lead and child.name == RELAY:
                self.promote()
            for request in child.wait:
                self.pending.pop(request["id"], None)
                self.route(request, child.name)
            return
        # Only a confirmed idle park can transfer state or move a waiter.
        # A failed restore may already have consumed its snapshot. Settle
        # every old call here. Only a new call may start a demand worker.
        self.frozen.pop(child.name, None)
        for token in child.busy:
            self.pending.pop(token, None)
            self.delivery_error(token, sent=True)
        for request in child.wait:
            self.pending.pop(request["id"], None)
            self.delivery_error(request["id"])
        if child.leader and self.available():
            self.defer_worker()

    def tick(self):
        now = self.clock()
        for child in list(self.ports.values()):
            if child.deadline is None or now < child.deadline:
                continue
            if child.state == "ready":
                require(not child.busy and not child.backcalls and not child.leader)
                child.state = "parking"
                child.deadline = None
                try:
                    child.send({"op": "park"}, True)
                except (OSError, ValueError):
                    self.fail(child)
            else:
                self.fail(child)

    def available(self):
        return (self.pipe is not None and not self.detaching and not self.closing
                and not self.pipe.lost.is_set() and self.pipe.alive())

    def delivery_error(self, token, sent=False):
        message = ("The tool stream ended. Delivery is unknown. Check the receipt before retrying."
                   if sent else "Bridge is unavailable. Nothing was sent.")
        data = {"deliveryState": "unknown"} if sent else {"deliveryState": "not_sent", "sent": False}
        self.output({"jsonrpc": "2.0", "id": token,
                     "error": {"code": -32000, "message": message, "data": data}})

    def pause(self):
        # Do not consume the host stream a second time. Worker EOF, not this
        # event or a control receipt, releases the previous child generation.
        if self.detaching:
            return
        self.detaching = True
        self.lead = False
        for child in self.ports.values():
            child.deadline = None
            child.leader = False
            for request in child.wait:
                self.pending.pop(request["id"], None)
                self.delivery_error(request["id"])
            child.wait.clear()
            child.close()

    def finish_lease(self):
        require(not self.ports and self.receiver is None)
        pipe, self.pipe = self.pipe, None
        if pipe:
            try:
                pipe.stop_reading()
                self.listener.join(2)
                require(not self.listener.is_alive())
                if self.uncertain:
                    result = "uncertain"
                else:
                    result = "drained" if self.closing else "detached"
                try:
                    write(pipe, frame({"op": result}))
                except (ValueError, OSError):
                    pass  # A vanished dispatcher cannot acknowledge the detach.
            finally:
                pipe.__exit__(None, None, None)
        self.detaching = False

    def attach(self, host, parent):
        pipe, pid = private_pipe()
        try:
            version, source, catalog = selection()
            pipe.valid = lambda: parent() and enabled() is True
            authenticate(pipe, pid, source)
            require(pipe.valid() and pipe.alive() and digest(SOURCE / "BridgeHost.py") == host)
            write(pipe, frame(dict(op="gate", revision=PROTOCOL, version=version,
                                   owner=self.owner, pid=os.getpid(), host=host, binding=BINDING_PIN)))
            ack = packet(pipe)
            require(type(ack.get("lead")) is bool and type(ack.get("pid")) is int
                    and ack.get("ready") is True and (self.owner == "codex" or not ack["lead"])
                    and ack == dict(ready=True, pid=pid, revision=PROTOCOL, version=version, lead=ack["lead"]))
            try:
                require(pipe.valid() and pipe.alive() and selection()[:2] == (version, source))
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                write(pipe, frame({"op": "drained" if not parent() or enabled() is False else "detached"}))
                raise
            pipe.initialized = True
            self.listener = background(listen, pipe, self.events)
        except BaseException:
            pipe.__exit__(None, None, None)
            raise
        self.pipe = pipe
        self.version, self.source = version, source
        self.book = {name: catalog[name] for name in ROLES[self.owner]}
        self.lead = ack["lead"]
        # Never restore a parked SDK from another dispatcher generation.
        self.frozen.clear()
        self.uncertain = False
        self.worker_retry = self.clock()
        self.worker_delay = .25

    def maintain(self, host, parent):
        if self.receiver is not None and self.receiver.poll() is not None:
            self.receiver = None
            self.defer_worker()
        if self.detaching and not self.ports and self.receiver is None:
            self.closing |= not parent() or enabled() is False
            self.finish_lease()
            self.retry = self.clock() + .25
        if self.closing or self.detaching:
            return
        if self.pipe is None and self.clock() >= self.retry:
            try:
                require(enabled() is True and parent())
                self.attach(host, parent)
                self.delay = .25
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                self.retry = self.clock() + self.delay
                self.delay = min(4, 2 * self.delay)
                return
        if not self.available() or self.clock() < self.worker_retry:
            return
        if self.owner == "receiver" and self.receiver is None:
            try:
                require(enabled() is True and parent() and self.available())
                self.receiver = self.launch(self.owner, SIDECAR, False, self.source)
            except (OSError, ValueError):
                self.defer_worker()
        elif self.lead and self.initialized and RELAY not in self.ports:
            self.promote()

    def defer_worker(self):
        self.worker_retry = self.clock() + self.worker_delay
        self.worker_delay = min(4, self.worker_delay * 2)

    def handle_event(self, source, raw):
        if isinstance(source, ControlPipe):
            if source is not self.pipe:
                return
            if raw == "lead" and self.owner == "codex" and self.available():
                self.promote()
            else:
                self.pause()
        elif isinstance(source, tuple) and source[0] == "host":
            if raw is None:
                self.closing = True
                self.pause()
            elif not self.closing:
                try:
                    self.client(parse(raw), source[1] is self.pipe and self.available())
                except (ValueError, TypeError, KeyError, RecursionError):
                    self.error(None, "Invalid MCP request.", -32600)
        elif raw is None:
            self.ended(source)
        elif source.state != "failed":
            try:
                if raw.startswith(CONTROL):
                    self.control(source, parse(raw[1:]))
                else:
                    self.response(source, parse(raw))
            except (ValueError, TypeError, KeyError, RecursionError, OSError):
                self.fail(source)
            if self.detaching and not source.busy and not source.backcalls:
                source.close()

    def run(self, incoming, host, parent):
        self.delay, self.retry = .25, self.clock()
        if enabled() is False or not parent():
            return True
        try:
            self.maintain(host, parent)
            if self.owner != "receiver":
                background(LineReader(self.events, lambda: ("host", self.pipe), incoming).run)
            check = self.clock()
            while True:
                now = self.clock()
                if now >= check:
                    if not parent() or enabled() is False:
                        self.closing = True
                    check = now + 1
                if self.closing or (self.pipe and not self.available()):
                    self.pause()
                self.maintain(host, parent)
                if self.closing and not self.ports and self.receiver is None:
                    return not self.uncertain
                timers = [check]
                if self.available():
                    self.tick()
                    timers += [c.deadline for c in self.ports.values() if c.deadline is not None]
                    if self.worker_retry > now:
                        timers.append(self.worker_retry)
                elif not self.pipe and not self.detaching:
                    timers.append(self.retry)
                try:
                    source, raw = self.events.get(timeout=max(0, min(timers) - self.clock()))
                except queue.Empty:
                    continue
                self.handle_event(source, raw)
        finally:
            self.closing = True
            for child in self.ports.values():
                child.close()
            for child in self.ports.values():
                while child.process.poll() is None:
                    try:
                        self.events.get(timeout=.1)
                    except queue.Empty:
                        pass
                self.uncertain |= bool(child.process.returncode)
                child.process.stdout.close()
            self.ports.clear()
            if self.receiver is not None:
                self.receiver.wait()
                self.receiver = None
            if self.pipe:
                self.uncertain = True
                self.finish_lease()


class ControlPipe:
    """One pending, interruptible read. Shutdown never queues behind that read."""
    def __init__(self, handle):
        self.handle = handle
        self.lock = threading.Lock()
        self.pending = None
        self.buffer = bytearray()
        self.listening = True
        self.initialized = False
        self.lost = threading.Event()
        self.pins = ExitStack()
        self.alive = lambda: False

    def __enter__(self):
        return self

    def stop_reading(self):
        with self.lock:
            self.listening = False
            if self.pending is not None:
                self.pending.cancel()

    def __exit__(self, *args):
        import _winapi as api
        self.stop_reading()
        api.CloseHandle(self.handle)
        self.pins.close()

    def read(self, count):
        import _winapi as api
        if not self.buffer:
            with self.lock:
                require(self.listening)
                operation, status = api.ReadFile(self.handle, 1024, overlapped=True)
                self.pending = operation
            try:
                if status == api.ERROR_IO_PENDING and not self.initialized:
                    until = time.monotonic() + 8
                    while api.WaitForSingleObject(operation.event, 250) != 0:
                        if not self.valid() or time.monotonic() >= until:
                            operation.cancel()
                            break
                size, error = operation.GetOverlappedResult(True)
                require(error == 0 and size > 0)
                self.buffer.extend(operation.getbuffer())
            finally:
                with self.lock:
                    self.pending = None
        chunk = self.buffer[:count]
        del self.buffer[:count]
        return chunk

    def write(self, data):
        import _winapi as api
        operation, status = api.WriteFile(self.handle, bytes(data), overlapped=True)
        if status == api.ERROR_IO_PENDING and api.WaitForSingleObject(operation.event, 5000) != 0:
            operation.cancel()
        size, error = operation.GetOverlappedResult(True)
        require(error == 0 and size == len(data))
        return size

    def flush(self):
        pass


def private_pipe():
    # Only enrollment and stop/lead signals travel through this pipe.
    # In particular it never carries any tool input or reply.
    import ctypes as c
    k = c.WinDLL("kernel32", use_last_error=True)
    create = k.CreateFileW
    create.restype = c.c_void_p
    create.argtypes = [c.c_wchar_p, c.c_ulong, c.c_ulong, c.c_void_p, c.c_ulong, c.c_ulong, c.c_void_p]
    endpoint = r"\\.\pipe\LOCAL" + "\\" + BINDING.channel
    handle = create(endpoint, 0xc0000000, 0, None, 3, 0x40110000, None)
    require(handle and handle != c.c_void_p(-1).value)
    try:
        pid = c.c_ulong()
        require(k.GetNamedPipeServerProcessId(c.c_void_p(handle), c.byref(pid)) and pid.value)
    except BaseException:
        k.CloseHandle(c.c_void_p(handle))
        raise
    return ControlPipe(handle), pid.value


def packet(pipe):
    data = bytearray()
    while len(data) <= 1024:
        part = pipe.read(1)
        require(part)
        if part == b"\n":
            return parse(data)
        data.extend(part)
    raise ValueError("Oversized control frame")


def signal_loss(pipe, events):
    # A full queue is already awake. The loop checks lost before every event.
    try:
        events.put_nowait((pipe, "lost"))
    except queue.Full:
        pass


def listen(pipe, events):
    try:
        while True:
            value = packet(pipe)
            require(value in ({"op": "lead"}, {"op": "stop"}))
            if value["op"] == "stop":
                pipe.lost.set()
                signal_loss(pipe, events)
                return
            while pipe.listening:
                try:
                    events.put((pipe, "lead"), timeout=.1)
                    break
                except queue.Full:
                    pass
    except (ValueError, OSError):
        if pipe.listening:
            pipe.lost.set()
            signal_loss(pipe, events)


def launch(owner, role, restore, source):
    require(role in ROLES[owner] or owner == "receiver" and role == SIDECAR and not restore)
    require(source == SOURCE and enabled() is True and digest(BASE / "binding.json") == BINDING_PIN)
    node = direct(BINDING.node)
    entry = direct(BASE / "BridgePort.mjs")
    direct(source / (role + ".mjs"))
    env = os.environ.copy()
    for name in ("NODE_OPTIONS", "NODE_PATH", "NODE_COMPILE_CACHE", "NODE_CHANNEL_FD",
                 "CODEX_BRIDGE_STAGED", "GUARD_GATE_RESTORE", "GUARD_COLD_ROLE"):
        env.pop(name, None)
    for name in ("TEMP", "TMP", "TMPDIR"):
        env[name] = str(BINDING.state)
    env[EXPECTED_BINDING] = BINDING_PIN
    env["CODEX_HOME"] = str(BINDING.codex_home)
    env.pop("ANTIGRAVITY_BRIDGE_CALLER", None)
    env.update(NODE_DISABLE_COMPILE_CACHE="1", PYTHONDONTWRITEBYTECODE="1",
               GUARD_COLD_ROLE=role, GUARD_GATE_RESTORE="1" if restore else "0",
               PSModuleAnalysisCachePath="NUL", CODEX_BRIDGE_TELEMETRY="0", DO_NOT_TRACK="1")
    if owner == "receiver":
        env.pop("GUARD_COLD_ROLE", None)
        env.pop("GUARD_GATE_RESTORE", None)
        return subprocess.Popen([str(node), str(entry), role + ".mjs"], env=env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW)
    if owner == "codex":
        env.pop("CODEX_APP_TOOLS_PIPE_PATH", None)
        env["CODEX_BRIDGE_DESKTOP_TASKS"] = "1"
        env["CODEX_BRIDGE_AUTOSTART"] = "0"
        if role == "antigravity-bridge":
            env["ANTIGRAVITY_BRIDGE_CALLER"] = "codex"
        if role != "claude-bridge":
            env.pop("CODEX_BIN", None)
    return subprocess.Popen([str(node), str(entry), role + ".mjs"], env=env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            bufsize=0, close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW)


def main():
    import msvcrt
    require(len(sys.argv) == 2 and sys.argv[1] in ROLES and sys.maxsize > 2**32 and
            sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and sys.flags.utf8_mode)
    require(direct(Path(__file__)) == SOURCE / "BridgeHost.py")
    if enabled() is False:
        return 0
    owner = sys.argv[1]
    configure(owner)
    host = dict(BINDING.helper_hashes)["BridgeHost.py"]
    if owner != "receiver":
        for fd in (0, 1):
            msvcrt.setmode(fd, os.O_BINARY)
    with closing(win_parent(owner)) as parent:
        version, _, catalog = selection()
        gate = Gate(owner, catalog, launch, lambda response: write(sys.stdout.buffer, frame(response)),
                    version=version)
        incoming = None if owner == "receiver" else sys.stdin.buffer
        return 0 if gate.run(incoming, host, parent) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        sys.exit(1)
