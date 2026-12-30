"""Guard-owned dispatcher for local Bridge workers. No message content or UI."""
import ctypes as c
import hashlib
import msvcrt
import json
import re
import stat
import os
import sys
import threading
import time
from contextlib import ExitStack
from ctypes import wintypes as w
from pathlib import Path
from types import MappingProxyType, ModuleType
from typing import NamedTuple

D, P, I = w.DWORD, c.c_void_p, c.c_int


def api(dll, name, restype, *argtypes):
    function = getattr(dll, name)
    function.restype = restype
    function.argtypes = argtypes
    return function

K = c.WinDLL("kernel32", use_last_error=True)
A = c.WinDLL("advapi32", use_last_error=True)
BAD = P(-1).value
VERSION = "2.7.5+local.13"
EXPECTED_BINDING = "CLAUDE_GUARD_BRIDGE_BINDING_SHA256"
OWNERS = ("codex", "claude", "antigravity")
ROUTES = MappingProxyType({
    ("claude-bridge.mjs", "codex"): (("codex", "claude"), ("codex", "claude-cli"), ("codex", "assistant")),
    ("native-relay-companion.mjs", "codex"): (),
    ("index.mjs", "claude"): (("claude", "codex"), ("claude-cli", "codex")),
    ("antigravity-bridge.mjs", "codex"): (("codex", "antigravity"),),
    ("antigravity-bridge.mjs", "claude"): (("claude", "antigravity"), ("claude-cli", "antigravity")),
    ("antigravity-outbound-bridge.mjs", "antigravity"): (("antigravity", "codex"), ("antigravity", "claude"),
                                                          ("antigravity", "assistant")),
    ("antigravity-sidecar.mjs", "antigravity"): (),
})
NATIVE = ("antigravity-sidecar.mjs", "antigravity")
server_process = api(K, "GetNamedPipeServerProcessId", I, P, P)
GATE_ROLES = {
    "codex": frozenset(("claude-bridge.mjs", "native-relay-companion.mjs", "antigravity-bridge.mjs")),
    "antigravity": frozenset(("antigravity-outbound-bridge.mjs",)),
    "receiver": frozenset((NATIVE[0],))
}
MAX_CLIENTS = 96
MAX_PORTS = 160
MAX_INSTANCES = 255
RELAY = ("native-relay-companion.mjs", "codex")
client_pid = api(K, "GetNamedPipeClientProcessId", I, P, P)
get_memory = api(K, "K32GetProcessMemoryInfo", I, P, P, D)
get_exit_code = api(K, "GetExitCodeProcess", I, P, P)
query_process = api(c.WinDLL("ntdll"), "NtQueryInformationProcess", w.LONG, P, D, P, D, P)
parse_command_line = api(c.WinDLL("shell32"), "CommandLineToArgvW", c.POINTER(w.LPWSTR), w.LPCWSTR, P)


class MemoryCounters(c.Structure):
    _fields_ = [("size", D), ("faults", D), ("peak_set", c.c_size_t), ("set", c.c_size_t),
                ("peak_paged", c.c_size_t), ("paged", c.c_size_t),
                ("peak_nonpaged", c.c_size_t), ("nonpaged", c.c_size_t),
                ("pagefile", c.c_size_t), ("peak_pagefile", c.c_size_t), ("private", c.c_size_t)]


class NativeString(c.Structure):
    _fields_ = [("length", w.USHORT), ("capacity", w.USHORT), ("buffer", P)]


def require(ok):
    if not ok:
        raise OSError("Bridge identity or lifecycle verification failed.")


def private_bytes(handle):
    counters = MemoryCounters()
    counters.size = c.sizeof(counters)
    require(get_memory(handle, c.byref(counters), counters.size) and counters.private)
    return counters.private


class PrivateMemory(MemoryCounters):
    _fields_ = [("resident", c.c_size_t), ("shared_commit", c.c_size_t)]


def measured_memory(handle):
    # PrivateUsage includes non-resident allocations. Never substitute it
    # for private RAM when the operating system lacks the extended counter.
    info = PrivateMemory()
    info.size = c.sizeof(info)
    info.resident = c.c_size_t(-1).value
    if get_memory(handle, c.byref(info), info.size) and info.private:
        return info.private, info.resident if info.resident <= info.set else None
    return private_bytes(handle), None


def process_state(process):
    state = wait_process(process.handle, 0)
    if state == WAIT_TIMEOUT:
        return None
    result = D()
    require(state == 0 and get_exit_code(process.handle, c.byref(result)))
    return result.value


def windows_argv(text):
    require(text and not any(ord(ch) < 32 and ch != "\t" for ch in text))
    count = I()
    argv = parse_command_line(text, c.byref(count))
    require(bool(argv))
    try:
        require(1 <= count.value <= 8 and argv[0])
        return [argv[index] for index in range(count.value)]
    finally:
        release(c.cast(argv, P))


def command_args(process):
    # ProcessCommandLineInformation returns a UNICODE_STRING in the supplied
    # buffer. The Windows command line limit includes its trailing wide NUL.
    value, size = c.create_string_buffer(65536 + 64), D()
    require(query_process(process.handle, 60, value, c.sizeof(value), c.byref(size)) == 0)
    record = NativeString.from_buffer(value)
    address = c.addressof(value)
    require(c.sizeof(record) <= size.value <= c.sizeof(value) and record.buffer
            and 0 < record.length <= min(record.capacity, 65532) and record.length % 2 == 0
            and address + c.sizeof(record) <= record.buffer
            and (record.buffer - address) % 2 == 0
            and record.buffer + record.length <= address + size.value)
    text = c.string_at(record.buffer, record.length).decode("utf-16-le")
    return windows_argv(text)


def verify_worker(process, role, install):
    args = command_args(process)
    node = install.binding.node
    require(process.image == node and len(args) == 3 and Path(args[0]) == node
            and Path(args[1]) == install.port.path and args[2] == role)
    install.check_worker(role)


def verify_gate(process, owner, install):
    python = install.binding.python
    entry = install.helpers["BridgeHost.py"].path
    require(owner in GATE_ROLES and process.image == python and command_args(process) ==
            [str(python), "-I", "-B", "-S", "-X", "utf8", str(entry), owner])
    install.check_gate()


def verify_parent(processes, handles, load_identity, pid, ppid):
    first = processes.snapshot()
    guard = processes.inspect(ppid, handles)
    own = processes.inspect(pid, handles)
    identity = load_identity()
    require(own.session == guard.session > 0 and 0 < guard.created < own.created
            and own.image == identity.python and guard.image == identity.desktop
            and first.get(pid) == (ppid, identity.python.name.lower())
            and first.get(ppid, (0, ""))[1] == identity.desktop.name.lower())
    current = processes.snapshot()
    require(current.get(pid) == first[pid] and current.get(ppid) == first[ppid]
            and identity_key(load_identity()) == identity_key(identity)
            and processes.alive(guard) and processes.alive(own))
    return guard, own, identity


REVISION = "guard-identity-v1"
WAIT_TIMEOUT = 258
NO_PACKAGE = 15700
GUI_NAME = "claudeguardnative.exe"
CONSOLE_NAME = "claudeguardnativeconsole.exe"
CLIENT_NAME = "claude.exe"
close = api(K, "CloseHandle", I, P)
create = api(K, "CreateNamedPipeW", P, w.LPCWSTR, D, D, D, D, D, D, P)
connect = api(K, "ConnectNamedPipe", I, P, P)
read = api(K, "ReadFile", I, P, P, D, P, P)
write = api(K, "WriteFile", I, P, P, D, P, P)
peek = api(K, "PeekNamedPipe", I, P, P, D, P, P, P)
security = api(A, "ConvertStringSecurityDescriptorToSecurityDescriptorW", I, w.LPCWSTR, D, P, P)
client_session = api(K, "GetNamedPipeClientSessionId", I, P, P)
get_session = api(K, "ProcessIdToSessionId", I, D, P)
take_snapshot = api(K, "CreateToolhelp32Snapshot", P, D, D)
first = api(K, "Process32FirstW", I, P, P)
more = api(K, "Process32NextW", I, P, P)
open_process = api(K, "OpenProcess", P, D, I, D)
process_id = api(K, "GetProcessId", D, P)
wait_process = api(K, "WaitForSingleObject", D, P, D)
package_family = api(K, "GetPackageFamilyName", w.LONG, P, P, P)
image_path = api(K, "QueryFullProcessImageNameW", I, P, D, w.LPWSTR, P)
in_job = api(K, "IsProcessInJob", I, P, P, P)
filetimes = api(K, "GetProcessTimes", I, P, P, P, P, P)
release = api(K, "LocalFree", P, P)


class Entry(c.Structure):
    _fields_ = [("size", D), ("refs", D), ("pid", D), ("heap", c.c_size_t),
                ("mod", D), ("threads", D), ("parent", D), ("priority", I),
                ("flags", D), ("name", c.c_wchar * 260)]


class Attributes(c.Structure):
    _fields_ = [("size", D), ("sd", P), ("inherit", I)]


def session(pid):
    value = D()
    if not get_session(pid, c.byref(value)):
        raise OSError("Cannot identify the active Windows session.")
    return value.value


class ProcessEvidence(NamedTuple):
    handle: int
    session: int
    created: int
    image: Path
    in_job: bool


class WindowsProcesses:
    session = staticmethod(session)

    def snapshot(self):
        result = {}
        snap = take_snapshot(2, 0)
        if snap == BAD:
            raise OSError("Process inventory unavailable.")
        try:
            row = Entry()
            row.size = c.sizeof(row)
            ok = first(snap, c.byref(row))
            while ok:
                result[row.pid] = (row.parent, row.name.lower())
                ok = more(snap, c.byref(row))
            if c.get_last_error() != 18:
                raise OSError("Incomplete process inventory.")
            return result
        finally:
            close(snap)

    @staticmethod
    def alive(process):
        return wait_process(process.handle, 0) == WAIT_TIMEOUT

    @staticmethod
    def unpackaged(process):
        length = D()
        return package_family(process.handle, c.byref(length), None) == NO_PACKAGE

    @staticmethod
    def job_member(process):
        guarded = I()
        return bool(in_job(process.handle, None, c.byref(guarded)) and guarded.value)

    def inspect(self, pid, handles):
        # Keep the process object pinned through the second inventory.
        handle = open_process(0x101000, 0, pid)
        if not handle:
            raise OSError("Cannot inspect a Claude session process.")
        handles.callback(close, handle)
        times = (c.c_ulonglong * 4)()
        path, size = c.create_unicode_buffer(32768), D(32768)
        guarded = I()
        if (process_id(handle) != pid or wait_process(handle, 0) != WAIT_TIMEOUT
                or not filetimes(handle, *[c.byref(times, 8*i) for i in range(4)])
                or times[0] <= 0
                or not image_path(handle, 0, path, c.byref(size))
                or not in_job(handle, None, c.byref(guarded))):
            raise OSError("Incomplete process evidence.")
        return ProcessEvidence(handle, session(pid), times[0], Path(path.value), bool(guarded.value))


def bootstrap_read(location, maximum):
    # The launching Guard already holds the bundle open. Check the local name
    # and open file again before using bytes to load the identity module.
    require(location.is_absolute() and location.resolve(strict=True) == location
            and location.drive and not str(location).startswith("\\"))
    for entry in (location, *location.parents):
        require(not entry.lstat().st_file_attributes & 0x400)
    with location.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(maximum + 1)
        current = location.lstat()
        require(len(raw) <= maximum and opened.st_nlink == current.st_nlink == 1
                and opened.st_ino and stat.S_ISREG(opened.st_mode)
                and os.path.samestat(opened, current) and location.resolve(strict=True) == location)
        return raw


def load_identity_module(bootstrap, expected):
    require(isinstance(expected, str) and re.fullmatch(r"[0-9a-f]{64}", expected))
    binding = bootstrap_read(bootstrap.parent.parent / "binding.json", 65536)
    require(hashlib.sha256(binding).hexdigest() == expected)
    declared = json.loads(binding.decode("utf-8"), object_pairs_hook=unique_fields)
    location = bootstrap.with_name("guard_identity.py")
    source = bootstrap_read(location, 131072)
    require(hashlib.sha256(source).hexdigest() == declared["helperHashes"]["guard_identity.py"])
    module = ModuleType("guard_identity")
    module.__file__ = str(location)
    sys.modules[module.__name__] = module
    try:
        # Isolated Python does not search this directory for imports.
        exec(compile(source, str(location), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(module.__name__, None)
        raise
    return module


def client_roster(processes, table, user_session):
    return {pid for pid, (_, name) in table.items()
            if name == CLIENT_NAME and processes.session(pid) == user_session}


def guard_owner(pid, table, inspect, processes, identity):
    client = child = inspect(pid)
    if not child.in_job:
        return None
    visited = {pid}
    for _ in range(32):
        parent = table[pid][0]
        if parent not in table or parent in visited:
            return None
        visited.add(parent)
        ancestor = inspect(parent)
        if ancestor.created >= child.created:
            return None
        name = ancestor.image.name.lower()
        desktop = identity.desktop.name.lower()
        console = identity.console.name.lower()
        if name in (desktop, console):
            expected = identity.desktop if name == desktop else identity.console
            if ancestor.image != expected or child.image.name.lower() != CLIENT_NAME:
                return None
            if name == console and (client.image != child.image or not processes.unpackaged(child)):
                return None
            return GUI_NAME if name == desktop else CONSOLE_NAME
        if not ancestor.in_job:
            return None
        child, pid = ancestor, parent
    return None


def identity_key(identity):
    return (identity.version, identity.desktop, identity.console,
            identity.desktop_sha256, identity.console_sha256)


def protected_cli(load_identity, check_cli, pid, process_start, processes=None, user_session=None):
    """Verify a specific live CLI, pinned to its direct console parent."""
    if (type(pid) is not int or not 0 < pid <= 0x7fffffff
            or not isinstance(process_start, str) or not 1 <= len(process_start) <= 19
            or not process_start.isascii() or not process_start.isdecimal() or process_start[0] == "0"
            or int(process_start) > 2650467743999999999):
        raise ValueError("Invalid CLI identity.")
    identity = load_identity()
    processes = processes if processes is not None else WindowsProcesses()
    user = processes.session(os.getpid()) if user_session is None else user_session
    table = processes.snapshot()
    parent, name = table.get(pid, (0, ""))
    if (identity.cli is None or user <= 0 or name != CLIENT_NAME
            or not 0 < parent <= 0x7fffffff or parent == pid
            or table.get(parent, (0, ""))[1] != identity.console.name.lower()):
        raise OSError("Unverified CLI parent.")
    with ExitStack() as handles:
        child = processes.inspect(pid, handles)
        guard = processes.inspect(parent, handles)
        if (child.session != user or guard.session != user or child.image != identity.cli
                or str(child.created) != process_start or not child.in_job
                or not processes.unpackaged(child) or guard.image != identity.console
                or not 0 < guard.created < child.created):
            raise OSError("Unverified CLI process.")
        check_cli()
        if identity_key(load_identity()) != identity_key(identity):
            raise OSError("Guard selection changed.")
        current = processes.snapshot()
        if (current.get(pid) != table[pid] or current.get(parent) != table[parent]
                or not processes.job_member(child) or not processes.alive(guard)
                or not processes.alive(child)):
            raise OSError("The CLI or Guard changed during verification.")
        return {"cliPid": pid, "processStart": process_start,
                "guardPid": parent, "guardStart": str(guard.created)}


def protected_desktop(load_identity, processes=None, user_session=None):
    # The Windows handles stay pinned until both the roster and release
    # selection have been confirmed. The console owner only permits coexistence.
    try:
        identity = load_identity()
        processes = processes if processes is not None else WindowsProcesses()
        user_session = processes.session(os.getpid()) if user_session is None else user_session
        if user_session <= 0:
            return False
        table = processes.snapshot()
        clients = client_roster(processes, table, user_session)
        checked = {}
        with ExitStack() as handles:
            def inspect(pid):
                if pid not in checked:
                    evidence = processes.inspect(pid, handles)
                    if (evidence.session != user_session or
                            evidence.image.name.lower() != table[pid][1]):
                        raise OSError("Process identity changed.")
                    checked[pid] = evidence
                return checked[pid]

            owners = [guard_owner(pid, table, inspect, processes, identity) for pid in clients]
            if None in owners or GUI_NAME not in owners:
                return False
            current = processes.snapshot()
            return (client_roster(processes, current, user_session) == clients
                    and all(current.get(pid) == table[pid] for pid in checked)
                    and identity_key(load_identity()) == identity_key(identity)
                    and all(processes.alive(evidence) for evidence in checked.values()))
    except Exception:
        # A missing or changing fact is never a protected-session verdict.
        return False


def make_pipe(path, initial):
    sd = P()
    if not security("D:P(A;;GA;;;OW)", 1, c.byref(sd), None):
        raise c.WinError(c.get_last_error())
    try:
        attr = Attributes(c.sizeof(Attributes), sd, 0)
        # First-instance check prevents multiple dispatchers. No remote clients.
        handle = create(path, 3 | (0x80000 if initial else 0), 8, MAX_INSTANCES, 4096, 4096, 2000, c.byref(attr))
        if handle == BAD:
            raise c.WinError(c.get_last_error())
        return handle
    finally:
        release(sd)


def unique_fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def packet(handle, timeout):
    until = time.monotonic() + timeout
    buffer = bytearray()
    while time.monotonic() < until:
        ready, count = D(), D()
        if not peek(handle, None, 0, None, c.byref(ready), None):
            return None
        if not ready.value:
            time.sleep(.045 if timeout < 10 else .15)
            continue
        if ready.value + len(buffer) > 512:
            return None
        block = c.create_string_buffer(ready.value)
        if not read(handle, block, ready.value, c.byref(count), None):
            return None
        buffer.extend(block.raw[:count.value])
        if b"\n" in buffer:
            return json.loads(buffer, object_pairs_hook=unique_fields)
    return None


def answer(handle, payload):
    raw = (json.dumps(payload) + "\n").encode()
    sent = D()
    if not write(handle, raw, len(raw), c.byref(sent), None) or sent.value != len(raw):
        raise OSError("Local client disconnected.")


def peer_pid(handle, user_session):
    sid, pid = D(), D()
    require(client_session(handle, c.byref(sid)) and sid.value == user_session
            and client_pid(handle, c.byref(pid)) and 0 < pid.value <= 0x7fffffff)
    return pid.value


def join_role(data, pid):
    require(isinstance(data, dict) and set(data) == {"op", "revision", "pid", "version", "role", "owner"}
            and data["op"] == "join" and data["revision"] == REVISION and data["version"] == VERSION
            and type(data["pid"]) is int and data["pid"] == pid
            and isinstance(data["role"], str) and isinstance(data["owner"], str))
    role = data["role"], data["owner"]
    require(role in ROUTES)
    return role


def enabled(root):
    try:
        return bootstrap_read(root.parent / "Enabled", 1) == b"1"
    except (OSError, ValueError):
        return False


def receiver_pipe(identity):
    directory = str(identity.codex_home / "antigravity-bridge").lower()
    key = hashlib.sha256(directory.encode("utf-8")).hexdigest()[:24]
    return r"\\.\pipe\LOCAL\codex-bridge-antigravity-" + key


def direct_app(path):
    require(re.fullmatch(r"[A-Za-z]:\\", path.anchor)
            and path.resolve(strict=True) == path and path.is_file()
            and not any(item.lstat().st_file_attributes & 0x400 for item in (path, *path.parents)))


def receiver_ready(port, processes, endpoint):
    # No tool content or conversations. Confirm the actual local endpoint owner
    # before sending a bounded status frame, and recheck after the reply.
    try:
        with open(endpoint, "r+b", buffering=0) as stream:
            handle = msvcrt.get_osfhandle(stream.fileno())
            pid = D()
            require(server_process(handle, c.byref(pid)) and pid.value == process_id(port.process.handle)
                    and processes.alive(port.process))
            frame = b'{"operation":"status"}\n'
            require(stream.write(frame) == len(frame))
            response = packet(handle, 1.5)
            require(isinstance(response, dict) and set(response) == {"result"})
            row = response["result"]
            return (row["available"] is True and row["transport"] == "native-agentapi"
                    and row["permissionPolicy"] == "native-unchanged" and processes.alive(port.process))
    except (OSError, ValueError, TypeError, KeyError):
        return False


class Port:
    def __init__(self, role, process, handles):
        self.role = role
        self.process = process
        self.handles = handles
        self.done = False
        self.active = 0
        self.idle_loss = self.unconfirmed = False
        self.wake = threading.Event()
        self.parent = None
        self.gate = role[0] == "gate"
        self.detached = self.listening = False
        self.app_key = None
        self.upstream = None


class Resident:
    def __init__(self, processes, guard, own, install, identity):
        self.pipe = r"\\.\pipe\LOCAL" + "\\" + identity.channel
        self.processes = processes
        self.guard = guard
        self.own = own
        self.install = install
        self.selected = identity_key(identity)
        self.lock = threading.RLock()
        self.ports = {}
        self.capacity = threading.BoundedSemaphore(MAX_INSTANCES - 1)
        self.leader = None
        self.receiver = None
        self.native_pipe = receiver_pipe(identity)
        self.active = self.completed = 0
        self.stopping = self.uncertain = False
        self.signal = threading.Event()

    def load_identity(self):
        current = self.install.check_guard()
        require(identity_key(current) == self.selected and self.processes.alive(self.guard))
        return current

    def stop(self, uncertain=False):
        with self.lock:
            if not self.stopping or (uncertain and not self.uncertain):
                self.uncertain |= uncertain
                self.stopping = True
                self.signal.set()
                for port in self.ports.values():
                    port.wake.set()

    def run_client(self, handle):
        try:
            self.serve(handle)
        finally:
            self.capacity.release()

    def accept(self, handle):
        while not self.stopping:
            connected = connect(handle, None) or c.get_last_error() == 535
            # Reserve one server instance for the listener. Saturation delays new
            # admissions only. Existing workers continue towards their own exits.
            self.capacity.acquire()
            next_handle = None
            while not self.stopping:
                try:
                    next_handle = make_pipe(self.pipe, False)
                    break
                except OSError as error:
                    if getattr(error, "winerror", None) not in (4, 8, 231, 1450):
                        self.stop(True)
                        break
                    time.sleep(.2)
            if self.stopping:
                if next_handle is not None:
                    close(next_handle)
                close(handle)
                self.capacity.release()
                return
            if connected:
                try:
                    threading.Thread(target=self.run_client, args=(handle,), daemon=True).start()
                except RuntimeError:
                    self.capacity.release()
                    close(handle)
                    time.sleep(.2)
            else:
                self.capacity.release()
                close(handle)
            handle = next_handle
        close(handle)

    def select_leader(self):
        # Never overlap receivers, even if a gate loses its client first.
        if self.stopping or self.leader is not None:
            return
        if self.receiver is None:
            self.receiver = next((p for p in self.ports.values()
                                  if p.role == ("gate", "codex") and not p.done
                                  and self.processes.alive(p.process)), None)
            if self.receiver:
                self.receiver.wake.set()
        if self.receiver and not self.receiver.done:
            self.leader = next((p for p in self.ports.values()
                                if p.role == RELAY and p.parent is self.receiver and not p.done
                                and self.processes.alive(p.process)), None)
            if self.leader:
                self.leader.wake.set()

    def validate_gate_parent(self, pid, worker, role):
        record = self.processes.snapshot().get(pid)
        parent = self.ports.get(record[0]) if record else None
        owner = "receiver" if role == NATIVE else role[1]
        require(parent is not None and parent.role == ("gate", owner) and not parent.done
                and parent.process.session == worker.session and 0 < parent.process.created < worker.created
                and role[0] in GATE_ROLES[owner] and self.processes.alive(parent.process)
                and self.processes.alive(worker))
        require(not any(p.parent is parent and p.role == role and self.processes.alive(p.process)
                        for p in self.ports.values()))
        return parent

    def pin_parent(self, pid, process, handles):
        # The original process handle cannot silently change to a reused PID.
        record = self.processes.snapshot().get(pid)
        require(record and record[0] > 1)
        owner = self.processes.inspect(record[0], handles)
        require(owner.session == process.session and 0 < owner.created < process.created
                and self.processes.snapshot().get(pid) == record
                and self.processes.alive(process) and self.processes.alive(owner))
        return owner

    def app_key(self, owner, handles, role):
        host = owner.image.name.lower()
        if role[1] == "codex":
            require(host == "codex.exe")
        else:
            require(owner.image.name.lower() == "language_server.exe")
            desktop = self.pin_parent(process_id(owner.handle), owner, handles)
            self.install.check_user(desktop.handle)
            require(desktop.image.name.lower() == "antigravity.exe"
                    and owner.image == desktop.image.parent / "resources" / "bin" / "language_server.exe")
            direct_app(desktop.image)
            direct_app(owner.image)
        return process_id(owner.handle), owner.created

    def join(self, handle, data, pid):
        gate = data.get("op") == "gate"
        if gate:
            require(set(data) == {"op", "revision", "version", "owner", "pid", "host", "binding"}
                    and data["host"] == dict(self.install.binding.helper_hashes)["BridgeHost.py"]
                    and data["binding"] == self.install.expected and enabled(self.install.root)
                    and data["revision"] == REVISION and data["version"] == VERSION
                    and type(data["pid"]) is int and data["pid"] == pid
                    and isinstance(data["owner"], str) and data["owner"] in GATE_ROLES)
            role = ("gate", data["owner"])
        else:
            role = join_role(data, pid)
        child = not gate and (role == NATIVE or role[0] in GATE_ROLES.get(role[1], ()))
        if not gate:
            require(enabled(self.install.root))
        with self.lock:
            require(not self.stopping and pid not in self.ports and len(self.ports) < MAX_PORTS)
        with ExitStack() as handles:
            process = self.processes.inspect(pid, handles)
            require(process.session == self.own.session)
            self.install.check_user(process.handle)
            if gate:
                verify_gate(process, role[1], self.install)
            else:
                verify_worker(process, role[0], self.install)
            owner = self.pin_parent(pid, process, handles) if gate else None
            if gate:
                self.install.check_user(owner.handle)
            app_key = self.app_key(owner, handles, role) if gate else None
            self.load_identity()
            with self.lock:
                require(not self.stopping and pid not in self.ports and len(self.ports) < MAX_PORTS
                        and self.processes.alive(process) and self.processes.alive(self.guard)
                        and peer_pid(handle, self.own.session) == pid)
                if gate and role[1] in ("antigravity", "receiver"):
                    # Never pair an outbound gate with another language server or
                    # hand an old receiver's native environment to a new session.
                    require(all(p.app_key == app_key for p in self.ports.values()
                                if p.gate and p.role[1] in ("antigravity", "receiver")))
                    if role[1] == "receiver":
                        require(not any(p.role == role for p in self.ports.values()))
                if child:
                    if role == NATIVE:
                        require(not any(p.role == NATIVE for p in self.ports.values()
                                        if self.processes.alive(p.process)))
                    parent = self.validate_gate_parent(pid, process, role)
                else:
                    parent = None
                    require(sum(p.parent is None for p in self.ports.values()) < MAX_CLIENTS)
                port = self.ports[pid] = Port(role, process, handles.pop_all())
                port.parent = parent
                port.upstream = owner
                port.app_key = app_key if gate else (parent.app_key if parent else None)
                self.select_leader()
                lead = self.receiver is port if gate else self.leader is port
        terminal = None
        try:
            ack = dict(ready=True, pid=os.getpid(), revision=REVISION, version=VERSION)
            if gate:
                ack["lead"] = lead
            elif role == RELAY:
                ack["leader"] = lead
            answer(handle, ack)
            notified = False
            next_probe = 0
            misses = 0
            while True:
                # Only this thread writes to its worker. Read a pending terminal
                # acknowledgement even when its process has already exited.
                available = D()
                if not peek(handle, None, 0, None, c.byref(available), None):
                    break
                if available.value:
                    terminal = {"op": "invalid"}
                    terminal = packet(handle, 5) or terminal
                    break
                owner_gone = owner is not None and not self.processes.alive(owner)
                if port.parent is not None:
                    owner_gone = (port.parent.done or not self.processes.alive(port.parent.process)
                                  or not self.processes.alive(port.parent.upstream))
                reset_receiver = False
                if (role == NATIVE and not notified and not self.stopping and not owner_gone
                        and time.monotonic() >= next_probe):
                    # A missing listener affects this worker only. Recovery
                    # does not cancel other hosts or change Guard session state.
                    ready = receiver_ready(port, self.processes, self.native_pipe)
                    misses = 0 if ready else misses + 1
                    next_probe = time.monotonic() + (30 if ready else 2)
                    with self.lock:
                        if ready != port.listening:
                            port.listening = ready
                            self.signal.set()
                    reset_receiver = misses >= 4
                if (self.stopping or owner_gone or reset_receiver) and not notified:
                    port.listening = False
                    answer(handle, {"op": "stop"})
                    notified = True
                elif gate and not lead and self.receiver is port:
                    with self.lock:
                        if not self.stopping and self.receiver is port:
                            answer(handle, {"op": "lead"})
                            lead = True
                elif role == RELAY and not lead and self.leader is port:
                    with self.lock:
                        if not self.stopping and self.leader is port:
                            answer(handle, {"op": "lead"})
                            lead = True
                # Only one bounded liveness check per second. Explicit stop
                # and leader handover wake the waiting connection immediately.
                port.wake.wait(1)
                port.wake.clear()
        finally:
            with self.lock:
                port.done = True
                port.listening = False
                # A detach cannot grant any permissions. Only an app transport
                # can detach. Its child leases must be drained and gone first.
                port.detached = bool(gate and not port.active and terminal != {"op": "drained"})
                # A lost enrollment acknowledgement leaves the application
                # process alive. Retire its closed channel only after all
                # descendants have gone. An explicit drain also requires exit.
                port.idle_loss = terminal is None and not port.active and not self.stopping
                port.unconfirmed = (terminal != {"op": "drained"} and not port.idle_loss and
                                    not (gate and terminal == {"op": "detached"}))
                # A closed gate or its worker no longer has a route. An
                # uncertain delivery stays uncertain in its own durable ledger.
                # Never retry a message or tear down other healthy peers.
                if port.unconfirmed and not (port.gate or port.parent is not None):
                    self.stop(True)
                if gate:
                    for related in self.ports.values():
                        if related.parent is port:
                            related.wake.set()
                self.signal.set()

    def admit(self, pid, port):
        require(port is not None and not port.gate and self.ports.get(pid) is port and not port.done
                and (port.parent is None or (not port.parent.done and self.processes.alive(port.parent.process)
                                              and self.processes.alive(port.parent.upstream)))
                and not self.stopping and self.processes.alive(port.process)
                and self.processes.alive(self.guard))

    def serve(self, handle):
        active = finished = False
        try:
            pid = peer_pid(handle, self.own.session)
            data = packet(handle, 5)
            if isinstance(data, dict) and data.get("op") in ("join", "gate"):
                self.join(handle, data, pid)
                return
            if data != {"op": "status"}:
                return
            with self.lock:
                port = self.ports.get(pid)
                status = dict(pid=os.getpid(), active=self.active, completed=self.completed,
                              stopping=self.stopping, icon=False, hwnd=0,
                              version=VERSION, revision=REVISION)
            answer(handle, status)
            data = packet(handle, 5)
            if not isinstance(data, dict) or data.get("revision") != REVISION:
                return
            require(enabled(self.install.root))
            with self.lock:
                self.admit(pid, port)
            verify = data.get("op") == "verifyCli"
            src, dst = data.get("from"), data.get("to")
            fields = {"op", "revision"}
            routes = ROUTES[port.role]
            if verify:
                require(any("claude-cli" in route for route in routes))
            else:
                fields.update(("from", "to"))
                require(data.get("op") == "dispatch" and (src, dst) in routes)
            cli = verify or "claude-cli" in (src, dst)
            if cli:
                fields.update(("pid", "processStart"))
            if set(data) != fields:
                return
            proof = {}
            try:
                if cli:
                    require("cli" in self.install.images)
                    proof = protected_cli(self.load_identity, self.install.images["cli"].check,
                                          data["pid"], data["processStart"])
                elif "claude" in (src, dst):
                    require(protected_desktop(self.load_identity))
                else:
                    self.load_identity()
            except (OSError, ValueError):
                answer(handle, {"blocked": "CLAUDE_GUARD_REQUIRED"})
                packet(handle, 2)
                return
            require(enabled(self.install.root))
            with self.lock:
                self.admit(pid, port)
                if not verify:
                    self.active += 1
                    port.active += 1
                    active = True
            answer(handle, {"ready": True, "pid": os.getpid(), "revision": REVISION, **proof})
            if verify:
                packet(handle, 2)
                return
            finish = packet(handle, 7200)
            finished = isinstance(finish, dict) and set(finish) == {"ok"} and type(finish["ok"]) is bool
            if finished and finish["ok"]:
                with self.lock:
                    if not port.unconfirmed:
                        self.completed += 1
        except (OSError, ValueError, TypeError):
            pass
        finally:
            if active:
                with self.lock:
                    self.active -= 1
                    port.active -= 1
            close(handle)


    def report(self):
        # The final control packet and the actual Windows process exit are
        # independent observations. A drained process still counts until exit.
        with self.lock:
            if not self.processes.alive(self.guard):
                self.stop()
            counts = dict.fromkeys(OWNERS, 0)
            try:
                memory, resident = measured_memory(self.own.handle)
            except OSError:
                memory, resident = 0, None
                self.stop(True)
            # Retain every delivery worker until Windows confirms process
            # exit. An app transport may outlive only its revoked enrollment.
            for pid, port in sorted(list(self.ports.items()), key=lambda pair: pair[1].gate):
                try:
                    code = process_state(port.process)
                    if code is None:
                        try:
                            commit, used = measured_memory(port.process.handle)
                            memory += commit
                            resident = None if used is None or resident is None else resident + used
                        except OSError:
                            # A normal exit can race a memory sample.
                            code = process_state(port.process)
                            require(code is not None)
                    released = code is not None or port.detached
                    if (released and port.done and not port.active and
                            (not port.gate or not any(p.parent is port for p in self.ports.values()))):
                        if code not in (None, 0) and not port.idle_loss and not (port.gate or port.parent is not None):
                            self.stop(True)
                        if self.leader is port:
                            self.leader = None
                        if self.receiver is port:
                            self.receiver = None
                        del self.ports[pid]
                        port.handles.close()
                        continue
                except OSError:
                    self.stop(True)
                if port.parent is None:
                    counts["antigravity" if port.role[1] == "receiver" else port.role[1]] += 1
            self.select_leader()
            final = self.stopping and not self.ports and not self.active
            state = "attention" if self.uncertain else "off" if final else "stopping" if self.stopping else "on"
            reason = "unconfirmed" if self.uncertain else "ok"
            clients = sum(counts.values())
            attached = {p.parent for p in self.ports.values() if p.parent and p is not self.leader}
            idle = sum(p.gate and p not in attached for p in self.ports.values())
            workers = sum(p.parent is not None and p is not self.leader for p in self.ports.values())
            outbound = sum(p.role == ("gate", "antigravity") and not p.done for p in self.ports.values())
            native = sum(p.role == NATIVE and p.listening and not p.done and not p.parent.done
                         for p in self.ports.values())
            row = ("BRIDGE4", state, clients, 0 if final else len(self.ports) + 1, self.active,
                   0 if final else memory, *counts.values(), reason,
                   0 if final else ("-" if resident is None else resident), idle, workers, 60, outbound, native)
            return " ".join(map(str, row)), final

    def run(self):
        with self.lock:
            if not self.stopping:
                listener = make_pipe(self.pipe, True)
                try:
                    threading.Thread(target=self.accept, args=(listener,), daemon=True).start()
                except RuntimeError:
                    close(listener)
                    raise
        reporting = True
        while True:
            self.signal.clear()
            line, final = self.report()
            if reporting:
                try:
                    print(line, flush=True)
                except OSError:
                    reporting = False
                    self.stop()
            if final:
                return 2 if self.uncertain else 0
            self.signal.wait(1)


class StopSignal:
    """Observe the inherited control stream even while the installation is checked."""

    def __init__(self, read=None):
        self.lock = threading.Lock()
        self.read = read if read is not None else lambda size: os.read(0, size)
        self.resident = None
        self.requested = False
        self.uncertain = False

    def attach(self, resident):
        with self.lock:
            self.resident = resident
            if self.requested:
                resident.stop(self.uncertain)

    def listen(self):
        incoming = b""
        uncertain = False
        try:
            while len(incoming) < 16:
                block = self.read(16 - len(incoming))
                if not block:
                    uncertain = bool(incoming)
                    break
                incoming += block
                if b"\n" in incoming:
                    # .NET Framework may emit one UTF-8 signature when opening
                    # a redirected input writer, even for a raw byte write.
                    # Accept only that prefix and one complete stop packet.
                    command = bytes(incoming).removeprefix(b"\xef\xbb\xbf")
                    uncertain = command not in (b"stop\n", b"stop\r\n")
                    break
            else:
                uncertain = True
        except OSError:
            uncertain = bool(incoming)
        with self.lock:
            self.requested = True
            self.uncertain = uncertain
            if self.resident is not None:
                self.resident.stop(uncertain)


def main():
    try:
        require(sys.argv[1:] == ["--managed"] and sys.flags.isolated and sys.flags.dont_write_bytecode
                and sys.flags.no_site and sys.flags.utf8_mode and sys.maxsize > 2**32)
        controls = StopSignal()
        threading.Thread(target=controls.listen, daemon=True).start()
        bootstrap = Path(__file__).absolute()
        expected = os.environ.get(EXPECTED_BINDING)
        identity_module = load_identity_module(bootstrap, expected)
        processes = WindowsProcesses()
        with ExitStack() as handles:
            install = identity_module.PinnedInstall(bootstrap, expected, handles)
            require(Path(sys.executable) == install.binding.python
                    and bootstrap == install.root / "src" / "desktop_resident.py")
            guard, own, identity = verify_parent(
                processes, handles, install.check_guard, os.getpid(), os.getppid())
            install.check_user(guard.handle)
            require(processes.alive(guard))
            dispatcher = Resident(processes, guard, own, install, identity)
            controls.attach(dispatcher)
            return dispatcher.run()
    except Exception:
        try:
            print("BRIDGE4 attention 0 0 0 0 0 0 0 unconfirmed - 0 0 60 0 0", flush=True)
        except OSError:
            pass
        return 2


if __name__ == "__main__":
    sys.exit(main())
