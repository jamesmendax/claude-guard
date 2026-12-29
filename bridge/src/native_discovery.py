"""Read-only Windows discovery for the calling native relay's own Desktop."""
import ctypes as c
import hashlib
import json
import os
import re
import sys
from contextlib import ExitStack
from ctypes import wintypes as w
from pathlib import Path
from typing import NamedTuple

DESKTOP = re.compile(
    r"[a-z]:\\Program Files\\WindowsApps\\OpenAI\.Codex_[0-9.]+_(?:x64|arm64)__2p2nqsd0c76g0\\app\\ChatGPT\.exe", re.I)
PIPE_NAME = re.compile(r"codex-(?:app-tools|browser-use)-[a-z0-9-]+", re.I)
PREFIX = "\\\\.\\pipe\\"


def require(value):
    if not value:
        raise OSError("Native Desktop identity unavailable.")


class Process(NamedTuple):
    handle: int
    pid: int
    parent: int
    session: int
    started: int
    image: Path


def app_server(argv, image, count):
    # Project only the verified executable and subcommand. Never export
    # overrides, configuration values or the original command line.
    require(count > 1 and Path(argv[0]) == image)
    index = 1
    while index < count:
        arg = argv[index]
        if arg in ("-c", "--config"):
            index += 2
        elif arg.startswith("-"):
            index += 1
        else:
            require(arg == "app-server")
            return [argv[0], arg]
    raise OSError("Unknown app-server role.")


def inspect_desktop(api, node_pid, parent_pid, local, node):
    with ExitStack() as handles:
        caller = api.open(node_pid, handles)
        require(caller.parent == parent_pid and caller.session == api.session(os.getpid()) > 0
                and caller.image == node and caller.image.resolve(strict=True) == node)
        chain = []
        child = caller
        visited = {node_pid}
        desktops = set()
        server = None
        for _ in range(5):
            pid = child.parent
            require(pid not in visited and 0 < pid <= 0xFFFFFFFF)
            visited.add(pid)
            current = api.open(pid, handles)
            require(current.session == caller.session and 0 < current.started <= child.started)
            require(not desktops or current.image == child.image)
            chain.append(current)
            name = current.image.name.lower()
            if name == "chatgpt.exe":
                require(server and DESKTOP.fullmatch(str(current.image)))
                desktops.add(pid)
                if len(desktops) == 2 or not api.also_desktop(current.parent):
                    break
            elif name == "codex.exe" and server is None:
                server = current
            else:
                require(name == "node.exe" and server is None)
            child = current
        require(desktops and server)
        bundled = chain[-1].image.parent / "resources" / "codex.exe"
        if server.image != bundled:
            require(local.is_absolute() and server.image.parent.parent == local / r"OpenAI\Codex\bin"
                    and re.fullmatch(r"[a-f0-9]{8,64}", server.image.parent.name, re.I))
        command = api.command(server)
        ancestors = []
        for item in chain:
            row = dict(pid=item.pid, parentPid=item.parent, executablePath=str(item.image))
            if item == server:
                row["verifiedCommand"] = command
            ancestors.append(row)
        pipes = []
        names = sorted(name for name in api.names() if PIPE_NAME.fullmatch(name))
        require(len(names) <= 128)
        for name in names:
            owner = api.owner(PREFIX + name, caller.session)
            if owner in desktops:
                pipes.append(dict(path=PREFIX + name, serverPid=owner))
        require(all(api.alive(item) for item in [caller, *chain]))
        return dict(ancestors=ancestors, pipes=pipes)


D, P = w.DWORD, c.c_void_p


class NativeText(c.Structure):
    _fields_ = [("length", w.USHORT), ("capacity", w.USHORT), ("pointer", P)]


def bind(library, name, result, *args):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = args
    return function


class Windows:
    def __init__(self):
        kernel = c.WinDLL("kernel32", use_last_error=True)
        self.open_process = bind(kernel, "OpenProcess", P, D, w.BOOL, D)
        self.close = bind(kernel, "CloseHandle", w.BOOL, P)
        self.wait = bind(kernel, "WaitForSingleObject", D, P, D)
        self.process_session = bind(kernel, "ProcessIdToSessionId", w.BOOL, D, P)
        self.image = bind(kernel, "QueryFullProcessImageNameW", w.BOOL, P, D, w.LPWSTR, P)
        self.times = bind(kernel, "GetProcessTimes", w.BOOL, P, P, P, P, P)
        self.query = bind(c.WinDLL("ntdll"), "NtQueryInformationProcess", w.LONG, P, D, P, D, P)
        self.parse = bind(c.WinDLL("shell32"), "CommandLineToArgvW", c.POINTER(w.LPWSTR), w.LPCWSTR, P)
        self.free = bind(kernel, "LocalFree", P, P)
        self.connect = bind(kernel, "CreateFileW", P, w.LPCWSTR, D, D, P, D, D, P)
        self.server_pid = bind(kernel, "GetNamedPipeServerProcessId", w.BOOL, P, P)
        self.server_session = bind(kernel, "GetNamedPipeServerSessionId", w.BOOL, P, P)

    def session(self, pid):
        value = D()
        require(self.process_session(pid, c.byref(value)))
        return value.value

    def alive(self, item):
        return self.wait(item.handle, 0) == 258

    def open(self, pid, handles):
        handle = self.open_process(0x101000, False, pid)
        require(handle)
        handles.callback(self.close, handle)
        basic, size = (P * 6)(), D()
        require(self.query(handle, 0, basic, c.sizeof(basic), c.byref(size)) == 0
                and size.value == c.sizeof(basic) and basic[4] == pid)
        times = (c.c_ulonglong * 4)()
        path, length = c.create_unicode_buffer(32768), D(32768)
        require(self.times(handle, *[c.byref(times, 8*i) for i in range(4)])
                and times[0] > 0 and not times[1]
                and self.image(handle, 0, path, c.byref(length)))
        return Process(handle, pid, basic[5] or 0, self.session(pid), times[0], Path(path.value))

    def also_desktop(self, pid):
        if not pid:
            return False
        try:
            with ExitStack() as handles:
                return self.open(pid, handles).image.name.lower() == "chatgpt.exe"
        except OSError:
            return False

    def command(self, server):
        # ProcessCommandLineInformation. Only the verified app-server handle
        # can reach this call. Keep the raw text inside this short-lived helper.
        buffer, size = c.create_string_buffer(131072), D()
        require(self.query(server.handle, 60, buffer, c.sizeof(buffer), c.byref(size)) == 0)
        value = NativeText.from_buffer(buffer)
        begin = c.addressof(buffer)
        require(c.sizeof(value) <= size.value <= c.sizeof(buffer) and value.pointer
                and 0 < value.length <= value.capacity and value.length % 2 == 0
                and begin + c.sizeof(value) <= value.pointer
                and value.pointer + value.length <= begin + size.value)
        line = c.wstring_at(value.pointer, value.length // 2)
        require(not re.search(r"[\r\n\x00]", line))
        count = c.c_int()
        args = self.parse(line, c.byref(count))
        require(args)
        try:
            return app_server(args, server.image, count.value)
        finally:
            self.free(args)

    @staticmethod
    def names():
        return os.listdir(PREFIX)

    def owner(self, path, session):
        # No writes or command exchange. Use anonymous impersonation level.
        require(path.startswith(PREFIX) and PIPE_NAME.fullmatch(path[len(PREFIX):]))
        pipe = self.connect(path, 0x80000000, 0, None, 3, 0x00100000, None)
        if pipe in (None, P(-1).value):
            return None
        try:
            pid, sid = D(), D()
            if (self.server_pid(pipe, c.byref(pid)) and self.server_session(pipe, c.byref(sid))
                    and sid.value == session):
                return pid.value
            return None
        finally:
            self.close(pipe)


def bound_node():
    binding_file = Path(__file__).parent.parent / "binding.json"
    require(binding_file.resolve(strict=True) == binding_file)
    pin = os.environ.get("CLAUDE_GUARD_BRIDGE_BINDING_SHA256", "")
    require(re.fullmatch(r"[0-9a-f]{64}", pin))
    with binding_file.open("rb") as stream:
        source = stream.read(65537)
    require(0 < len(source) <= 65536 and hashlib.sha256(source).hexdigest() == pin)
    data = json.loads(source)
    require(type(data) is dict and type(data.get("schema")) is int and data["schema"] == 1
            and data.get("version") == "2.1.33" and isinstance(data.get("node"), str))
    node = Path(data["node"])
    require(re.fullmatch(r"[a-zA-Z]:\\", node.anchor) and node.resolve(strict=True) == node and node.is_file())
    return node


def main():
    try:
        require(os.name == "nt" and sys.maxsize > 2**32 and sys.flags.isolated and sys.flags.no_site
                and sys.flags.dont_write_bytecode and sys.flags.utf8_mode and len(sys.argv) == 4)
        node_pid, parent_pid = map(int, sys.argv[1:3])
        require(node_pid == os.getppid() and 0 < parent_pid <= 0xFFFFFFFF)
        snapshot = inspect_desktop(Windows(), node_pid, parent_pid, Path(sys.argv[3]), bound_node())
        print(json.dumps(snapshot, ensure_ascii=True, separators=(",", ":")))
        return 0
    except Exception:
        return 1


if __name__ == "__main__":
    sys.exit(main())
