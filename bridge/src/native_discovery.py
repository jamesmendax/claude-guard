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


GATE_SOURCE = Path(__file__).absolute().with_name("BridgeHost.py")


SECONDARY = re.compile(
    r"[a-z]:\\WindowsApps\\OpenAI\.Codex_[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+_(?:x64|arm64)__2p2nqsd0c76g0\\app\\ChatGPT\.exe", re.I)
FAMILY = "OpenAI.Codex_2p2nqsd0c76g0"


def packaged_desktop(api, desktop, server):
    # On another Store volume the registered folder can be a direct
    # child of WindowsApps. A matching pathname alone grants no access.
    require(SECONDARY.fullmatch(str(desktop.image)))
    root = desktop.image.parent.parent
    require(root.name == api.package_name(desktop.handle))
    require(api.package_family(desktop.handle) == FAMILY)
    # The Microsoft Store may register a link on the system volume.
    # Compare file identities, including both executable files, not text.
    registered = Path(api.installed_path(root.name))
    gui = registered / "app" / "ChatGPT.exe"
    require(registered.name == root.name and
            (DESKTOP.fullmatch(str(gui)) or SECONDARY.fullmatch(str(gui))))
    require(api.same_file(registered, root) and api.same_file(gui, desktop.image))
    if server.image == desktop.image.parent / "resources" / "codex.exe":
        require(api.same_file(registered / "app" / "resources" / "codex.exe", server.image))
        require(api.package_name(server.handle) == root.name)
        require(api.package_family(server.handle) == FAMILY)
    return registered


def store_command(api, server, desktop, registered):
    # Windows can start the bundled server using the registered alias.
    # The server image and both package names were checked above.
    executable = registered / "app" / "resources" / "codex.exe"
    def validate(argv, image, count):
        require(count > 1)
        if Path(argv[0]) != image:
            require(image == desktop.image.parent / "resources" / "codex.exe"
                    and Path(argv[0]) == executable and api.same_file(executable, image))
        return app_server([str(image), *argv[1:count]], image, count)
    return api.command(server, validate)


def gate_command(argv, image, count, python):
    require(image == python and count == 8 and Path(argv[0]) == image and
            tuple(argv[i] for i in range(1, 6)) == ("-I", "-B", "-S", "-X", "utf8") and
            Path(argv[6]) == GATE_SOURCE and argv[7] == "codex")
    return True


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


def inspect_desktop(api, node_pid, parent_pid, local, node, python):
    with ExitStack() as handles:
        caller = api.open(node_pid, handles)
        require(caller.parent == parent_pid and caller.session == api.session(os.getpid()) > 0
                and caller.image == node and caller.image.resolve(strict=True) == node)
        chain = []
        child = caller
        visited = {node_pid}
        desktops = set()
        checked = {}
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
                require(server)
                if not DESKTOP.fullmatch(str(current.image)):
                    checked[pid] = packaged_desktop(api, current, server)
                desktops.add(pid)
                if len(desktops) == 2 or not api.also_desktop(current.parent):
                    break
            elif name == "python.exe" and server is None and len(chain) == 1:
                require(current.image == python and api.command(current, lambda args, image, count: gate_command(args, image, count, python)) is True)
            elif name == "codex.exe" and server is None:
                server = current
            else:
                raise OSError("Unexpected native relay parent.")
            child = current
        require(desktops and server and chain[0].image == python and chain[1] == server)
        bundled = chain[-1].image.parent / "resources" / "codex.exe"
        if server.image != bundled:
            require(local.is_absolute() and server.image.parent.parent == local / r"OpenAI\Codex\bin"
                    and re.fullmatch(r"[a-f0-9]{8,64}", server.image.parent.name, re.I))
        command = (store_command(api, server, chain[-1], checked[chain[-1].pid])
                   if checked else api.command(server))
        ancestors = []
        for item in chain:
            row = dict(pid=item.pid, parentPid=item.parent, executablePath=str(item.image))
            if item == server:
                row["verifiedCommand"] = command
            elif item.image == python:
                row["verifiedGate"] = True
            if item.pid in checked:
                row['verifiedStore'] = True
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


    @staticmethod
    def _package_text(symbol, key, kind):
        kernel = c.WinDLL("kernel32", use_last_error=True)
        identify = bind(kernel, symbol, w.LONG, kind, P, w.LPWSTR)
        out = c.create_unicode_buffer(32768)
        size = D(len(out))
        require(identify(key, c.byref(size), out) == 0 and 1 < size.value <= len(out)
                and len(out.value) + 1 == size.value)
        return out.value

    def package_family(self, handle):
        return self._package_text("GetPackageFamilyName", handle, P)

    def package_name(self, handle):
        return self._package_text("GetPackageFullName", handle, P)

    @staticmethod
    def same_file(registered, current):
        return registered.samefile(current)

    def installed_path(self, name):
        return self._package_text("GetPackagePathByFullName", name, w.LPCWSTR)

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

    def command(self, server, project=app_server):
        # Only the verified app server and the pinned local gate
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
            return project(args, server.image, count.value)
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


def direct(path):
    require(re.fullmatch(r"[a-zA-Z]:\\", path.anchor) and path.is_file() and path.stat().st_nlink == 1
            and path.resolve(strict=True) == path and
            not any(p.lstat().st_file_attributes & 0x400 for p in (path, *path.parents)))
    return path


def bound_paths():
    bootstrap = direct(Path(__file__).absolute())
    binding_file = direct(bootstrap.parent.parent / "binding.json")
    pin = os.environ.get("CLAUDE_GUARD_BRIDGE_BINDING_SHA256", "")
    require(re.fullmatch(r"[0-9a-f]{64}", pin))
    with binding_file.open("rb") as stream:
        source = stream.read(65537)
    require(0 < len(source) <= 65536 and hashlib.sha256(source).hexdigest() == pin)
    data = json.loads(source)
    require(type(data) is dict and type(data.get("schema")) is int and data["schema"] == 1
            and data.get("version") == "2.1.36")
    node, python = (direct(Path(data[role])) for role in ("node", "python"))
    require(node.name.lower() == "node.exe" and python.name.lower() == "python.exe"
            and python == Path(sys.executable))
    for script in (bootstrap, direct(GATE_SOURCE)):
        with script.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == data["helperHashes"][script.name])
    return node, python


def main():
    try:
        require(os.name == "nt" and sys.maxsize > 2**32 and sys.flags.isolated and sys.flags.no_site
                and sys.flags.dont_write_bytecode and sys.flags.utf8_mode and len(sys.argv) == 4)
        node_pid, parent_pid = map(int, sys.argv[1:3])
        require(node_pid == os.getppid() and 0 < parent_pid <= 0xFFFFFFFF)
        snapshot = inspect_desktop(Windows(), node_pid, parent_pid, Path(sys.argv[3]), *bound_paths())
        print(json.dumps(snapshot, ensure_ascii=True, separators=(",", ":")))
        return 0
    except Exception:
        return 1


if __name__ == "__main__":
    sys.exit(main())
