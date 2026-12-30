"""Pinned files for the public Guard dispatcher on Windows."""

from ctypes import wintypes as w
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
import atexit
import ctypes as c
import hashlib
import json
import msvcrt
import os
import re
import stat
import sys
import threading


GUARD_VERSION = "2.1.36"
GUI_NAME = "claudeguardnative.exe"
CONSOLE_NAME = "claudeguardnativeconsole.exe"
PUBLIC_PAIR = {
    GUI_NAME: CONSOLE_NAME,
    f"claudeguardnative-{GUARD_VERSION}-x64.exe": f"claudeguardnativeconsole-{GUARD_VERSION}-x64.exe",
}
FIELDS = frozenset({
    "schema", "version", "desktop", "desktopSha256", "console", "consoleSha256",
    "python", "pythonSha256", "node", "nodeSha256", "cli", "cliSha256", "channel",
    "excludedProjects", "codexHome", "state", "helperHashes", "bundleSha256", "portSha256",
})
HELPERS = frozenset({
    "BridgeRuntimeInfo.exe", "BridgePipeInfo.exe", "BridgeReceiptAccess.exe",
    "BridgeHost.py", "desktop_resident.py", "guard_identity.py", "native_discovery.py",
    "assistant_session.py", "assistant_queue.py",
})
EXPECTED_BINDING = "CLAUDE_GUARD_BRIDGE_BINDING_SHA256"
HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)
CHANNEL = re.compile(r"ClaudeGuardBridge-[0-9a-f]{32}", re.ASCII)
DRIVE = re.compile(r"[A-Za-z]:\\", re.ASCII)


def require(value):
    if not value:
        raise OSError("Bridge installation identity is unavailable.")


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def direct_name(value):
    require(type(value) is str and len(value) <= 32700 and DRIVE.match(value)
            and ":" not in value[2:] and not any(ord(ch) < 32 for ch in value))
    path = PureWindowsPath(value)
    require(str(path) == value and all(
        piece != ".." and not piece.endswith((" ", ".")) for piece in path.parts[1:]))
    return Path(value)


@dataclass(frozen=True)
class Binding:
    version: str
    desktop: Path
    desktop_sha256: str
    console: Path
    console_sha256: str
    python: Path
    python_sha256: str
    node: Path
    node_sha256: str
    cli: Path | None
    cli_sha256: str
    channel: str
    excluded_projects: tuple[Path, ...]
    codex_home: Path
    state: Path
    helper_hashes: tuple[tuple[str, str], ...]
    bundle_sha256: str
    port_sha256: str


def parse_binding(data, expected):
    require(type(expected) is str and HEX.fullmatch(expected)
            and 0 < len(data) <= 65536 and hashlib.sha256(data).hexdigest() == expected)
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    require(type(value) is dict and set(value) == FIELDS and type(value["schema"]) is int
            and value["schema"] == 1 and value["version"] == GUARD_VERSION)
    paths = {role: direct_name(value[role]) for role in ("desktop", "console", "python", "node")}
    for role in paths:
        pin = value[role + "Sha256"]
        require(type(pin) is str and HEX.fullmatch(pin))
    pair = paths["desktop"], paths["console"]
    require(pair[0].parent == pair[1].parent and PUBLIC_PAIR.get(pair[0].name.lower()) == pair[1].name.lower()
            and value["desktopSha256"] != value["consoleSha256"])
    require(paths["node"].name.lower() == "node.exe" and paths["python"].name.lower() == "python.exe")
    cli, cli_hash = value["cli"], value["cliSha256"]
    require(type(cli) is str and type(cli_hash) is str)
    if cli or cli_hash:
        require(HEX.fullmatch(cli_hash))
        cli = direct_name(cli)
        require(cli.name.lower() == "claude.exe")
    else:
        cli = None
    channel, exclusions = value["channel"], value["excludedProjects"]
    require(type(channel) is str and CHANNEL.fullmatch(channel)
            and type(exclusions) is list and len(exclusions) <= 64)
    helpers, bundle, port = value["helperHashes"], value["bundleSha256"], value["portSha256"]
    require(type(helpers) is dict and set(helpers) == HELPERS
            and all(type(pin) is str and HEX.fullmatch(pin) for pin in helpers.values())
            and type(bundle) is str and HEX.fullmatch(bundle) and type(port) is str and HEX.fullmatch(port))
    return Binding(value["version"], pair[0], value["desktopSha256"], pair[1], value["consoleSha256"],
                   paths["python"], value["pythonSha256"], paths["node"], value["nodeSha256"],
                   cli, cli_hash, channel, tuple(direct_name(item) for item in exclusions),
                   direct_name(value["codexHome"]), direct_name(value["state"]),
                   tuple(sorted(helpers.items())), bundle, port)


class FileBasicInfo(c.Structure):
    _fields_ = [("created", c.c_longlong), ("accessed", c.c_longlong),
                ("written", c.c_longlong), ("changed", c.c_longlong), ("attributes", w.DWORD)]


def api(name, result, *args):
    symbol = getattr(c.WinDLL("kernel32", use_last_error=True), name)
    symbol.restype = result
    symbol.argtypes = args
    return symbol


create_file = api("CreateFileW", w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID,
                  w.DWORD, w.DWORD, w.HANDLE)
close_handle = api("CloseHandle", w.BOOL, w.HANDLE)
drive_type = api("GetDriveTypeW", w.UINT, w.LPCWSTR)
file_info = api("GetFileInformationByHandleEx", w.BOOL, w.HANDLE, w.INT, w.LPVOID, w.DWORD)
final_path = api("GetFinalPathNameByHandleW", w.DWORD, w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD)


token_api = c.WinDLL("advapi32", use_last_error=True)


def token_function(name, *args):
    function = getattr(token_api, name)
    function.restype, function.argtypes = w.BOOL, args
    return function


open_token = token_function("OpenProcessToken", w.HANDLE, w.DWORD, w.LPVOID)
token_info = token_function("GetTokenInformation", w.HANDLE, w.INT, w.LPVOID, w.DWORD, w.LPVOID)
equal_sid = token_function("EqualSid", w.LPVOID, w.LPVOID)


def user_token(process):
    token = w.HANDLE()
    require(open_token(process, 8, c.byref(token)))
    try:
        # TOKEN_USER starts with a SID pointer into this same bounded buffer.
        value, needed = c.create_string_buffer(512), w.DWORD()
        require(token_info(token, 1, value, len(value), c.byref(needed)))
        return value
    finally:
        close_handle(token)


def check_user(handle):
    own, other = user_token(-1), user_token(handle)
    require(equal_sid(c.c_void_p.from_buffer(own), c.c_void_p.from_buffer(other)))


def direct_path(path):
    require(path == direct_name(str(path)) and drive_type(path.anchor) == 3)
    for item in (path, *path.parents):
        require(not item.lstat().st_file_attributes & 0x400)
    require(path.resolve(strict=True) == path)
    return path


class PinnedFile:
    def __init__(self, path, stack):
        self.path = direct_path(path)
        # Do not share write or delete access while the dispatcher uses the file.
        handle = create_file(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
        require(handle and handle != c.c_void_p(-1).value)
        try:
            descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            close_handle(handle)
            raise
        try:
            self.stream = stack.enter_context(os.fdopen(descriptor, "rb"))
        except BaseException:
            os.close(descriptor)
            raise
        self.key = self.identity()

    def identity(self):
        direct_path(self.path)
        opened = os.fstat(self.stream.fileno())
        current = self.path.lstat()
        handle = msvcrt.get_osfhandle(self.stream.fileno())
        info = FileBasicInfo()
        target = c.create_unicode_buffer(32768)
        length = final_path(handle, target, len(target), 0)
        require(0 < length < len(target) and target.value.casefold() == ("\\\\?\\" + str(self.path)).casefold()
                and file_info(handle, 0, c.byref(info), c.sizeof(info)) and not info.attributes & 0x400
                and info.changed and opened.st_ino and opened.st_nlink == current.st_nlink == 1
                and stat.S_ISREG(opened.st_mode) and os.path.samestat(opened, current))
        return (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns,
                info.created, info.written, info.changed, info.attributes)

    def check(self):
        require(self.identity() == self.key)

    def read(self, maximum):
        self.stream.seek(0)
        result = self.stream.read(maximum + 1)
        require(len(result) <= maximum)
        self.check()
        return result

    def verify(self, digest):
        self.stream.seek(0)
        require(hashlib.file_digest(self.stream, "sha256").hexdigest() == digest)
        self.check()


class PinnedGuard:
    check_user = staticmethod(check_user)

    def __init__(self, bootstrap, expected, stack):
        self.expected = expected
        self.root = direct_path(bootstrap.parent.parent)
        self.binding_file = PinnedFile(self.root / "binding.json", stack)
        self.binding = parse_binding(self.binding_file.read(65536), expected)
        self.images = {role: self.pin_image(role, stack) for role in ("desktop", "console")}
        self.check_distinct_images()

    def pin_image(self, role, stack):
        image = PinnedFile(getattr(self.binding, role), stack)
        image.verify(getattr(self.binding, role + "_sha256"))
        return image

    def check_distinct_images(self):
        ids = {(image.key[0], image.key[1]) for image in self.images.values()}
        require(len(ids) == len(self.images))

    def check_guard(self):
        self.binding_file.check()
        self.images["desktop"].check()
        self.images["console"].check()
        return self.binding


class PinnedInstall(PinnedGuard):
    def __init__(self, bootstrap, expected, stack):
        super().__init__(bootstrap, expected, stack)
        for role in ("python", "node", "cli"):
            if getattr(self.binding, role) is not None:
                self.images[role] = self.pin_image(role, stack)
        self.check_distinct_images()
        self.port = PinnedFile(self.root / "BridgePort.mjs", stack)
        self.port.verify(self.binding.port_sha256)
        self.helpers = {}
        for name, digest in self.binding.helper_hashes:
            helper = PinnedFile(self.root / "src" / name, stack)
            helper.verify(digest)
            self.helpers[name] = helper

    def check_gate(self):
        self.binding_file.check()
        self.images["python"].check()
        self.helpers["BridgeHost.py"].check()

    def check_worker(self, role):
        self.binding_file.check()
        self.images["node"].check()
        self.port.check()
        direct_path(self.root / "src" / role)


_identity_lock = threading.Lock()
_identity_files = ExitStack()
_selected_guard = None
atexit.register(_identity_files.close)


def load_identity():
    """Return the installed pair from the exact binding selected at startup."""
    global _selected_guard
    expected = os.environ.get(EXPECTED_BINDING)
    with _identity_lock:
        if _selected_guard is None:
            with ExitStack() as stack:
                guard = PinnedGuard(Path(__file__).absolute(), expected, stack)
                _identity_files.enter_context(stack.pop_all())
                _selected_guard = (expected, guard)
        bound_pin, guard = _selected_guard
        require(expected == bound_pin)
        return guard.check_guard()


def main():
    try:
        require(sys.argv[1:] == ["--resolve"] and sys.flags.isolated and sys.flags.dont_write_bytecode
                and sys.flags.no_site and sys.flags.utf8_mode and sys.maxsize > 2**32)
        identity = load_identity()
        require(Path(sys.executable) == identity.python)
        print(json.dumps({
            "schema": 1,
            "version": identity.version,
            "desktop": str(identity.desktop),
            "console": str(identity.console),
            "desktopSha256": identity.desktop_sha256,
            "consoleSha256": identity.console_sha256,
        }, separators=(",", ":")))
        return 0
    except (OSError, ValueError):
        print("Guard identity unavailable.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
