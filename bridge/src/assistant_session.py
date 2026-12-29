"""Retain one private, text-only Guard session over inherited standard I/O."""

import ctypes
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import secrets
import stat
import subprocess
import sys
import threading
import time
from types import ModuleType
import uuid


_PINS = {}
_CLI = _CLI_SHA256 = _CONFIG = _STATE = None
_EXCLUDED = ()
_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
_MAX_FRAME = 2 * 1024 * 1024 + 256 * 1024
_MAX_CONTROL = 160 * 1024
_STOP_GRACE = 12
_IDLE_SECONDS = 60
_SAFE_CODES = {
    "PROTOCOL", "UNAVAILABLE", "QUEUE_BUSY", "QUEUE_FULL", "QUEUE_UNAVAILABLE", "QUEUE_WAIT",
    "CAPACITY", "START_FAILED", "TIMEOUT", "CANCELLED", "OWNERSHIP", "REPLY_INVALID",
    "GUARD_STOPPED", "DELIVERY_UNCERTAIN", "CLAUDE_PROJECT_EXCLUDED",
}


class SessionError(RuntimeError):
    def __init__(self, code, sent=False, clean=None):
        self.code = code if code in _SAFE_CODES else "UNAVAILABLE"
        self.sent = bool(sent)
        self.clean = clean
        super().__init__(self.code)


def _read_direct(location):
    if not location.is_absolute() or not re.fullmatch(r"[A-Za-z]:", location.drive):
        raise SessionError("UNAVAILABLE")
    for part in reversed([location, *location.parents]):
        info = part.lstat()
        if getattr(info, "st_file_attributes", 0) & 0x400 or part.resolve(strict=True) != part:
            raise SessionError("UNAVAILABLE")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise SessionError("UNAVAILABLE")
    if info.st_size > 1024 * 1024:
        raise SessionError("UNAVAILABLE")
    return location.read_bytes()


def _verified_binding():
    pin = os.environ.get("CLAUDE_GUARD_BRIDGE_BINDING_SHA256", "")
    root = Path(__file__).absolute().parent.parent
    data = _read_direct(root / "binding.json")
    if not re.fullmatch(r"[0-9a-f]{64}", pin) or hashlib.sha256(data).hexdigest() != pin:
        raise SessionError("UNAVAILABLE")
    binding = json.loads(data.decode("utf-8-sig"))
    if (binding["schema"] != 1 or binding["version"] != "2.1.33" or not binding["cli"]
            or Path(binding["cli"]).name.casefold() != "claude.exe" or ";" in binding["cli"]
            or not re.fullmatch(r"[a-f0-9]{64}", binding["cliSha256"])
            or (Path(sys.executable) != Path(binding["python"]))
            or type(binding["excludedProjects"]) is not list):
        raise SessionError("UNAVAILABLE")
    pins = binding["helperHashes"]
    if hashlib.sha256(_read_direct(Path(__file__).absolute())).hexdigest() != pins["assistant_session.py"]:
        raise SessionError("UNAVAILABLE")
    return binding


def _configure(binding):
    global _PINS, _CLI, _CLI_SHA256, _CONFIG, _STATE, _EXCLUDED
    _PINS = {name: binding["helperHashes"][name + ".py"] for name in ("guard_identity", "assistant_queue")}
    _CLI = Path(binding["cli"])
    _CLI_SHA256 = binding["cliSha256"]
    _CONFIG = Path(os.environ["CLAUDE_CONFIG_DIR"]) if os.environ.get("CLAUDE_CONFIG_DIR") else (
        Path(os.environ["USERPROFILE"]) / ".claude"
    )
    _STATE = Path(binding["state"])
    _EXCLUDED = tuple(map(Path, binding["excludedProjects"]))
    if not all(item.is_absolute() for item in (_CONFIG, _CLI, _STATE, *_EXCLUDED)):
        raise SessionError("UNAVAILABLE")


def load_module(name):
    location = Path(__file__).absolute().with_name(name + ".py")
    source = _read_direct(location)
    if hashlib.sha256(source).hexdigest() != _PINS[name]:
        raise SessionError("UNAVAILABLE")
    module = ModuleType(name)
    module.__file__ = str(location)
    sys.modules[name] = module
    try:
        exec(compile(source, str(location), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def packet(data, unique_json):
    if len(data) > _MAX_CONTROL or not data.endswith(b"\n"):
        raise SessionError("PROTOCOL")
    try:
        value = unique_json(data)
        if type(value) is not dict:
            raise ValueError()
        op = value.get("op")
        if op == "stop" and set(value) == {"op"}:
            return value
        token = value.get("id")
        if not isinstance(token, str) or not _ID.fullmatch(token):
            raise ValueError()
        if op == "prepare" and set(value) == {"op", "id", "timeoutMs"}:
            timeout = value["timeoutMs"]
            if type(timeout) is int and 20000 <= timeout <= 480000:
                return value
        if op == "ask" and (set(value) == {"op", "id", "task"} or
                        set(value) == {"op", "id", "task", "source"} and value["source"] == "antigravity"):
            task = value["task"]
            if isinstance(task, str) and 1 <= len(task) <= 12000 and task.strip() and "\x00" not in task:
                task.encode("utf-8")
                return value
    except (ValueError, RecursionError):
        pass
    raise SessionError("PROTOCOL")


class RequestStream:
    """Read only this pipe without holding Python's shared stdin lock while idle."""

    def __init__(self, fd):
        self.fd = fd
        self.buffer = bytearray()

    def readline(self, maximum):
        while True:
            pos = self.buffer.find(b"\n", 0, maximum)
            if pos >= 0 or len(self.buffer) >= maximum:
                end = pos + 1 if pos >= 0 else maximum
                part = bytes(self.buffer[:end])
                del self.buffer[:end]
                return part
            data = os.read(self.fd, min(16384, maximum - len(self.buffer)))
            if not data:
                part = bytes(self.buffer)
                self.buffer.clear()
                return part
            self.buffer.extend(data)


class Control:
    def __init__(self, stream, unique_json):
        self.messages = queue.Queue(1)
        self.closed = threading.Event()
        self.error = None
        threading.Thread(target=self.read, args=(stream, unique_json), daemon=True).start()

    def read(self, stream, unique_json):
        try:
            while line := stream.readline(_MAX_CONTROL + 1):
                item = packet(line, unique_json)
                if item["op"] == "stop":
                    return
                self.messages.put_nowait(item)
        except (SessionError, queue.Full):
            self.error = SessionError("PROTOCOL")
        except (OSError, ValueError):
            pass
        finally:
            self.closed.set()

    def live(self):
        return not self.closed.is_set()

    def take(self):
        if self.error is not None:
            raise self.error
        if not self.live():
            raise SessionError("CANCELLED")
        try:
            return self.messages.get(timeout=0.1)
        except queue.Empty:
            return None


def _check_workspace(workspace):
    # The launch directory has already been resolved by paths.direct.
    for root in _EXCLUDED:
        if root == workspace or root in workspace.parents:
            raise SessionError("CLAUDE_PROJECT_EXCLUDED")


def _command(console, workspace, session_id):
    _check_workspace(workspace)
    return [str(console), "--cli", "--workspace", str(workspace), "--", "-p", "--restricted",
            "--strict-mcp-config", "--tools", "", "--no-chrome", "--disable-slash-commands",
            "--permission-mode", "dontAsk", "--permission-prompts", "none", "--no-session-persistence",
            "--settings", '{"disableAllHooks":true}',
            "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
            "--replay-user-messages", "--session-id", session_id]


def _environment(paths, root):
    paths.direct(paths.SCRATCH)
    paths.direct(_CONFIG)
    # Keep all assistant scratch data separate from the existing Claude profile.
    scratch = paths.make_directory(root / "Profile")
    home = scratch if os.environ.get("CLAUDE_CONFIG_DIR") else _CONFIG.parent
    cache = paths.make_directory(root / "Cache")
    data = paths.make_directory(scratch / "AppData")
    local = paths.make_directory(data / "Local")
    roaming = paths.make_directory(data / "Roaming")
    temp = str(paths.SCRATCH)
    windows = str(paths.direct(Path(os.environ["SystemRoot"])))
    system = str(paths.direct(Path(windows) / "System32"))
    if ";" in windows:
        raise SessionError("UNAVAILABLE")
    inherited = {key: os.environ[key] for key in (
        "ProgramFiles", "ProgramData", "PROCESSOR_ARCHITECTURE", "DISABLE_AUTOUPDATER", "CLAUDE_CONFIG_DIR"
    ) if key in os.environ}
    return dict(
        **inherited, SystemRoot=windows, WINDIR=windows, SystemDrive=Path(windows).drive,
        COMSPEC=system + r"\cmd.exe", PATHEXT=".COM;.EXE;.BAT;.CMD",
        PATH=";".join((str(_CLI.parent), system, windows, system + r"\WindowsPowerShell\v1.0")),
        TEMP=temp, TMP=temp, TMPDIR=temp, HOME=str(home), USERPROFILE=str(home),
        HOMEDRIVE=home.drive, HOMEPATH=str(home)[2:], LOCALAPPDATA=str(local), APPDATA=str(roaming),
        DOTNET_CLI_HOME=str(scratch), PSModuleAnalysisCachePath=str(cache / "ModuleAnalysisCache"),
        XDG_CACHE_HOME=str(cache), XDG_DATA_HOME=str(local), XDG_CONFIG_HOME=str(scratch), XDG_RUNTIME_DIR=temp,
        BUN_TMPDIR=temp, BUN_INSTALL_CACHE_DIR=str(cache), BUN_RUNTIME_TRANSPILER_CACHE_PATH=str(cache),
        CLAUDE_CODE_TMPDIR=temp,
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
        CLAUDE_CODE_RESTRICTED="1", CLAUDE_CODE_DISABLE_AUTO_MEMORY="1",
        PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1", NODE_DISABLE_COMPILE_CACHE="1",
        GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", NO_COLOR="1",
    )


def _frame(session_id, request, task, source="codex"):
    label = {"codex": "Codex", "antigravity": "Antigravity"}[source]
    text = (f"[From {label} | Protected text assistant]\n"
            "Answer this text request using only supplied material and this conversation. "
            "Do not run tools, make changes, or contact anyone.\n\n" + task)
    return {"type": "user", "uuid": request, "session_id": session_id,
            "message": {"role": "user", "content": text}, "parent_tool_use_id": None,
            "client_composed": True, "priority": "later"}


def _verify_reply(item, session_id, request):
    ids, singular = item.get("user_message_uuids"), item.get("user_message_uuid")
    ids = [] if ids is None else ids
    answer = item.get("result")
    if (not isinstance(ids, list) or any(value != request for value in ids)
            or (singular is not None and singular != request) or not (ids or singular)
            or item.get("session_id") != session_id or item.get("subtype") != "success"
            or item.get("is_error") is not False or item.get("permission_denials")
            or not isinstance(answer, str) or not answer.strip()):
        raise SessionError("REPLY_INVALID")
    answer.encode("utf-8")
    return answer


class WindowsProcesses:
    """Observe this worker's own launch tree and hold the exact CLI image open."""

    def __init__(self):
        from ctypes import wintypes as w
        self.w = w
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        ptr, dword = ctypes.c_void_p, w.DWORD

        def bind(name, result, *args):
            value = getattr(kernel, name)
            value.restype, value.argtypes = result, args
            return value

        class Entry(ctypes.Structure):
            _fields_ = [("size", dword), ("references", dword), ("pid", dword), ("heap", ctypes.c_size_t),
                        ("module", dword), ("threads", dword), ("parent", dword), ("priority", w.LONG),
                        ("flags", dword), ("name", w.WCHAR * 260)]

        self.entry = Entry
        self.open_file = bind("CreateFileW", ptr, w.LPCWSTR, dword, dword, ptr, dword, dword, ptr)
        self.final_path = bind("GetFinalPathNameByHandleW", dword, ptr, w.LPWSTR, dword, dword)
        self.snapshot = bind("CreateToolhelp32Snapshot", ptr, dword, dword)
        self.first = bind("Process32FirstW", w.BOOL, ptr, ctypes.POINTER(Entry))
        self.more = bind("Process32NextW", w.BOOL, ptr, ctypes.POINTER(Entry))
        self.close = bind("CloseHandle", w.BOOL, ptr)
        self.open_process = bind("OpenProcess", ptr, dword, w.BOOL, dword)
        self.process_id = bind("GetProcessId", dword, ptr)
        self.session = bind("ProcessIdToSessionId", w.BOOL, dword, ctypes.POINTER(dword))
        self.wait = bind("WaitForSingleObject", dword, ptr, dword)
        self.path = bind("QueryFullProcessImageNameW", w.BOOL, ptr, dword, w.LPWSTR, ctypes.POINTER(dword))
        self.in_job = bind("IsProcessInJob", w.BOOL, ptr, ptr, ctypes.POINTER(w.BOOL))
        self.times = bind("GetProcessTimes", w.BOOL, ptr, ptr, ptr, ptr, ptr)
        self.bad = ptr(-1).value

    def pin_cli(self, paths):
        import msvcrt

        pinned = paths.direct(_CLI)
        handle = self.open_file(str(pinned), 0x80000000, 1, None, 3, 0x00200000, None)
        if not handle or handle == self.bad:
            raise SessionError("UNAVAILABLE")
        try:
            value = ctypes.create_unicode_buffer(32768)
            length = self.final_path(handle, value, len(value), 0)
            if not 0 < length < len(value) or value.value.casefold() != ("\\\\?\\" + str(pinned)).casefold():
                raise SessionError("UNAVAILABLE")
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            self.close(handle)
            raise
        file = os.fdopen(fd, "rb")
        try:
            info = os.fstat(fd)
            if (info.st_nlink != 1 or getattr(info, "st_file_attributes", 0) & 0x400 or
                    hashlib.file_digest(file, "sha256").hexdigest() != _CLI_SHA256):
                raise SessionError("UNAVAILABLE")
            return file
        except BaseException:
            file.close()
            raise

    def _user_session(self, pid):
        session = self.w.DWORD()
        if not self.session(pid, ctypes.byref(session)) or session.value <= 0:
            raise SessionError("OWNERSHIP")
        return session.value

    def _identity(self, handle, pid, expected_path, require_job):
        length, value = self.w.DWORD(32768), ctypes.create_unicode_buffer(32768)
        times = (ctypes.c_uint64 * 4)()
        job = self.w.BOOL()
        if (self.process_id(handle) != pid or self.wait(handle, 0) != 258 or
                not self.path(handle, 0, value, ctypes.byref(length)) or Path(value.value) != expected_path
                or not self.times(handle, *[ctypes.byref(times, 8*i) for i in range(4)]) or times[0] <= 0
                or (require_job and (not self.in_job(handle, None, ctypes.byref(job)) or not job.value))):
            raise SessionError("OWNERSHIP")
        return self._user_session(pid), times[0]

    def _direct_client(self, parent):
        snapshot = self.snapshot(2, 0)
        if not snapshot or snapshot == self.bad:
            raise SessionError("OWNERSHIP")
        try:
            row = self.entry()
            row.size = ctypes.sizeof(row)
            matches = []
            ok = self.first(snapshot, ctypes.byref(row))
            while ok:
                if row.parent == parent and row.name.casefold() == _CLI.name.casefold():
                    matches.append(row.pid)
                ok = self.more(snapshot, ctypes.byref(row))
            if ctypes.get_last_error() != 18 or len(matches) > 1:
                raise SessionError("OWNERSHIP")
            return matches[0] if matches else None
        finally:
            self.close(snapshot)

    def ready(self, session):
        guard_session, guard_birth = self._identity(
            int(session.proc._handle), session.proc.pid, session.console, False,
        )
        if guard_session != self._user_session(os.getpid()):
            raise SessionError("OWNERSHIP")
        if session.client is not None:
            pid, handle, observed = session.client
            if self._identity(handle, pid, _CLI, True) != observed:
                raise SessionError("OWNERSHIP")
            return True
        pid = self._direct_client(session.proc.pid)
        if pid is None:
            return False
        handle = self.open_process(0x101000, False, pid)
        if not handle:
            raise SessionError("OWNERSHIP")
        try:
            observed = self._identity(handle, pid, _CLI, True)
            if (observed[0] != guard_session or observed[1] <= guard_birth or
                    self._direct_client(session.proc.pid) != pid or session.proc.poll() is not None):
                raise SessionError("OWNERSHIP")
            session.client = pid, handle, observed
            return True
        except BaseException:
            self.close(handle)
            raise


class _Delivery:
    def __init__(self):
        self.lock = threading.Lock()
        self.sent = self.cancelled = False

    def begin(self, allowed):
        with self.lock:
            if self.cancelled or not allowed():
                return False
            self.sent = True
            return True

    def cancel(self):
        with self.lock:
            self.cancelled = True
            return self.sent


class Session:
    def __init__(self, paths, owner, processes, workspace, deadline, live, load_identity, spawn=subprocess.Popen):
        self.paths, self.owner, self.processes, self.workspace = paths, owner, processes, workspace
        self.id = str(uuid.uuid4())
        self.turn = 0
        self.client = None
        self.proc = self.pin = self.run = None
        self.run_identity = None
        self.result = queue.Queue(1)
        self.pending = None
        self.initialized = False
        self.ended, self.stopping = threading.Event(), threading.Event()
        self.error = None
        self.receipt = None
        self.confirmed = False
        self.registered = False
        try:
            release = load_identity()
            if (release.version != "2.1.33" or release.cli != _CLI or release.cli_sha256 != _CLI_SHA256):
                raise SessionError("UNAVAILABLE")
            self.release, self.load_identity = release, load_identity
            self.console = paths.direct(release.console)
            self.pin = processes.pin_cli(paths)
            env = _environment(paths, owner.scheduler.root)
            if not live() or time.monotonic() >= deadline:
                raise SessionError("CANCELLED" if not live() else "TIMEOUT")
            self.run = paths.direct(paths.SCRATCH) / ("studio-claude-guard-" + secrets.token_hex(16))
            self.run.mkdir()
            info = paths.direct(self.run).stat()
            self.run_identity = info.st_dev, info.st_ino
            owner.begin_run(self.run.name, deadline)
            self.registered = True
            if not live() or time.monotonic() >= deadline:
                raise SessionError("CANCELLED" if not live() else "TIMEOUT")
            env["CLAUDE_GUARD_STUDIO_RUN_DIR"] = str(self.run)
            env["CLAUDE_GUARD_ASSISTANT"] = "1"
            self.proc = spawn(_command(self.console, workspace, self.id), executable=str(self.console),
                              cwd=workspace, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, bufsize=0, creationflags=subprocess.CREATE_NO_WINDOW)
            threading.Thread(target=self._monitor, daemon=True).start()
            threading.Thread(target=self._drain, daemon=True).start()
        except Exception as error:
            clean = self.shutdown()
            code = error.code if isinstance(error, SessionError) else (
                str(error) if isinstance(error, self.paths.QueueError) else "START_FAILED"
            )
            raise SessionError(code, clean=clean) from None

    def active(self):
        return not self.stopping.is_set() and not self.ended.is_set() and self.proc.poll() is None

    def _owns_run(self):
        if self.run_identity is None:
            return False
        try:
            info = self.paths.direct(self.run).stat()
            return stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == self.run_identity
        except (OSError, ValueError):
            return False

    def _has_claim(self):
        return self._owns_run() and self.paths.has_claim(self.run)

    def _signal(self, answer):
        try:
            self.result.put_nowait(answer)
        except queue.Full:
            self.error = "REPLY_INVALID"

    def _message(self, line):
        if not line.endswith(b"\n") or len(line) > _MAX_FRAME:
            raise SessionError("REPLY_INVALID")
        item = self.paths.unique_json(line)
        if type(item) is not dict:
            raise SessionError("REPLY_INVALID")
        kind = item.get("type")
        if kind == "system" and item.get("subtype") == "init":
            cwd = item.get("cwd")
            if (self.initialized or item.get("session_id") != self.id or
                    not isinstance(cwd, str) or Path(cwd) != self.workspace):
                raise SessionError("REPLY_INVALID")
            self.initialized = True
        elif kind == "result":
            if not self.initialized or self.pending is None or not self.result.empty():
                raise SessionError("REPLY_INVALID")
            self._signal(_verify_reply(item, self.id, self.pending))
        elif kind in ("control_request", "tool_use"):
            raise SessionError("REPLY_INVALID")
        elif kind == "assistant":
            message = item.get("message")
            content = message.get("content") if type(message) is dict else None
            if isinstance(content, list) and any(
                    type(block) is dict and block.get("type") in ("tool_use", "server_tool_use") for block in content):
                raise SessionError("REPLY_INVALID")

    def _monitor(self):
        try:
            with self.proc.stdout as stream:
                while line := stream.readline(_MAX_FRAME + 1):
                    if self.error is None:
                        try:
                            self._message(line)
                        except (SessionError, ValueError, RecursionError):
                            self.error = "REPLY_INVALID"
                            self._signal(None)
        except OSError:
            self.error = self.error or "GUARD_STOPPED"
        finally:
            try:
                code = self.proc.wait()
                receipt = self.paths.read_receipt(self.run) if self._owns_run() else None
                if self.paths.terminal_receipt(receipt) and receipt["exitCode"] == code:
                    self.receipt = receipt
                    self.confirmed = True
            except (OSError, ValueError):
                pass
            finally:
                self.ended.set()
                self._signal(None)

    def _drain(self):
        try:
            with self.proc.stderr as stream:
                while stream.read(65536):
                    pass
        except (OSError, ValueError):
            pass

    def _failure(self):
        if self.receipt is not None and self.receipt.get("reason") in ("capacity", "assistant-capacity"):
            return "CAPACITY"
        return self.error or "GUARD_STOPPED"

    def dispatch_ready(self):
        if not self.active() or self.error:
            # A receipt published just before pipe close may disambiguate a
            # prelaunch hold. No prompt has been sent here.
            self.ended.wait(0.15)
            raise SessionError(self._failure())
        # CLI init is allowed to arrive after the first user frame. No result
        # can be accepted without its matching init. The Windows handoff,
        # not a CLI event, is the gate for writing the first user frame.
        return (self._has_claim() and self.owner.scheduler.capacity.setup_idle()
                and self.processes.ready(self))

    def ask(self, task, deadline, live, source="codex"):
        _check_workspace(self.workspace)
        delivery = _Delivery()
        if not live():
            raise SessionError("CANCELLED")
        if time.monotonic() >= deadline:
            raise SessionError("TIMEOUT")
        # A retained channel cannot cross a promotion, rollback or permission
        # change. Re-read once per turn, never while polling for readiness.
        try:
            if self.load_identity() != self.release:
                raise SessionError("OWNERSHIP")
        except (ValueError, OSError):
            raise SessionError("OWNERSHIP") from None
        if not self.active() or self.error or not self.processes.ready(self) or not self._has_claim():
            raise SessionError("GUARD_STOPPED")
        self.pending = str(uuid.uuid4())
        data = (json.dumps(_frame(self.id, self.pending, task, source), ensure_ascii=False) + "\n").encode("utf-8")

        def send():
            if not delivery.begin(lambda: live() and self.active() and time.monotonic() < deadline):
                self._signal(None)
                return
            try:
                pending = memoryview(data)
                while pending:
                    if not live() or not self.active() or time.monotonic() >= deadline:
                        raise OSError()
                    written = self.proc.stdin.write(pending)
                    if not written or written > len(pending):
                        raise OSError()
                    pending = pending[written:]
                self.proc.stdin.flush()
            except (OSError, ValueError):
                self.error = self.error or "DELIVERY_UNCERTAIN"
                self._signal(None)

        try:
            threading.Thread(target=send, daemon=True).start()
            while live() and time.monotonic() < deadline:
                if self.error or self.ended.is_set():
                    raise SessionError(self._failure())
                try:
                    answer = self.result.get(timeout=min(0.1, max(0, deadline - time.monotonic())))
                except queue.Empty:
                    continue
                if (answer is None or self.error or not self.active()
                        or not self._has_claim() or not self.processes.ready(self)):
                    raise SessionError(self._failure())
                if not live():
                    raise SessionError("CANCELLED")
                if time.monotonic() >= deadline:
                    raise SessionError("TIMEOUT")
                self.turn += 1
                return {"text": answer, "guardPid": self.proc.pid, "turn": self.turn, "reused": self.turn > 1}
            raise SessionError("CANCELLED" if not live() else "TIMEOUT")
        except Exception as error:
            code = error.code if isinstance(error, SessionError) else "DELIVERY_UNCERTAIN"
            raise SessionError(code, delivery.cancel()) from None
        finally:
            self.pending = None

    def shutdown(self):
        self.stopping.set()
        try:
            if self.proc is not None and not self.ended.is_set():
                def close_input():
                    try:
                        self.proc.stdin.close()
                    except (OSError, ValueError):
                        pass

                try:
                    threading.Thread(target=close_input, daemon=True).start()
                    ended = self.ended.wait(1)
                except RuntimeError:
                    ended = self.ended.is_set()
                if not ended:
                    # Only the private run directory created by this worker.
                    # Guard handles the stop and confirms the job on its side.
                    try:
                        if self._owns_run():
                            (self.run / "stop.request").touch(exist_ok=False)
                    except (OSError, ValueError):
                        pass
                    self.ended.wait(_STOP_GRACE - 1)
            safe = self.proc is None or self.confirmed
            if safe and self.registered:
                self.owner.end_run(self.run.name)
                self.registered = False
            if safe and self._owns_run():
                self.paths.clear_run(self.run)
            return safe
        except Exception:
            return False
        finally:
            if self.client is not None:
                self.processes.close(self.client[1])
                self.client = None
            if self.pin is not None:
                self.pin.close()
                self.pin = None
            self.owner.close()


class Worker:
    def __init__(self, paths, control, scheduler, start, emit):
        self.paths, self.control, self.scheduler, self.start, self.emit = paths, control, scheduler, start, emit
        self.session = None

    def _next(self, deadline=None):
        check_at = 0
        pressure = 0
        idle_since = time.monotonic() if deadline is None and self.session is not None else None
        while deadline is None or time.monotonic() < deadline:
            item = self.control.take()
            if item is not None:
                return item
            if deadline is None and self.session is not None:
                if not self.session.active() or self.session.error:
                    raise SessionError("GUARD_STOPPED")
                now = time.monotonic()
                # The clock starts after the response is emitted. A new control
                # packet above always wins, even at the exact idle boundary.
                if self.session.turn and idle_since is not None and now - idle_since >= _IDLE_SECONDS:
                    return None
                if now >= check_at:
                    check_at = now + 0.5
                    if self.session.turn and self.session.owner.contended():
                        return None
                    if self.session.turn:
                        capacity = self.session.owner.scheduler.capacity
                        pressure = 0 if capacity.memory(idle=True) else pressure + 1
                        if pressure >= 5:
                            return None
        raise SessionError("TIMEOUT")

    def run(self):
        token = None
        safe = True
        try:
            while (prepare := self._next()) is not None:
                token = prepare["id"]
                if prepare["op"] != "prepare":
                    raise SessionError("PROTOCOL")
                cutoff = time.monotonic() + prepare["timeoutMs"] / 1000 - _STOP_GRACE
                if self.session is None:
                    owner = self.scheduler.acquire(cutoff, self.control.live)
                    self.session = self.start(owner, cutoff)
                while self.control.live() and time.monotonic() < cutoff:
                    if self.session.dispatch_ready():
                        break
                    self.control.closed.wait(0.1)
                else:
                    raise SessionError("TIMEOUT" if self.control.live() else "CANCELLED")
                if not self.control.live():
                    raise SessionError("CANCELLED")
                self.emit({"kind": "ready", "id": token})
                request = self._next(cutoff)
                if request["id"] != token or request["op"] != "ask":
                    raise SessionError("PROTOCOL")
                result = self.session.ask(request["task"], cutoff, self.control.live, request.get("source", "codex"))
                if not self.control.live():
                    raise SessionError("CANCELLED", True)
                self.emit({"kind": "result", "id": token, **result})
                token = None
                if self.session.owner.contended():
                    break
        except Exception as error:
            if isinstance(error, SessionError) and error.clean is False:
                safe = False
            if self.control.error is not None:
                code = "PROTOCOL"
            elif not self.control.live():
                code = "CANCELLED"
            elif isinstance(error, SessionError):
                code = error.code
            elif isinstance(error, self.paths.QueueError):
                code = str(error)
            else:
                code = "START_FAILED"
            if code != "CANCELLED":
                self.emit({"kind": "error", "id": token, "code": code if code in _SAFE_CODES else "UNAVAILABLE",
                           "sent": isinstance(error, SessionError) and error.sent})
        finally:
            if self.session is not None:
                safe = self.session.shutdown()
        return 0 if safe else 1


def _emit(item):
    sys.stdout.buffer.write((json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()


def main():
    try:
        if sys.argv[1:] or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
            raise SessionError("UNAVAILABLE")
        _configure(_verified_binding())
        paths = load_module("assistant_queue")
        identity = load_module("guard_identity")
        workspace = paths.direct(Path.cwd())
        _check_workspace(workspace)
        if (not workspace.is_dir() or paths.direct(paths.SCRATCH) != _STATE
                or any(Path(os.environ[key]) != _STATE for key in ("TEMP", "TMP", "TMPDIR"))):
            raise SessionError("UNAVAILABLE")
        control = Control(RequestStream(sys.stdin.fileno()), paths.unique_json)
        scheduler = paths.Scheduler()
        processes = WindowsProcesses()

        def start(owner, until):
            return Session(paths, owner, processes, workspace, until, control.live, identity.load_identity)

        return Worker(paths, control, scheduler, start, _emit).run()
    except BrokenPipeError:
        return 1
    except Exception:
        try:
            _emit({"kind": "error", "id": None, "code": "UNAVAILABLE", "sent": False})
        except (OSError, ValueError):
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
