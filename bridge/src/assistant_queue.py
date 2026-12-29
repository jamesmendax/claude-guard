"""One cooperative guarded assistant owner across local projects."""

from contextlib import contextmanager
import ctypes
import errno
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import time


SCRATCH = Path(os.environ.get("TEMP", ""))
QUEUE_ROOT = SCRATCH / "GuardAssistantQueue"
RUN_NAME = re.compile(r"studio-claude-guard-[0-9a-f]{32}\Z")
TOKEN = re.compile(r"[0-9a-f]{32}\Z")
CAPACITY = 4
COOLDOWN = 5
LOCK_WAIT = 2
POLL = 0.25
OWNER_BYTE = CAPACITY + 1
SAMPLE_PERIOD = 0.5
MIN_PHYSICAL = 1536 * 1024 * 1024
DESKTOP_PHYSICAL = 3072 * 1024 * 1024
MIN_COMMIT = 1024 * 1024 * 1024
SETUP_NAME = r"Global\ClaudeGuardNativeFirewallSetup"
DESKTOP_SLOT = r"Global\ClaudeGuardNativeSession-ConversationSlot-v1-Desktop"


class QueueError(RuntimeError):
    pass


def direct(path):
    if (not re.fullmatch(r"[A-Za-z]:", path.drive) or not path.is_absolute() or ".." in path.parts
            or ":" in str(path)[2:]):
        raise ValueError("Expected direct local storage.")
    for part in reversed([path, *path.parents]):
        info = part.lstat()
        if getattr(info, "st_file_attributes", 0) & 0x400 or part.resolve(strict=True) != part:
            raise ValueError("Redirected storage.")
        if part != path and not stat.S_ISDIR(info.st_mode):
            raise ValueError("Invalid parent.")
    if not stat.S_ISDIR(info.st_mode) and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise ValueError("Unexpected storage identity.")
    return path


def make_directory(path):
    direct(path.parent)
    path.mkdir(exist_ok=True)
    if not direct(path).is_dir():
        raise ValueError("Expected a directory.")
    return path


def unique_json(raw):
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate key.")
            result[key] = value
        return result

    return json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=object_pairs)


def has_claim(run):
    try:
        item = direct(run / "guard.claim")
        return item.is_file() and item.stat().st_size == 0
    except (OSError, ValueError):
        return False


def read_receipt(run):
    try:
        if not has_claim(run):
            return None
        with direct(run / "outcome.json").open("rb") as receipt:
            raw = receipt.read(1025)
        result = unique_json(raw) if len(raw) <= 1024 else None
    except (OSError, ValueError, RecursionError):
        return None
    if (type(result) is not dict or type(result.get("schema")) is not int
            or type(result.get("ok")) is not bool or type(result.get("exitCode")) is not int):
        return None
    return result


def terminal_receipt(receipt):
    if not receipt:
        return False
    fields = {"schema", "ok", "shutdown", "exitCode"}
    if receipt["schema"] == 1 and set(receipt) == fields:
        return receipt["shutdown"] == "Confirmed" or receipt == {
            "schema": 1, "ok": True, "shutdown": "NotAttempted", "exitCode": 130,
        }
    if receipt["schema"] != 2 or set(receipt) != fields | {"reason"}:
        return False
    if receipt["ok"] or receipt["exitCode"] == 0:
        return False
    if receipt["shutdown"] == "Confirmed":
        return receipt["reason"] == "assistant-capacity" and receipt["exitCode"] == 1
    return receipt["shutdown"] == "NotAttempted" and receipt["reason"] in (
        "capacity", "policy", "ownership", "unavailable",
    )


def clear_run(run):
    if not RUN_NAME.fullmatch(run.name):
        return
    try:
        items = list(direct(run).iterdir())
        allowed = {"guard.claim", "stop.request", "outcome.json"}
        if any(item.name not in allowed or not direct(item).is_file() for item in items):
            return
        for item in items:
            direct(item).unlink()
        run.rmdir()
    except (OSError, ValueError):
        pass


def cpu_headroom(first, second):
    if first is None or second is None:
        return False
    elapsed, idle = second[1] - first[1], second[0] - first[0]
    return 0 < elapsed and 0 <= idle <= elapsed and idle * 10 >= elapsed


def room_for_request(physical, commit, desktop):
    return physical >= (DESKTOP_PHYSICAL if desktop else MIN_PHYSICAL) and commit >= MIN_COMMIT


class _MemoryStatus(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32)] + [
        (name, ctypes.c_uint64) for name in (
            "total_physical", "physical", "total_commit", "commit", "total_virtual", "virtual", "extended",
        )
    ]


class WindowsCapacity:
    def __init__(self):
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel.OpenMutexW.argtypes = (ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p)
        self.kernel.OpenMutexW.restype = ctypes.c_void_p
        self.kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
        self.kernel.CloseHandle.restype = ctypes.c_int
        self.kernel.GetSystemTimes.argtypes = (ctypes.POINTER(ctypes.c_uint64),) * 3
        self.kernel.GetSystemTimes.restype = ctypes.c_int
        self.kernel.GlobalMemoryStatusEx.argtypes = (ctypes.POINTER(_MemoryStatus),)
        self.kernel.GlobalMemoryStatusEx.restype = ctypes.c_int
        self.kernel.MoveFileExW.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32)
        self.kernel.MoveFileExW.restype = ctypes.c_int

    def setup_idle(self, name=SETUP_NAME):
        # Observe only. Never acquire, create or signal a Guard mutex.
        handle = self.kernel.OpenMutexW(0x00100000, False, name)
        if not handle:
            return ctypes.get_last_error() == 2
        self.kernel.CloseHandle(handle)
        return False

    def cpu(self):
        idle, kernel, user = (ctypes.c_uint64() for _ in range(3))
        if not self.kernel.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            return None
        return idle.value, kernel.value + user.value

    def memory(self, *, idle=False):
        sample = _MemoryStatus(length=ctypes.sizeof(_MemoryStatus))
        if not self.kernel.GlobalMemoryStatusEx(ctypes.byref(sample)):
            return False
        # An idle assistant may yield after work. Admission still uses the
        # original, higher reserve and all CPU, queue and ownership checks.
        if idle:
            return sample.physical > 1024 * 1024 * 1024 and sample.commit > 512 * 1024 * 1024
        return room_for_request(sample.physical, sample.commit, not self.setup_idle(DESKTOP_SLOT))

    def replace(self, stage, target):
        if not self.kernel.MoveFileExW(str(stage), str(target), 0x01 | 0x08):
            raise OSError("Could not commit the queue update.")


def valid_state(state):
    if type(state) is not dict or set(state) != {"schema", "pending", "active", "cooldown"}:
        return False
    if (type(state["schema"]) is not int or state["schema"] != 1 or
            type(state["cooldown"]) not in (int, float) or not 0 <= state["cooldown"] < math.inf
            or type(state["pending"]) is not list or len(state["pending"]) > CAPACITY):
        return False
    slots, tokens = set(), set()
    for item in state["pending"]:
        if type(item) is not list or len(item) != 2:
            return False
        slot, token = item
        if (type(slot) is not int or not 1 <= slot <= CAPACITY or slot in slots or
                not isinstance(token, str) or not TOKEN.fullmatch(token) or token in tokens):
            return False
        slots.add(slot)
        tokens.add(token)
    active = state["active"]
    return active is None or (
        type(active) is dict and set(active) == {"ticket", "run"} and
        isinstance(active["ticket"], str) and bool(TOKEN.fullmatch(active["ticket"])) and
        active["ticket"] not in tokens and len(slots) < CAPACITY and
        (active["run"] is None or isinstance(active["run"], str) and bool(RUN_NAME.fullmatch(active["run"])))
    )


class _Ticket:
    def __init__(self, slot, lease):
        self.entry = [slot, secrets.token_hex(16)]
        self.lease = lease

    def close(self):
        self.lease.close()


class _Owner:
    def __init__(self, scheduler, token, lease):
        self.scheduler, self.token, self.lease = scheduler, token, lease

    def set_run(self, previous, name, deadline):
        if name is not None and not RUN_NAME.fullmatch(name):
            raise QueueError("QUEUE_UNAVAILABLE")
        with self.scheduler.edit(deadline) as state:
            if state["active"] != {"ticket": self.token, "run": previous}:
                raise QueueError("QUEUE_UNAVAILABLE")
            state["active"]["run"] = name

    def begin_run(self, name, deadline):
        self.set_run(None, name, deadline)

    def end_run(self, name):
        self.set_run(name, None, time.monotonic() + LOCK_WAIT)

    def contended(self):
        with self.scheduler.edit(time.monotonic() + LOCK_WAIT) as state:
            self.scheduler.reap(state)
            if not state["active"] or state["active"]["ticket"] != self.token:
                raise QueueError("QUEUE_UNAVAILABLE")
            return bool(state["pending"])

    def close(self):
        try:
            with self.scheduler.edit(time.monotonic() + LOCK_WAIT) as state:
                if state["active"] == {"ticket": self.token, "run": None}:
                    state["active"] = None
                    state["cooldown"] = time.monotonic() + COOLDOWN
        except QueueError:
            # A later edit may reclaim the slot only with a terminal receipt.
            pass
        finally:
            self.lease.close()


class Scheduler:
    def __init__(self, root=QUEUE_ROOT, run_root=SCRATCH, capacity=None):
        self.root, self.run_root = root, run_root
        self.capacity = WindowsCapacity() if capacity is None else capacity
        self.lock_path = root / "AssistantQueue.lock"
        self.state_path = root / "AssistantQueue.json"
        self.stage_path = root / "AssistantQueue.new"

    @staticmethod
    def verify_file(path):
        try:
            path.lstat()
        except FileNotFoundError:
            return False
        if not direct(path).is_file():
            raise ValueError("Expected a queue file.")
        return True

    def take(self, offset):
        import msvcrt

        direct(self.root)
        self.verify_file(self.lock_path)
        file = self.lock_path.open("a+b", buffering=0)
        try:
            direct(self.lock_path)
            file.seek(offset)
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
            return file
        except BaseException as error:
            file.close()
            if isinstance(error, OSError) and error.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                return None
            raise

    def read(self):
        if not self.verify_file(self.state_path):
            return {"schema": 1, "pending": [], "active": None, "cooldown": 0}
        with self.state_path.open("rb") as file:
            raw = file.read(4097)
        state = unique_json(raw) if len(raw) <= 4096 else None
        if not valid_state(state):
            raise ValueError("Invalid queue state.")
        return state

    def write(self, state):
        if self.verify_file(self.stage_path):
            self.stage_path.unlink()
        self.verify_file(self.state_path)
        with self.stage_path.open("xb") as file:
            direct(self.stage_path)
            file.write(json.dumps(state, separators=(",", ":")).encode("ascii"))
            file.flush()
            os.fsync(file.fileno())
        self.capacity.replace(self.stage_path, self.state_path)

    @contextmanager
    def edit(self, deadline):
        try:
            expires = min(deadline, time.monotonic() + LOCK_WAIT)
            while time.monotonic() < expires:
                lock = self.take(0)
                if lock is not None:
                    break
                time.sleep(0.05)
            else:
                raise QueueError("QUEUE_BUSY")
            with lock:
                state = self.read()
                original = json.dumps(state)
                yield state
                if json.dumps(state) != original:
                    self.write(state)
        except (OSError, ValueError, RecursionError):
            raise QueueError("QUEUE_UNAVAILABLE") from None

    def reap(self, state):
        pending = []
        for entry in state["pending"]:
            probe = self.take(entry[0])
            if probe is None:
                pending.append(entry)
            else:
                probe.close()
        state["pending"] = pending
        if state["active"] is None:
            return None
        probe = self.take(OWNER_BYTE)
        if probe is None:
            return None
        with probe:
            name = state["active"]["run"]
            run = self.run_root / name if name else None
            if run is not None and not terminal_receipt(read_receipt(run)):
                return None
            state["active"] = None
            state["cooldown"] = time.monotonic() + COOLDOWN
            return run

    @staticmethod
    def may_start(state):
        return state["active"] is None and not 0 < state["cooldown"] - time.monotonic() <= COOLDOWN

    def _join(self, deadline):
        ticket = None
        try:
            with self.edit(deadline) as state:
                completed = self.reap(state)
                if len(state["pending"]) + (state["active"] is not None) < CAPACITY:
                    for slot in range(1, CAPACITY + 1):
                        lease = self.take(slot)
                        if lease is not None:
                            ticket = _Ticket(slot, lease)
                            state["pending"].append(ticket.entry)
                            break
            if completed is not None:
                clear_run(completed)
            if ticket is None:
                raise QueueError("QUEUE_FULL")
            return ticket
        except BaseException:
            if ticket is not None:
                ticket.close()
            raise

    def acquire(self, deadline, live):
        if not live():
            raise QueueError("CANCELLED")
        make_directory(self.root)
        ticket = self._join(deadline)
        owner = None
        first, sampled_at = None, 0
        try:
            while live() and time.monotonic() < deadline:
                with self.edit(deadline) as state:
                    completed = self.reap(state)
                    ready = state["pending"][:1] == [ticket.entry] and self.may_start(state)
                    now = time.monotonic()
                    if not ready or not self.capacity.memory() or not self.capacity.setup_idle():
                        first = None
                    elif first is None:
                        first, sampled_at = self.capacity.cpu(), now
                    elif now - sampled_at >= SAMPLE_PERIOD:
                        current = self.capacity.cpu()
                        if cpu_headroom(first, current) and live() and time.monotonic() < deadline:
                            lease = self.take(OWNER_BYTE)
                            if lease is not None:
                                owner = _Owner(self, ticket.entry[1], lease)
                                state["pending"].pop(0)
                                state["active"] = {"ticket": owner.token, "run": None}
                        first, sampled_at = current, now
                if completed is not None:
                    clear_run(completed)
                if owner is not None:
                    return owner
                time.sleep(min(POLL, max(0, deadline - time.monotonic())))
            raise QueueError("QUEUE_WAIT" if live() else "CANCELLED")
        except BaseException:
            if owner is not None:
                owner.lease.close()
            raise
        finally:
            ticket.close()
