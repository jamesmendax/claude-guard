"""Exercise the retained protocol without starting a process or using a live queue."""

import importlib.util
import uuid
import json
from pathlib import Path
import queue
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock


_SRC = Path(__file__).resolve().parents[1] / "src"


def module(name):
    spec = importlib.util.spec_from_file_location(name, _SRC / (name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


session = module("assistant_session")
admission = module("assistant_queue")
FIRST = str(uuid.uuid4())
SECOND = str(uuid.uuid4())
WORKSPACE = Path("R:/fixture/project")
session._CLI = Path("R:/fixture/claude.exe")
session._EXCLUDED = tuple(Path("R:/fixture") / item for item in ("Private", "Restricted"))


def prepare(token):
    return {"op": "prepare", "id": token, "timeoutMs": 20000}


def ask(token):
    return {"op": "ask", "id": token, "task": "First line\nSecond line"}


def line(value):
    return (json.dumps(value) + "\n").encode("utf-8")


class ProtocolTests(unittest.TestCase):
    def test_source_and_both_restricted_workspaces(self):
        for source, label in (("codex", "Codex"), ("antigravity", "Antigravity")):
            output = session._frame(FIRST, SECOND, "Synthetic", source)
            self.assertTrue(output["message"]["content"].startswith("[From " + label + " |"))
        for root in session._EXCLUDED:
            leaf = root.name
            for path in (root, root / "nested" / "task"):
                with self.assertRaises(session.SessionError) as caught:
                    session._command(Path("guard.exe"), path, FIRST)
                self.assertEqual(caught.exception.code, "CLAUDE_PROJECT_EXCLUDED")
                self.assertFalse(caught.exception.sent)
            session._check_workspace(root.with_name(leaf + "-ordinary"))

    def test_fragmented_control_frames_and_invalid_tail(self):
        from unittest.mock import patch

        with patch.object(session.os, "read", side_effect=[b"fir", b"st\nnext\ntail", b"", b""]):
            stream = session.RequestStream(0)
            self.assertEqual(stream.readline(100), b"first\n")
            self.assertEqual(stream.readline(100), b"next\n")
            self.assertEqual(stream.readline(100), b"tail")
            self.assertEqual(stream.readline(100), b"")

    def test_exact_input(self):
        for item in (prepare(FIRST), ask(FIRST), {"op": "stop"}):
            self.assertEqual(session.packet(line(item), admission.unique_json), item)

    def test_malformed_frames_never_echo_fields(self):
        rejected = [
            line(prepare(FIRST) | {"timeoutMs": True}), line(prepare(FIRST) | {"timeoutMs": 19999}),
            line(prepare(FIRST) | {"timeoutMs": 480001}), line(prepare(FIRST) | {"timeoutMs": 20000.0}),
            line(prepare(FIRST) | {"id": FIRST.upper()}), line(prepare(FIRST) | {"payload": "private"}),
            line(ask(FIRST) | {"task": " "}), line(ask(FIRST) | {"task": "\x00"}),
            line(ask(FIRST) | {"task": "x" * 12001}), line(ask(FIRST) | {"task": "\ud800"}),
            line({"op": "stop", "id": FIRST}), b'{"op":"stop","op":"stop"}\n',
            b'{"op":"stop"}', b"\xff\n", b"null\n",
        ]
        for frame in rejected:
            with self.subTest(size=len(frame)), self.assertRaisesRegex(session.SessionError, "^PROTOCOL$"):
                session.packet(frame, admission.unique_json)

    def test_restricted_arguments_keep_owned_conversation(self):
        command = session._command(Path("guard.exe"), WORKSPACE, FIRST)
        self.assertEqual(command[:5], ["guard.exe", "--cli", "--workspace", str(WORKSPACE), "--"])
        self.assertEqual(command[-2:], ["--session-id", FIRST])
        for flag in ("--restricted", "--strict-mcp-config", "--no-session-persistence", "--disable-slash-commands"):
            self.assertIn(flag, command)
        self.assertEqual(command[command.index("--tools") + 1], "")

    def test_refuse_missing_or_changed_binding(self):
        from unittest.mock import patch
        raw = b'{"schema":1}'
        with patch.object(session, "_read_direct", return_value=raw):
            for pin in ("", "0" * 64):
                with patch.dict(session.os.environ, {"CLAUDE_GUARD_BRIDGE_BINDING_SHA256": pin}):
                    with self.assertRaises(session.SessionError):
                        session._verified_binding()

    def test_missing_cli_or_path_injection_does_not_start(self):
        from unittest.mock import patch
        for cli in ("", "R:/fixture/other.exe", "R:/one;two/claude.exe"):
            raw = json.dumps({"schema": 1, "version": "2.1.33", "cli": cli}).encode("utf-8")
            pin = session.hashlib.sha256(raw).hexdigest()
            with patch.object(session, "_read_direct", return_value=raw):
                with patch.dict(session.os.environ, {"CLAUDE_GUARD_BRIDGE_BINDING_SHA256": pin}):
                    with self.assertRaises(session.SessionError):
                        session._verified_binding()

    def test_staged_module_pin_mismatch_is_refused(self):
        from unittest.mock import patch
        with patch.dict(session._PINS, {"assistant_queue": "0" * 64}):
            with patch.object(session, "_read_direct", return_value=b"raise AssertionError()"):
                with self.assertRaises(session.SessionError):
                    session.load_module("assistant_queue")


class _WritePipe:
    def __init__(self, owner, init=True, on_write=None):
        self.owner, self.init, self.on_write = owner, init, on_write
        self.frames = []
        self.data = bytearray()

    def write(self, remaining):
        part = remaining[:7]
        self.data.extend(part)
        if self.on_write is not None:
            self.on_write()
        return len(part)

    def flush(self):
        frame = json.loads(bytes(self.data))
        self.data.clear()
        self.frames.append(frame)
        if self.init and not self.owner.initialized:
            self.owner._message(line({"type": "system", "subtype": "init",
                                      "cwd": str(WORKSPACE), "session_id": self.owner.id}))
        try:
            self.owner._message(line({"type": "result", "session_id": self.owner.id,
                                      "user_message_uuids": [frame["uuid"]], "result": "Verified answer",
                                      "subtype": "success", "is_error": False}))
        except session.SessionError as error:
            # A real reply enters through the monitored reader thread.
            self.owner.error = error.code
            self.owner._signal(None)


def retained_session(init=True, on_write=None):
    worker = object.__new__(session.Session)
    worker.id, worker.turn, worker.workspace = FIRST, 0, WORKSPACE
    worker.release = object()
    worker.load_identity = Mock(return_value=worker.release)
    worker.pending, worker.initialized, worker.error = None, False, None
    worker.receipt, worker.confirmed = None, False
    worker.result = queue.Queue(1)
    worker.ended, worker.stopping = threading.Event(), threading.Event()
    worker.paths = admission
    worker.processes = SimpleNamespace(ready=Mock(return_value=True))
    worker.owner = SimpleNamespace(scheduler=SimpleNamespace(capacity=SimpleNamespace(
        setup_idle=Mock(return_value=True),
    )))
    worker._has_claim = Mock(return_value=True)
    worker.proc = SimpleNamespace(pid=456, stdin=_WritePipe(worker, init, on_write), poll=lambda: None)
    return worker


class SessionTests(unittest.TestCase):
    def test_switch_after_first_reply_prevents_reuse(self):
        for change in (ValueError(), OSError(), object()):
            worker = retained_session()
            worker.ask("First", time.monotonic() + 2, lambda: True)
            worker.load_identity.side_effect = [change]
            with self.assertRaisesRegex(session.SessionError, "^OWNERSHIP$"):
                worker.ask("Second", time.monotonic() + 2, lambda: True)
            self.assertEqual(len(worker.proc.stdin.frames), 1)

    def test_init_can_arrive_only_after_first_send_and_second_turn_reuses_pid(self):
        worker = retained_session()
        self.assertFalse(worker.initialized)
        self.assertTrue(worker.dispatch_ready())
        first = worker.ask("First task", time.monotonic() + 2, lambda: True)
        second = worker.ask("Second task", time.monotonic() + 2, lambda: True)
        self.assertTrue(worker.initialized)
        self.assertEqual((first["guardPid"], second["guardPid"]), (456, 456))
        self.assertEqual((first["turn"], second["turn"]), (1, 2))
        self.assertEqual((first["reused"], second["reused"]), (False, True))
        frames = worker.proc.stdin.frames
        self.assertEqual([item["session_id"] for item in frames], [FIRST, FIRST])
        self.assertNotEqual(frames[0]["uuid"], frames[1]["uuid"])

    def test_ready_requires_claim_writer_release_and_ownership(self):
        worker = retained_session()
        worker._has_claim.return_value = False
        self.assertFalse(worker.dispatch_ready())
        worker.processes.ready.assert_not_called()
        worker._has_claim.return_value = True
        worker.owner.scheduler.capacity.setup_idle.return_value = False
        self.assertFalse(worker.dispatch_ready())
        worker.processes.ready.assert_not_called()
        worker.owner.scheduler.capacity.setup_idle.return_value = True
        worker.processes.ready.return_value = False
        self.assertFalse(worker.dispatch_ready())

    def test_matching_init_and_per_message_receipt_are_mandatory(self):
        worker = retained_session()
        worker.pending = SECOND
        result = {"type": "result", "session_id": FIRST, "user_message_uuid": SECOND,
                  "subtype": "success", "is_error": False, "result": "Verified answer"}
        with self.assertRaisesRegex(session.SessionError, "^REPLY_INVALID$"):
            worker._message(line(result))
        for changes in ({"session_id": SECOND}, {"user_message_uuid": FIRST}, {"user_message_uuids": [FIRST]},
                        {"is_error": True}, {"permission_denials": ["tool"]}):
            with self.subTest(keys=list(changes)), self.assertRaisesRegex(session.SessionError, "^REPLY_INVALID$"):
                session._verify_reply(result | changes, FIRST, SECOND)
        with self.assertRaisesRegex(session.SessionError, "^REPLY_INVALID$"):
            worker._message(line({"type": "system", "subtype": "init",
                                  "cwd": str(WORKSPACE / "other"), "session_id": FIRST}))
        with self.assertRaisesRegex(session.SessionError, "^REPLY_INVALID$"):
            worker._message(line({"type": "assistant", "message": {"content": [{"type": "tool_use"}]}}))

    def test_close_before_send_is_unsent_and_close_during_write_is_ambiguous(self):
        worker = retained_session()
        with self.assertRaises(session.SessionError) as caught:
            worker.ask("This must not be sent", time.monotonic() + 2, lambda: False)
        self.assertFalse(caught.exception.sent)
        self.assertEqual(worker.proc.stdin.frames, [])

        closed = threading.Event()
        worker = retained_session(on_write=closed.set)
        with self.assertRaises(session.SessionError) as caught:
            worker.ask("This can be partially sent", time.monotonic() + 2, lambda: not closed.is_set())
        self.assertTrue(caught.exception.sent)
        self.assertNotEqual(worker.proc.stdin.data, b"")

    def test_shutdown_needs_terminal_receipt_when_guard_launched(self):
        for launched, confirmed, expected in ((False, False, True), (True, False, False), (True, True, True)):
            with self.subTest(launched=launched, confirmed=confirmed):
                worker = retained_session()
                worker.ended.set()
                worker.proc = worker.proc if launched else None
                worker.confirmed = confirmed
                worker.pin = worker.client = None
                worker.registered = True
                worker.run = admission.SCRATCH / "studio-claude-guard-00000000000000000000000000000000"
                worker._owns_run = lambda: False
                worker.owner.end_run = Mock()
                worker.owner.close = Mock()
                self.assertEqual(worker.shutdown(), expected)
                self.assertEqual(worker.owner.end_run.call_count, int(expected))
                worker.owner.close.assert_called_once_with()


class WindowsOwnershipTests(unittest.TestCase):
    def test_only_direct_later_same_session_job_child_is_retained(self):
        processes = object.__new__(session.WindowsProcesses)
        processes._identity = Mock(side_effect=[(4, 100), (4, 150), (4, 100), (4, 150)])
        processes._user_session = Mock(return_value=4)
        processes._direct_client = Mock(side_effect=[92, 92])
        processes.open_process = Mock(return_value=52)
        processes.close = Mock()
        worker = SimpleNamespace(proc=SimpleNamespace(_handle=21, pid=77, poll=lambda: None),
                                 client=None, console=Path("guard.exe"))
        self.assertTrue(processes.ready(worker))
        self.assertTrue(processes.ready(worker))
        self.assertEqual(worker.client, (92, 52, (4, 150)))
        self.assertEqual(processes._direct_client.call_count, 2)
        self.assertEqual(processes._identity.call_args_list[1].args, (52, 92, session._CLI, True))

    def test_changed_ancestry_or_wrong_birth_or_session_cannot_dispatch(self):
        for child, parents in (((5, 150), [92, 92]), ((4, 50), [92, 92]), ((4, 150), [92, 93])):
            with self.subTest(child=child, parents=parents):
                processes = object.__new__(session.WindowsProcesses)
                processes._identity = Mock(side_effect=[(4, 100), child])
                processes._user_session = Mock(return_value=4)
                processes._direct_client = Mock(side_effect=parents)
                processes.open_process = Mock(return_value=52)
                processes.close = Mock()
                worker = SimpleNamespace(proc=SimpleNamespace(_handle=21, pid=77, poll=lambda: None),
                                         client=None, console=Path("guard.exe"))
                with self.assertRaisesRegex(session.SessionError, "^OWNERSHIP$"):
                    processes.ready(worker)
                self.assertIsNone(worker.client)
                processes.close.assert_called_once_with(52)


class _Control:
    def __init__(self, inputs):
        self.inputs = iter(inputs)
        self.error = None
        self.closed = threading.Event()

    def live(self):
        return not self.closed.is_set()

    def take(self):
        item = next(self.inputs, None)
        if item is None or item["op"] == "stop":
            self.closed.set()
            raise session.SessionError("CANCELLED")
        return item


def fake_worker(inputs, contention=None, fault=None):
    control = _Control(inputs)
    retained = retained_session()
    retained.shutdown = Mock(return_value=True)
    retained.owner.contended = Mock(side_effect=contention) if contention is not None else Mock(return_value=False)
    if fault is not None:
        retained.ask = Mock(side_effect=fault)
    scheduler = SimpleNamespace(acquire=Mock(return_value=retained.owner))
    start = Mock(return_value=retained)
    output = []
    worker = session.Worker(admission, control, scheduler, start, output.append)
    return worker, retained, start, output


class WorkerTests(unittest.TestCase):
    def test_two_prepares_keep_one_guard_and_stop_has_no_frame(self):
        worker, retained, start, output = fake_worker(
            [prepare(FIRST), ask(FIRST), prepare(SECOND), ask(SECOND), {"op": "stop"}],
        )
        self.assertEqual(worker.run(), 0)
        self.assertEqual([item["kind"] for item in output], ["ready", "result", "ready", "result"])
        self.assertEqual([output[1]["guardPid"], output[3]["guardPid"]], [456, 456])
        self.assertTrue(output[3]["reused"])
        self.assertEqual(start.call_count, 1)
        retained.shutdown.assert_called_once_with()

    def test_idle_expiry_does_not_apply_to_new_or_waiting_work(self):
        from unittest.mock import patch
        worker, retained, _, _ = fake_worker([])
        worker.session = retained
        retained.turn = 1
        retained.owner.scheduler.capacity.memory = Mock(return_value=True)
        worker.control.take = Mock(return_value=None)
        with patch.object(session.time, "monotonic", side_effect=[500, 559.99, 560]):
            self.assertIsNone(worker._next())
        self.assertEqual(worker.control.take.call_count, 2)
        packet = prepare(SECOND)
        worker.control.take = Mock(return_value=packet)
        with patch.object(session.time, "monotonic", return_value=700):
            self.assertEqual(worker._next(), packet)
        with patch.object(session.time, "monotonic", return_value=780):
            self.assertEqual(worker._next(800), packet)

    def test_idle_worker_yields_after_sustained_pressure_only(self):
        from unittest.mock import patch
        worker, retained, _, _ = fake_worker([])
        worker.session = retained
        retained.turn = 1
        worker.control.take = Mock(return_value=None)
        retained.owner.scheduler.capacity.memory = Mock(side_effect=[False]*4+[True]+[False]*5)
        with patch.object(session.time, "monotonic", side_effect=[0]+list(range(1,11))):
            self.assertIsNone(worker._next())
        self.assertEqual(worker.control.take.call_count, 10)
        retained.owner.scheduler.capacity.memory.assert_called_with(idle=True)

    def test_idle_threshold_does_not_reduce_desktop_admission(self):
        ceiling = 1024*1024
        current = SimpleNamespace(physical=1800*ceiling, commit=1500*ceiling)
        capacity = admission.WindowsCapacity.__new__(admission.WindowsCapacity)
        def fill(ref):
            ref._obj.physical, ref._obj.commit = current.physical, current.commit
            return True
        capacity.kernel = SimpleNamespace(GlobalMemoryStatusEx=fill)
        capacity.setup_idle = Mock(return_value=False)
        self.assertFalse(capacity.memory())
        self.assertTrue(capacity.memory(idle=True))
        current.physical = 1024*ceiling
        self.assertFalse(capacity.memory(idle=True))
        current.physical, current.commit = 4096*ceiling, 512*ceiling
        self.assertFalse(capacity.memory(idle=True))

    def test_waiting_worker_gets_owner_only_after_turn(self):
        worker, retained, start, output = fake_worker(
            [prepare(FIRST), ask(FIRST), prepare(SECOND), ask(SECOND)], contention=[True],
        )
        self.assertEqual(worker.run(), 0)
        self.assertEqual([item["kind"] for item in output], ["ready", "result"])
        self.assertEqual(retained.turn, 1)
        self.assertEqual(start.call_count, 1)
        retained.shutdown.assert_called_once_with()

    def test_ambiguous_delivery_never_restarts_or_sends_a_later_request(self):
        worker, retained, start, output = fake_worker(
            [prepare(FIRST), ask(FIRST), prepare(SECOND), ask(SECOND)], fault=session.SessionError("TIMEOUT", True),
        )
        self.assertEqual(worker.run(), 0)
        self.assertEqual(output[-1], {"kind": "error", "id": FIRST, "code": "TIMEOUT", "sent": True})
        self.assertEqual(retained.ask.call_count, 1)
        self.assertEqual(start.call_count, 1)

    def test_foreign_id_is_rejected_before_ask(self):
        worker, retained, start, output = fake_worker([prepare(FIRST), ask(SECOND)])
        self.assertEqual(worker.run(), 0)
        self.assertEqual(output[-1], {"kind": "error", "id": FIRST, "code": "PROTOCOL", "sent": False})
        self.assertEqual(retained.turn, 0)

    def test_closed_control_in_queue_and_unconfirmed_failed_start(self):
        worker, retained, start, output = fake_worker([prepare(FIRST)])

        def cancel(deadline, live):
            self.assertTrue(live())
            worker.control.closed.set()
            raise admission.QueueError("CANCELLED")

        worker.scheduler.acquire.side_effect = cancel
        self.assertEqual(worker.run(), 0)
        start.assert_not_called()
        self.assertEqual(output, [])

        worker, retained, start, output = fake_worker([prepare(FIRST)])
        start.side_effect = session.SessionError("START_FAILED", clean=False)
        self.assertEqual(worker.run(), 1)
        self.assertEqual(output, [{"kind": "error", "id": FIRST, "code": "START_FAILED", "sent": False}])


class QueueTests(unittest.TestCase):
    def test_verified_holds_and_unconfirmed_receipt(self):
        outcome = {"schema": 2, "ok": False, "shutdown": "Confirmed", "exitCode": 1,
                   "reason": "assistant-capacity"}
        self.assertTrue(admission.terminal_receipt(outcome))
        self.assertFalse(admission.terminal_receipt(outcome | {"shutdown": "Unconfirmed"}))
        self.assertFalse(admission.terminal_receipt(outcome | {"reason": "capacity"}))

    def test_native_admission_thresholds_and_cpu_samples(self):
        self.assertTrue(admission.room_for_request(admission.MIN_PHYSICAL, admission.MIN_COMMIT, False))
        self.assertFalse(admission.room_for_request(admission.MIN_PHYSICAL, admission.MIN_COMMIT, True))
        self.assertTrue(admission.room_for_request(admission.DESKTOP_PHYSICAL, admission.MIN_COMMIT, True))
        self.assertFalse(admission.room_for_request(admission.DESKTOP_PHYSICAL, admission.MIN_COMMIT - 1, True))
        self.assertTrue(admission.cpu_headroom((0, 0), (10, 100)))
        self.assertFalse(admission.cpu_headroom((0, 0), (9, 100)))

    def test_queue_schema_is_not_a_per_project_variable(self):
        state = {"schema": 1, "pending": [[1, "1" * 32]], "active": {"ticket": "2" * 32, "run": None}, "cooldown": 0}
        self.assertTrue(admission.valid_state(state))
        self.assertFalse(admission.valid_state(state | {"project": "another"}))
        self.assertFalse(admission.valid_state(state | {"pending": state["pending"] * 2}))


if __name__ == "__main__":
    unittest.main()
