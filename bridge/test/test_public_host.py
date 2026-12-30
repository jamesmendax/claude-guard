"""Offline tests of the candidate host. No app, model or production pipe."""
import importlib.util
import sys
import subprocess
from types import SimpleNamespace
import json
import os
import queue
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch


FILE = Path(__file__).resolve().parents[1] / "src" / "BridgeHost.py"
spec = importlib.util.spec_from_file_location("case_host", FILE)
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
HASH = host.digest(FILE)
read_catalog = host.selection
FIRST = "2.7.5+local.13"
SECOND = "2.7.5+local.14"
AG = "antigravity-outbound-bridge"


def catalog(version):
    return {name: {"tools": [{"name": name}],
                   "init": {"serverInfo": {"name": name, "version": version}}}
            for roles in host.ROLES.values() for name in roles}


def wait(check, timeout=6):
    limit = time.monotonic() + timeout
    while not check():
        if time.monotonic() > limit:
            raise AssertionError("Timed out waiting for isolated fixture")
        time.sleep(.01)


class Pipe(host.ControlPipe):
    def __init__(self, live, version, owner, lead):
        super().__init__(None)
        self.live = live
        self.version = version
        self.owner = owner
        self.lead = lead
        self.incoming = queue.Queue()
        self.sent = []

    def send(self, value):
        self.incoming.put(host.frame(value) if value else b"")

    def read(self, count):
        if not self.buffer:
            self.buffer.extend(self.incoming.get(timeout=9))
        data = self.buffer[:count]
        del self.buffer[:count]
        return data

    def write(self, data):
        packet = host.parse(bytes(data))
        self.sent.append(packet)
        if packet["op"] == "gate":
            assert packet == dict(op="gate", revision=host.PROTOCOL, pid=os.getpid(),
                                  version=self.version, owner=self.owner, host=HASH, binding="a" * 64)
            self.send(dict(ready=True, revision=host.PROTOCOL, version=self.live.ack or self.version,
                           lead=self.lead, pid=100))
        return len(data)

    def stop_reading(self):
        self.listening = False
        self.send(None)

    def __exit__(self, *args):
        self.stop_reading()
        self.pins.close()


class Child:
    def __init__(self, case, role):
        self.role = role
        self.returncode = None
        self.exit_code = 0
        self.case = case
        self.release = threading.Event()
        self.release.set()
        self.calls = []
        if role != host.SIDECAR:
            r, w = os.pipe()
            self.stdout = os.fdopen(r, "rb", buffering=0)
            self.writer = os.fdopen(w, "wb", buffering=0)
            self.stdin = self

    def poll(self):
        return self.returncode

    def wait(self):
        assert self.release.wait(8)
        self.returncode = self.exit_code
        return self.returncode

    def crash(self):
        self.exit_code = 17
        self.close()

    def close(self):
        self.writer.close()

    def flush(self):
        pass

    def write(self, raw):
        if bytes(raw).startswith(host.CONTROL):
            control = host.parse(bytes(raw)[1:])
            assert control["op"] == "restore" and self.case.failure == "restore"
            self.crash()
            return len(raw)
        msg = host.parse(bytes(raw))
        entry = catalog(self.case.version)[self.role]
        if msg["method"] == "initialize":
            result = dict(entry["init"], protocolVersion=msg["params"]["protocolVersion"])
            if self.case.failure == "handshake":
                result["serverInfo"]["version"] = "unexpected"
        elif msg["method"] == "tools/list":
            result = {"tools": entry["tools"]}
        elif msg["method"] == "tools/call":
            self.calls.append(msg["params"]["arguments"])
            if self.case.failure == "call":
                self.crash()
                return len(raw)
            if self.calls[-1].get("hold"):
                return len(raw)
            result = {"fixture": True}
        else:
            assert msg["method"] == "notifications/initialized"
            return len(raw)
        host.write(self.writer, host.frame(dict(jsonrpc="2.0", id=msg["id"], result=result)))
        return len(raw)


class Cases(unittest.TestCase):
    def setUp(self):
        self.version = FIRST
        self.mode = self.parent = self.trusted = True
        self.offline = self.lead = False
        self.ack = None
        self.failure = None
        self.pipes, self.children = [], []
        self.out = queue.Queue()
        self.thread = None
        r, w = os.pipe()
        self.reader = os.fdopen(r, "rb", buffering=0)
        self.writer = os.fdopen(w, "wb", buffering=0)
        self.stub = patch.multiple(host, BINDING_PIN="a" * 64, enabled=lambda: self.mode,
                                   selection=lambda: (self.version, FILE.parent, catalog(self.version)),
                                   private_pipe=self.connect, authenticate=self.authenticate)
        self.stub.start()

    def tearDown(self):
        self.mode = False
        self.writer.close()
        for child in self.children:
            child.release.set()
            if child.role == host.SIDECAR:
                child.returncode = 0
        if self.thread:
            self.thread.join(5)
        self.reader.close()
        self.stub.stop()
        if self.thread:
            self.assertFalse(self.thread.is_alive())
            self.assertIs(self.finished, True)

    def authenticate(self, pipe, pid, source):
        host.require(self.trusted and pid == 100 and source == FILE.parent)
        pipe.alive = lambda: True

    def connect(self):
        if self.offline:
            raise OSError()
        pipe = Pipe(self, self.version, self.gate.owner, self.lead)
        self.pipes.append(pipe)
        return pipe, 100

    def launch(self, owner, role, restore, source):
        assert source == FILE.parent and self.mode and self.trusted
        assert all(c.poll() is not None or c.role != role for c in self.children)
        child = Child(self, role)
        child.restoring = restore
        self.children.append(child)
        return child

    def start(self, owner="antigravity"):
        self.gate = host.Gate(owner, catalog(FIRST), self.launch, self.out.put, version=FIRST)
        self.finished = None

        def run():
            self.finished = self.gate.run(self.reader, HASH, lambda: self.parent)

        self.thread = host.background(run)

    def send(self, method, token=None, **params):
        msg = dict(jsonrpc="2.0", method=method, params=params)
        if token is not None:
            msg["id"] = token
        host.write(self.writer, host.frame(msg))

    def initialize(self):
        self.send("initialize", 1, protocolVersion="2025-06-18", capabilities={}, clientInfo={})
        self.assertEqual(self.out.get(timeout=3)["result"]["serverInfo"]["version"], FIRST)
        self.send("notifications/initialized")

    def call(self, token):
        self.send("tools/call", token, name=AG, arguments={"key": token})
        response = self.out.get(timeout=4)
        self.assertEqual(response["id"], token)
        return response

    def test_missing_guard_then_new_dispatcher_same_stdio(self):
        self.offline = True
        self.start()
        self.initialize()
        self.assertEqual(self.call(2)["error"]["data"], {"sent": False, "deliveryState": "not_sent"})
        self.assertFalse(self.children)
        self.offline = False
        wait(self.gate.available)
        self.assertTrue(self.call(3)["result"]["fixture"])
        prior = self.gate.pipe
        self.offline = True
        prior.send({"op": "stop"})
        wait(lambda: len(prior.sent) == 2)
        self.assertEqual(prior.sent[-1], {"op": "detached"})
        self.assertEqual(self.children[0].returncode, 0)
        self.assertEqual(self.call(4)["error"]["data"]["deliveryState"], "not_sent")
        self.offline = False
        wait(self.gate.available)
        self.assertEqual(self.gate.version, FIRST)
        self.gate.events.put((prior, "lost"))
        self.assertTrue(self.call(5)["result"]["fixture"])
        self.assertEqual([child.calls for child in self.children], [[{"key": 3}], [{"key": 5}]])
        self.writer.close()
        wait(lambda: self.finished)
        self.assertEqual(self.pipes[-1].sent[-1], {"op": "drained"})

    def test_loss_does_not_replay_or_overlap(self):
        self.start()
        self.initialize()
        self.send("tools/call", 6, name=AG, arguments={"hold": True})
        wait(lambda: self.children and self.children[0].calls)
        old = self.children[0]
        old.release.clear()
        self.pipes[0].send(None)
        wait(lambda: old.writer.closed)
        self.assertEqual(self.call(10)["error"]["data"]["deliveryState"], "not_sent")
        time.sleep(.35)
        self.assertEqual(len(self.pipes), 1)
        old.release.set()
        self.assertEqual(self.out.get(timeout=4)["error"]["data"], {"deliveryState": "unknown"})
        wait(self.gate.available)
        self.assertEqual(len(self.children), 1)
        self.assertTrue(self.call(7)["result"]["fixture"])
        self.assertEqual(self.children[1].calls, [{"key": 7}])

    def test_crash_keeps_same_gate_and_only_new_call_starts_worker(self):
        self.start()
        self.initialize()
        prior = self.gate.pipe
        self.send("tools/call", 11, name=AG, arguments={"hold": True})
        wait(lambda: self.children and self.children[0].calls)
        old = self.children[0]
        old.release.clear()
        old.crash()
        wait(lambda: self.gate.ports[AG].eof)
        self.assertEqual(self.call(12)["error"]["data"]["deliveryState"], "not_sent")
        old.release.set()
        reply = self.out.get(timeout=3)
        self.assertEqual(reply["id"], 11)
        self.assertEqual(reply["error"]["data"], {"deliveryState": "unknown"})
        self.assertFalse(self.gate.pending)
        self.assertNotIn(AG, self.gate.ports)
        self.send("ping", 13)
        self.assertEqual(self.out.get(timeout=3)["id"], 13)
        self.assertEqual(len(self.children), 1)
        self.assertTrue(self.call(14)["result"]["fixture"])
        self.assertIs(prior, self.gate.pipe)
        self.assertEqual([c.calls for c in self.children], [[{"hold": True}], [{"key": 14}]])
        self.assertFalse(self.children[1].restoring)

    def test_repeated_worker_faults_need_new_demand_and_honor_off(self):
        self.start()
        self.initialize()
        self.failure = "call"
        for token in range(2, 5):
            self.assertEqual(self.call(token)["error"]["data"], {"deliveryState": "unknown"})
            self.assertEqual(len(self.children), token - 1)
        time.sleep(1.15)
        self.assertEqual([c.calls for c in self.children], [[{"key": n}] for n in range(2, 5)])
        self.assertFalse(self.gate.ports or self.gate.pending)
        self.mode = False
        wait(lambda: self.finished, 1.5)
        self.assertEqual(len(self.children), 3)
        self.assertEqual(self.pipes[0].sent[-1], {"op": "drained"})

    def test_failed_restore_discards_snapshot_and_rechecks_worker_identity(self):
        self.start()
        self.initialize()
        self.gate.frozen[AG] = {"schema": 1}
        self.failure = "restore"
        self.assertEqual(self.call(15)["error"]["data"]["deliveryState"], "not_sent")
        self.assertTrue(self.children[0].restoring)
        self.assertNotIn(AG, self.gate.frozen)
        self.failure = "handshake"
        self.assertEqual(self.call(16)["error"]["data"]["deliveryState"], "not_sent")
        self.assertFalse(self.children[1].restoring)
        self.failure = None
        self.assertTrue(self.call(17)["result"]["fixture"])
        self.assertEqual([c.calls for c in self.children], [[], [], [{"key": 17}]])

    def test_manual_off_stops_live_and_pending_retry(self):
        self.start()
        self.initialize()
        self.mode = False
        self.pipes[0].send({"op": "stop"})
        wait(lambda: self.finished)
        self.assertEqual(self.pipes[0].sent[-1], {"op": "drained"})
        self.assertFalse(self.children)

    def test_pending_retry_honors_off(self):
        self.trusted = False
        self.start()
        self.initialize()
        wait(lambda: len(self.pipes) >= 2)
        self.gate.retry = time.monotonic() + 4
        begin = time.monotonic()
        self.mode = False
        wait(lambda: self.finished)
        self.assertLess(time.monotonic() - begin, 1.5)
        self.assertFalse(any(pipe.sent for pipe in self.pipes))
        self.assertFalse(self.children)

    def test_app_eof_while_offline(self):
        self.offline = True
        self.start()
        self.initialize()
        self.writer.close()
        wait(lambda: self.finished, 1.5)
        self.assertFalse(self.pipes or self.children)

    def test_old_buffer_cannot_cross_rejoin(self):
        self.start()
        self.initialize()
        old = self.gate.pipe
        old.send({"op": "stop"})
        wait(lambda: self.gate.available() and self.gate.pipe is not old)
        raw = host.frame(dict(jsonrpc="2.0", method="tools/call", id=9,
                              params=dict(name=AG, arguments={})))
        self.gate.events.put((("host", old), raw))
        response = self.out.get(timeout=2)
        self.assertEqual(response["error"]["data"]["deliveryState"], "not_sent")
        self.assertFalse(self.children)

    def test_off_at_entry_does_not_probe_or_start_receiver(self):
        self.mode = False
        self.start("receiver")
        wait(lambda: self.finished, 1.5)
        self.assertFalse(self.pipes or self.children)

    def test_receiver_requires_matching_ack_and_original_parent(self):
        self.ack = SECOND
        self.start("receiver")
        wait(lambda: self.pipes and self.pipes[0].sent)
        self.assertFalse(self.children)
        self.ack = None
        wait(lambda: len(self.children) == 1)
        self.assertEqual(self.children[0].role, host.SIDECAR)
        self.children[0].returncode = 0
        wait(lambda: len(self.children) == 2)
        self.offline = True
        self.pipes[-1].send({"op": "stop"})
        time.sleep(.3)
        self.assertEqual(len(self.pipes[-1].sent), 1)
        self.children[1].returncode = 0
        wait(lambda: self.pipes[-1].sent[-1]["op"] == "detached")
        self.offline = False
        wait(lambda: len(self.children) == 3)
        self.parent = False
        self.children[2].returncode = 0
        wait(lambda: self.finished)
        self.assertEqual(len(self.children), 3)

    def test_leadership_is_new_for_every_lease(self):
        self.start("codex")
        self.initialize()
        old = self.gate.pipe
        old.send({"op": "lead"})
        wait(lambda: len(self.children) == 1)
        self.assertEqual(self.children[0].role, host.RELAY)
        old.send({"op": "stop"})
        wait(lambda: self.gate.available() and self.gate.pipe is not old)
        self.gate.events.put((old, "lead"))
        self.send("ping", 3)
        self.assertEqual(self.out.get(timeout=4)["id"], 3)
        self.assertEqual(len(self.children), 1)
        self.gate.pipe.send({"op": "lead"})
        wait(lambda: len(self.children) == 2)
        self.assertEqual(self.children[0].returncode, 0)

    def test_process_handle_lifetime(self):
        with closing(host.Process(os.getpid())) as own:
            self.assertTrue(own())
            self.assertEqual(own.parent_pid(), os.getppid())
            self.assertEqual(own.image, Path(sys.executable))


    def test_public_catalog_matches_each_registered_host(self):
        with patch.object(host, "BINDING", object()), patch.object(host, "digest", return_value="a" * 64):
            version, source, book = read_catalog()
            self.assertEqual(version, FIRST)
            self.assertEqual(source, FILE.parent)
            self.assertEqual(set(book), {role for roles in host.ROLES.values() for role in roles})
            for owner in host.ROLES:
                gate = host.Gate(owner, book, self.launch, self.out.put, version=version)
                self.assertEqual(set(gate.names.values()), set(host.ROLES[owner]))
            with patch.object(host, "CATALOG_PIN", "0" * 64), self.assertRaises(ValueError):
                read_catalog()

    def test_gate_identity_module_and_local_process_token(self):
        verifier = host.load_module()
        self.assertEqual(verifier.GUARD_VERSION, "2.1.36")
        self.assertIn("BridgeHost.py", verifier.HELPERS)
        with closing(host.Process(os.getpid())) as own:
            verifier.check_user(own.handle)
        with patch.object(host, "IDENTITY_PIN", "0" * 64), self.assertRaises(ValueError):
            host.load_module()

    def test_native_discovery_only_accepts_exact_bound_codex_gate(self):
        path = FILE.with_name("native_discovery.py")
        source = importlib.util.spec_from_file_location("case_discovery", path)
        discovery = importlib.util.module_from_spec(source)
        source.loader.exec_module(discovery)
        python = Path(sys.executable)
        args = [str(python), "-I", "-B", "-S", "-X", "utf8", str(FILE), "codex"]
        self.assertTrue(discovery.gate_command(args, python, 8, python))
        for wrong in (args[:-1] + ["receiver"], args[:6] + [str(path), "codex"], args + ["--extra"]):
            with self.assertRaises(OSError):
                discovery.gate_command(wrong, python, len(wrong), python)

    def test_quoted_dispatcher_command_is_checked_as_windows_arguments(self):
        args = ["X:\\Python Space\\python.exe", "-I", "-B", "-S", "-X", "utf8",
                "X:\\Public Bridge\\\u00c9quipe\\src\\desktop_resident.py", "--managed"]
        raw = subprocess.list2cmdline(args).encode("utf-16-le")

        def query(kind, buffer):
            self.assertEqual(kind, 60)
            address = host.ct.addressof(buffer)
            host.ct.c_ushort.from_buffer(buffer, 0).value = len(raw)
            host.ct.c_ushort.from_buffer(buffer, 2).value = len(raw) + 2
            host.ct.c_void_p.from_buffer(buffer, 8).value = address + 16
            host.ct.memmove(address + 16, raw, len(raw))
            return 16 + len(raw) + 2

        self.assertEqual(host.Process.arguments(SimpleNamespace(query=query)), args)

    def test_app_binding_is_passed_to_every_worker_and_receiver_has_no_stdio(self):
        binding = SimpleNamespace(node=Path("X:\\Node Space\\node.exe"),
                                  state=Path("X:\\Public Bridge\\State"),
                                  codex_home=Path("X:\\Codex Home"))
        owner_roles = [("receiver", host.SIDECAR), ("antigravity", AG),
                       ("codex", "antigravity-bridge"), ("codex", "claude-bridge"),
                       ("codex", host.RELAY)]
        with patch.object(host, "BINDING", binding), patch.object(host, "digest", return_value="a" * 64), \
                patch.object(host, "direct", side_effect=lambda path: path), \
                patch.dict(os.environ, {"NODE_OPTIONS": "untrusted", "CODEX_APP_TOOLS_PIPE_PATH": "untrusted"},
                           clear=True), patch.object(subprocess, "Popen") as start:
            for owner, role in owner_roles:
                host.launch(owner, role, False, FILE.parent)
                args, kwargs = start.call_args
                env = kwargs["env"]
                self.assertEqual(env[host.EXPECTED_BINDING], "a" * 64)
                self.assertEqual(env["CODEX_HOME"], str(binding.codex_home))
                self.assertNotIn("NODE_OPTIONS", env)
                self.assertEqual(args[0], [str(binding.node), str(FILE.parent.parent / "BridgePort.mjs"),
                                           role + ".mjs"])
                if owner == "receiver":
                    self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
                    self.assertNotIn("GUARD_COLD_ROLE", env)
                    self.assertNotIn("GUARD_GATE_RESTORE", env)
                else:
                    self.assertEqual(kwargs["stdin"], subprocess.PIPE)
                    self.assertEqual(env["GUARD_COLD_ROLE"], role)
                    self.assertEqual(env["GUARD_GATE_RESTORE"], "0")
                if owner == "codex":
                    self.assertNotIn("CODEX_APP_TOOLS_PIPE_PATH", env)
            host.launch("antigravity", AG, True, FILE.parent)
            env = start.call_args.kwargs["env"]
            self.assertEqual(env["GUARD_COLD_ROLE"], AG)
            self.assertEqual(env["GUARD_GATE_RESTORE"], "1")
            with self.assertRaises(ValueError):
                host.launch("receiver", host.SIDECAR, True, FILE.parent)
            with patch.object(host, "digest", return_value="b" * 64), self.assertRaises(ValueError):
                host.launch("receiver", host.SIDECAR, False, FILE.parent)
            self.assertEqual(start.call_count, len(owner_roles) + 1)


if __name__ == "__main__":
    unittest.main()
