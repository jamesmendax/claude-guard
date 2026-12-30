"""Offline fixtures for the public dispatcher. Only the test creates a pipe."""

from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, main, mock
import ctypes as c
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import uuid


def load(name):
    path = Path(__file__).resolve().parents[1] / "src" / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


identity = load("guard_identity")
resident = load("desktop_resident")


def manifest(portable=False):
    gui = "ClaudeGuardNative-2.1.36-x64.exe" if portable else "ClaudeGuardNative.exe"
    console = "ClaudeGuardNativeConsole-2.1.36-x64.exe" if portable else "ClaudeGuardNativeConsole.exe"
    return {
        "schema": 1, "version": "2.1.36",
        "desktop": "X:\\Local Guard\\" + gui, "desktopSha256": "1" * 64,
        "console": "X:\\Local Guard\\" + console, "consoleSha256": "2" * 64,
        "python": "X:\\Python\\python.exe", "pythonSha256": "3" * 64,
        "node": "X:\\Node\\node.exe", "nodeSha256": "4" * 64,
        "cli": "", "cliSha256": "", "channel": "ClaudeGuardBridge-" + "a" * 32,
        "excludedProjects": ["X:\\Local Projects\\Restricted"], "codexHome": "X:\\Codex Home",
        "state": "X:\\Bridge State", "bundleSha256": "5" * 64, "portSha256": "7" * 64,
        "helperHashes": {name: "6" * 64 for name in identity.HELPERS},
    }


def parse(value):
    raw = json.dumps(value).encode("utf-8")
    return identity.parse_binding(raw, hashlib.sha256(raw).hexdigest())


def process(image, ticks, handle=1, session=9, job=True):
    return resident.ProcessEvidence(handle, session, ticks, Path(image), job)


class Processes:
    def __init__(self, entries):
        self.entries = entries

    def snapshot(self):
        return {pid: (parent, proof.image.name.lower())
                for pid, (parent, proof) in self.entries.items()}

    def inspect(self, pid, handles):
        return self.entries[pid][1]

    def alive(self, evidence):
        return any(proof == evidence for _, proof in self.entries.values())

    @staticmethod
    def session(pid):
        return 9

    @staticmethod
    def unpackaged(evidence):
        return True

    @staticmethod
    def job_member(evidence):
        return evidence.in_job


class BindingChecks(TestCase):
    def test_accepts_corresponding_installed_and_portable_pairs(self):
        for portable in (False, True):
            value = manifest(portable)
            binding = parse(value)
            self.assertEqual(binding.desktop, Path(value["desktop"]))
            self.assertEqual(binding.console, Path(value["console"]))
            self.assertIsNone(binding.cli)
            self.assertEqual(len(binding.helper_hashes), 9)

    def test_rejects_mismatched_paths_roles_hashes_and_fields(self):
        for changes in (
            {"desktop": "X:\\Local Guard\\ClaudeGuardNative-2.1.36-x64.exe"},
            {"console": "Y:\\Other\\ClaudeGuardNativeConsole.exe"},
            {"desktop": "\\\\server\\share\\ClaudeGuardNative.exe"},
            {"node": "X:\\Node\\..\\node.exe"},
            {"node": "X:\\Node\\node.exe:stream"},
            {"pythonSha256": "A" * 64},
            {"cli": "X:\\Claude\\claude.exe"},
            {"cliSha256": "7" * 64},
            {"channel": "ClaudeGuardBridge-" + "A" * 32},
            {"excludedProjects": ["relative\\folder"]},
            {"helperHashes": {}},
            {"bundleSha256": ""},
            {"portSha256": "not a digest"},
            {"schema": True},
            {"unexpected": None},
        ):
            with self.subTest(changes=changes), self.assertRaises(OSError):
                parse(manifest() | changes)

    def test_requires_exact_bytes_and_no_duplicate_fields(self):
        raw = json.dumps(manifest()).encode("utf-8")
        with self.assertRaises(OSError):
            identity.parse_binding(raw, "0" * 64)
        repeated = raw.replace(b'"schema": 1', b'"schema": 1, "schema": 1')
        with self.assertRaises(OSError):
            identity.parse_binding(repeated, hashlib.sha256(repeated).hexdigest())

    def test_pinned_file_rechecks_identity_and_hash(self):
        source = Path(__file__).resolve()
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        with ExitStack() as stack:
            pinned = identity.PinnedFile(source, stack)
            pinned.verify(digest)
            pinned.check()
            with self.assertRaises(OSError):
                pinned.verify("0" * 64)


class DispatcherChecks(TestCase):
    def test_native_windows_command_line_preserves_quoted_unicode_paths(self):
        node = "X:\\Program Files\\\u00c9quipe Node\\node.exe"
        port = "X:\\Public Bridge\\\u65b0\u52a0\u5761 \U0001f4c1\\BridgePort.mjs"
        role = "native-relay-companion.mjs"
        expected = [node, port, role]
        wire = subprocess.list2cmdline(expected).encode("utf-16-le")

        def kernel_command(handle, information, buffer, capacity, returned):
            self.assertEqual(information, 60)
            record = resident.NativeString.from_buffer(buffer)
            record.length = len(wire)
            record.capacity = len(wire) + 2
            record.buffer = c.addressof(buffer) + c.sizeof(record)
            c.memmove(record.buffer, wire, len(wire))
            c.cast(returned, c.POINTER(resident.D))[0] = c.sizeof(record) + record.capacity
            return 0

        binding = parse(manifest() | {"node": node})
        install = SimpleNamespace(binding=binding, port=SimpleNamespace(path=Path(port)), check_worker=mock.Mock())
        worker = process(node, 30)
        with mock.patch.object(resident, "query_process", side_effect=kernel_command):
            self.assertEqual(resident.command_args(worker), expected)
            resident.verify_worker(worker, role, install)
        install.check_worker.assert_called_once_with(role)
        for command in ("", " node.exe", "node.exe\0other.exe", "node.exe\nother.exe"):
            with self.subTest(command=command), self.assertRaises(OSError):
                resident.windows_argv(command)

    def test_unicode_portable_guard_pair_works_for_both_clients(self):
        gui = "X:\\Local Guard\\\u65b0\u52a0\u5761\\ClaudeGuardNative-2.1.36-x64.exe"
        console = "X:\\Local Guard\\\u65b0\u52a0\u5761\\ClaudeGuardNativeConsole-2.1.36-x64.exe"
        cli = "X:\\Claude Code\\\u00c9quipe\\claude.exe"
        binding = parse(manifest(True) | {"desktop": gui, "console": console,
                                        "cli": cli, "cliSha256": "8" * 64})
        desktop_owner, desktop = process(gui, 100), process("X:\\Windows Apps\\claude.exe", 110, handle=2)
        cli_owner, client = process(console, 120, handle=3), process(cli, 140, handle=4)
        hosts = Processes({5: (2, desktop_owner), 6: (5, desktop), 7: (2, cli_owner), 8: (7, client)})
        self.assertTrue(resident.protected_desktop(lambda: binding, hosts, 9))
        self.assertEqual(resident.protected_cli(lambda: binding, lambda: None, 8, "140", hosts, 9),
                         {"cliPid": 8, "processStart": "140", "guardPid": 7, "guardStart": "120"})

    def test_read_control_probe_observes_kernel_pid_without_data_access(self):
        endpoint = r"\\.\pipe\LOCAL\PublicGuardFixture-" + uuid.uuid4().hex
        # Use the test token's default security descriptor. The sandbox token
        # may be restricted, so this isolates the Windows handle-access check.
        server = resident.create(endpoint, 3 | 0x80000, 8, 1, 4096, 4096, 2000, None)
        self.assertTrue(server and server != resident.BAD, c.get_last_error())
        wait_pipe = resident.api(resident.K, "WaitNamedPipeW", resident.I, c.c_wchar_p, resident.D)
        get_server = resident.api(resident.K, "GetNamedPipeServerProcessId",
                                  resident.I, resident.P, resident.P)
        get_security = resident.api(resident.A, "GetSecurityInfo", resident.D, resident.P,
                                    resident.I, resident.D, resident.P, resident.P, resident.P,
                                    resident.P, resident.P)
        try:
            self.assertTrue(wait_pipe(endpoint, 1500))
            client = identity.create_file(endpoint, 0x20000, 0, None, 3, 0x00110000, None)
            self.assertTrue(client and client != resident.BAD, c.get_last_error())
            try:
                self.assertTrue(resident.connect(server, None) or c.get_last_error() == 535)
                pid = resident.D()
                self.assertTrue(get_server(client, c.byref(pid)))
                self.assertEqual(pid.value, os.getpid())
                owner, descriptor = resident.P(), resident.P()
                self.assertEqual(get_security(client, 6, 1, c.byref(owner), None, None, None,
                                              c.byref(descriptor)), 0)
                try:
                    self.assertTrue(owner.value)
                finally:
                    resident.release(descriptor)
                written = resident.D()
                self.assertFalse(resident.write(client, b"test", 4, c.byref(written), None))
                self.assertEqual(c.get_last_error(), 5)
                available = resident.D()
                self.assertTrue(resident.peek(server, None, 0, None, c.byref(available), None))
                self.assertEqual(available.value, 0)
            finally:
                resident.close(client)
        finally:
            resident.close(server)

    def test_all_worker_roles_require_the_exact_direct_port(self):
        binding = parse(manifest())
        port = Path("X:\\Local Bridge\\BridgePort.mjs")
        install = SimpleNamespace(binding=binding, port=SimpleNamespace(path=port), check_worker=mock.Mock())
        node = process(binding.node, 30)
        for role, _ in resident.ROUTES:
            args = [str(binding.node), str(port), role]
            with mock.patch.object(resident, "command_args", return_value=args):
                resident.verify_worker(node, role, install)
            for bad in ([args[0], "mcp-supervisor.mjs", role], args + ["--extra"], [args[0], args[1], "other.mjs"]):
                with mock.patch.object(resident, "command_args", return_value=bad), self.assertRaises(OSError):
                    resident.verify_worker(node, role, install)

    def test_worker_wire_version_and_role_owner_are_fixed(self):
        row = {"op": "join", "revision": resident.REVISION, "version": resident.VERSION,
               "role": "native-relay-companion.mjs", "owner": "codex", "pid": 100}
        self.assertEqual(resident.join_role(row, 100), resident.RELAY)
        for wrong in ({"pid": 200}, {"owner": "claude"}, {"version": "2.1.36"}):
            with self.assertRaises(OSError):
                resident.join_role(row | wrong, 100)

    def test_managed_parent_must_be_the_live_bound_gui(self):
        binding = parse(manifest(True))
        guard, own = process(binding.desktop, 100), process(binding.python, 110, handle=2)
        hosts = Processes({5: (2, guard), 6: (5, own)})
        with ExitStack() as stack:
            self.assertEqual(resident.verify_parent(hosts, stack, lambda: binding, 6, 5), (guard, own, binding))
        hosts.entries[5] = 2, process("X:\\Wrong\\ClaudeGuardNative-2.1.36-x64.exe", 100)
        with ExitStack() as stack, self.assertRaises(OSError):
            resident.verify_parent(hosts, stack, lambda: binding, 6, 5)

    def test_cli_disabled_does_not_deny_protected_desktop(self):
        binding = parse(manifest(True))
        guard = process(binding.desktop, 100)
        client = process("X:\\Claude\\claude.exe", 110, handle=2)
        hosts = Processes({5: (2, guard), 6: (5, client)})
        self.assertTrue(resident.protected_desktop(lambda: binding, hosts, 9))
        check = mock.Mock()
        with self.assertRaises(OSError):
            resident.protected_cli(lambda: binding, check, 6, "110", hosts, 9)
        check.assert_not_called()

    def test_cli_requires_bound_console_and_process_creation(self):
        binding = parse(manifest(True) | {"cli": "X:\\Claude\\claude.exe", "cliSha256": "8" * 64})
        guard, client = process(binding.console, 100), process(binding.cli, 110, handle=2)
        hosts = Processes({5: (2, guard), 6: (5, client)})
        check = mock.Mock()
        self.assertEqual(resident.protected_cli(lambda: binding, check, 6, "110", hosts, 9),
                         {"cliPid": 6, "processStart": "110", "guardPid": 5, "guardStart": "100"})
        check.assert_called_once_with()
        with self.assertRaises(OSError):
            resident.protected_cli(lambda: binding, check, 6, "109", hosts, 9)

    def test_gate_flags_role_and_identity_are_exact(self):
        binding = parse(manifest())
        script = Path("X:\\Public Bridge\\\u00c9quipe\\src\\BridgeHost.py")
        install = SimpleNamespace(binding=binding, helpers={"BridgeHost.py": SimpleNamespace(path=script)},
                                  check_gate=mock.Mock())
        for owner in resident.GATE_ROLES:
            args = [str(binding.python), "-I", "-B", "-S", "-X", "utf8", str(script), owner]
            gate = process(binding.python, 40)
            wire = subprocess.list2cmdline(args)
            self.assertEqual(resident.windows_argv(wire), args)
            with mock.patch.object(resident, "command_args", return_value=args):
                resident.verify_gate(gate, owner, install)
                with self.assertRaises(OSError):
                    resident.verify_gate(process(binding.node, 40), owner, install)
            for changed in (args[1:], args[:-1] + ["claude"], args + ["--extra"],
                            args[:6] + [str(script.with_name("other.py")), owner]):
                with mock.patch.object(resident, "command_args", return_value=changed), self.assertRaises(OSError):
                    resident.verify_gate(gate, owner, install)
        self.assertEqual(install.check_gate.call_count, 3)

    def test_original_token_and_per_install_receiver(self):
        identity.check_user(-1)
        binding = parse(manifest())
        key = hashlib.sha256(str(binding.codex_home / "antigravity-bridge").lower().encode()).hexdigest()[:24]
        self.assertEqual(resident.receiver_pipe(binding), r"\\.\pipe\LOCAL\codex-bridge-antigravity-" + key)
        self.assertNotEqual(resident.receiver_pipe(binding),
                            resident.receiver_pipe(parse(manifest() | {"codexHome": "Y:\\Another"})))

    def test_gate_and_worker_must_have_matching_roles_and_parent(self):
        binding = parse(manifest())
        guard, own = process(binding.desktop, 100), process(binding.python, 110, 2)
        gate, worker = process(binding.python, 120, 3), process(binding.node, 130, 4)
        processes = Processes({10: (2, guard), 20: (10, own), 30: (3, gate), 40: (30, worker)})
        dispatcher = resident.Resident(processes, guard, own, SimpleNamespace(), binding)
        parent = resident.Port(("gate", "receiver"), gate, None)
        dispatcher.ports[30] = parent
        self.assertIs(dispatcher.validate_gate_parent(40, worker, resident.NATIVE), parent)
        with self.assertRaises(OSError):
            dispatcher.validate_gate_parent(40, worker, resident.RELAY)
        with self.assertRaises(OSError):
            dispatcher.admit(30, parent)
        parent.done = True
        with self.assertRaises(OSError):
            dispatcher.validate_gate_parent(40, worker, resident.NATIVE)

    def test_lease_rejects_changed_binding_or_host_pin_before_process_checks(self):
        binding = parse(manifest())
        guard, own = process(binding.desktop, 100), process(binding.python, 110, 2)
        dispatcher = resident.Resident(Processes({}), guard, own,
            SimpleNamespace(expected="b" * 64, root=Path("X:\\Bridge\\Runtime"), binding=binding), binding)
        row = dict(op="gate", revision=resident.REVISION, version=resident.VERSION, pid=400,
                   host="6" * 64, binding="b" * 64, owner="codex")
        for changed in ({"host": "0" * 64}, {"binding": "c" * 64}, {"owner": "claude"}, {"pid": True}):
            with mock.patch.object(resident, "enabled", return_value=True), self.assertRaises(OSError):
                dispatcher.join(None, row | changed, 400)
        with mock.patch.object(resident, "enabled", return_value=False), self.assertRaises(OSError):
            dispatcher.join(None, row, 400)

    def test_two_real_private_enrollments_reuse_one_host_pid(self):
        # The fixture itself owns both local pipe ends. No installed process
        # or production path participates in either enrollment.
        host = load("BridgeHost")
        binding = parse(manifest() | {"channel": "ClaudeGuardBridge-" + uuid.uuid4().hex})
        original = os.getpid()
        app_id = original + 100000
        sid = resident.session(original)
        guard = process(binding.desktop, 50, 1, sid)
        own = process(binding.python, 60, 2, sid)
        app = process("X:\\Application\\Codex.exe", 70, 3, sid)
        gate = process(binding.python, 80, 4, sid)
        processes = Processes({1: (0, guard), 2: (1, own), app_id: (3, app), original: (app_id, gate)})
        script = Path("X:\\Bridge\\Runtime\\src\\BridgeHost.py")
        install = SimpleNamespace(binding=binding, expected="e" * 64, root=script.parent.parent,
                                  helpers={"BridgeHost.py": SimpleNamespace(path=script)},
                                  check_gate=mock.Mock(), check_user=mock.Mock(), check_guard=lambda: binding)
        owner = resident.Resident(processes, guard, own, install, binding)
        argv = [str(binding.python), "-I", "-B", "-S", "-X", "utf8", str(script), "codex"]
        host.BINDING = binding
        with mock.patch.multiple(resident, enabled=lambda root: True, command_args=lambda gate: argv,
                                 process_id=lambda handle: app_id, process_state=lambda process: None,
                                 measured_memory=lambda handle: (1024, 900)):
            for _ in range(2):
                server = resident.create(owner.pipe, 3 | 0x80000, 8, 1, 4096, 4096, 2000, None)
                self.assertTrue(server and server != resident.BAD, c.get_last_error())
                try:
                    pipe, pid = host.private_pipe()
                    with pipe:
                        self.assertEqual(pid, original)
                        pipe.valid = lambda: True
                        self.assertTrue(resident.connect(server, None) or c.get_last_error() == 535)
                        self.assertEqual(resident.peer_pid(server, sid), original)
                        host.write(pipe, host.frame(dict(op="gate", revision=host.PROTOCOL, owner="codex",
                            version=host.VERSION, host="6" * 64, binding=install.expected, pid=original)))
                        request = resident.packet(server, 2)
                        thread = host.background(owner.join, server, request, original)
                        self.assertEqual(host.packet(pipe), dict(ready=True, pid=pid, lead=True,
                                                                revision=host.PROTOCOL, version=host.VERSION))
                        row, final = owner.report()
                        self.assertFalse(final)
                        self.assertEqual(row.split()[:5], ["BRIDGE4", "on", "1", "2", "0"])
                        host.write(pipe, host.frame({"op": "detached"}))
                        thread.join(3)
                        self.assertFalse(thread.is_alive())
                        owner.report()
                        self.assertFalse(owner.ports or owner.receiver or owner.leader or owner.uncertain)
                finally:
                    resident.close(server)
        self.assertEqual(install.check_gate.call_count, 2)

    def test_detach_cannot_release_an_active_worker_or_its_parent(self):
        binding = parse(manifest())
        guard, own = process(binding.desktop, 50), process(binding.python, 60, 2)
        gate, worker = process(binding.python, 70, 3), process(binding.node, 80, 4)
        processes = Processes({1: (0, guard), 2: (1, own), 3: (2, gate), 4: (3, worker)})
        owner = resident.Resident(processes, guard, own, SimpleNamespace(), binding)
        parent = resident.Port(("gate", "receiver"), gate, ExitStack())
        child = resident.Port(resident.NATIVE, worker, ExitStack())
        child.parent, child.done = parent, True
        parent.done = parent.detached = True
        owner.ports.update({3: parent, 4: child})
        owner.stop()
        with mock.patch.object(resident, "measured_memory", return_value=(1000, 800)):
            with mock.patch.object(resident, "process_state", return_value=None):
                self.assertFalse(owner.report()[1])
                self.assertEqual(len(owner.ports), 2)
            with mock.patch.object(resident, "process_state", side_effect=lambda p: 0 if p == worker else None):
                self.assertTrue(owner.report()[1])
                self.assertFalse(owner.ports)

    def test_windows_input_signature_and_invalid_packets(self):
        marker = b"\xef\xbb\xbf"
        for pieces, rejected in [
            ([marker + b"stop\n"], False),
            ([b"\xef", b"\xbb", b"\xbfsto", b"p\r\n"], False),
            ([marker + marker + b"stop\n"], True),
            ([b"a" + marker + b"stop\n"], True),
            ([marker, b"stop\nagain\n"], True),
            ([marker, b"sto", b""], True),
            ([b"\xff\xfe", b"stop\n"], True),
        ]:
            pending = iter(pieces)
            control = resident.StopSignal(lambda count: next(pending))
            control.listen()
            self.assertTrue(control.requested)
            self.assertEqual(control.uncertain, rejected)

    def test_stop_during_preflight_prevents_pipe_creation(self):
        binding = parse(manifest())
        guard, own = process(binding.desktop, 100), process(binding.python, 110, handle=2)
        hosts = Processes({5: (2, guard), 6: (5, own)})
        install = SimpleNamespace(check_guard=lambda: binding)
        for packets, code, state in (([b"\xef\xbb\xbf", b"st", b"op\n"], 0, "off"),
                                     ([b"st", b"op\n"], 0, "off"), ([b""], 0, "off"),
                                     ([b"bad\n"], 2, "attention"), ([b"st", b""], 2, "attention")):
            queued = iter(packets)
            controls = resident.StopSignal(lambda count: next(queued))
            controls.listen()
            owner = resident.Resident(hosts, guard, own, install, binding)
            controls.attach(owner)
            messages = io.StringIO()
            with redirect_stdout(messages), mock.patch.object(resident, "measured_memory", return_value=(4096, 2048)), \
                    mock.patch.object(resident, "make_pipe", side_effect=AssertionError("Unexpected pipe")):
                self.assertEqual(owner.run(), code)
            reason = "ok" if code == 0 else "unconfirmed"
            self.assertEqual(messages.getvalue(), f"BRIDGE4 {state} 0 0 0 0 0 0 0 {reason} 0 0 0 60 0 0\n")


if __name__ == "__main__":
    main()
