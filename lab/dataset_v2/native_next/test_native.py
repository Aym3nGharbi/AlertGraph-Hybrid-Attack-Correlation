from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lab.dataset_v2.io_utils import load_json, sha256_file, write_new_json

from . import sudo_witnesses as sudo
from . import w2_lifecycle as w2

FIXTURE_ID = "example-windows-qualification-r01"


class FakeWindows:
    clock_id = "guest-monotonic-fixture"

    def __init__(self):
        self.now = 0
        self.live_workers = {}
        self.release_calls = []
        self.stop_calls = []
        self.cleanup_calls = 0
        self.reuse_identity = False
        self.bad_control = False
        self.cleanup_confirmed = True

    def wait_until(self, ms):
        self.now = max(self.now, ms)

    def start(self, operation):
        self.live_workers[operation] = (10 + len(self.live_workers), 100 + self.now)

    def live(self, operation):
        pid, birth = self.live_workers[operation]
        if self.reuse_identity and operation == "worker-1" and self.now >= 1500:
            birth += 1
        return w2.Live(pid, birth, self.now)

    def release(self, operation):
        self.release_calls.append(operation)

    def exit(self, operation, killed):
        pid, birth = self.live_workers.pop(operation)
        self.now += 1
        if self.bad_control and operation == w2.CONTROL:
            birth += 1
        return w2.Exit(pid, birth, self.now, True, True, killed, int(killed))

    def wait_exit(self, operation, deadline_ms):
        return self.exit(operation, False)

    def stop(self, operation, deadline_ms):
        self.stop_calls.append(operation)
        return self.exit(operation, True)

    def cleanup(self):
        self.cleanup_calls += 1
        return dict(workload_paths_absent=self.cleanup_confirmed,
                    sessions_closed=True, verified_owned_paths_only=True,
                    control_file_absent=True)


class WindowsTests(unittest.TestCase):
    accepted = w2.Gates(True, True, True, True, True)

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.out = root / "output"
        self.out.mkdir()
        self.reservation = root / "reservation.json"
        self.seal = root / "reservation-seal.json"
        source = root / "worker.txt"
        source.write_text("synthetic source", encoding="utf-8")
        write_new_json(self.reservation, {
            "id": FIXTURE_ID,
            "immutable_input_sha256": {source.name: sha256_file(source)},
            "timing": {"planned_starts_ms": [0, 250, 500],
                       "minimum_proven_shared_lifetime_ms": 1000,
                       "guest_workload_deadline_ms": 30000},
        })
        write_new_json(self.seal, {"reservation_sha256": sha256_file(self.reservation)})
        self.fixture = FakeWindows()

    def run_qualification(self, gates=None):
        return w2.qualify(self.reservation, self.seal, self.out, self.fixture, gates or self.accepted,
                          expected_id=FIXTURE_ID, workspace=self.out.parent)

    def test_success_uses_live_not_exit_and_does_not_release_control(self):
        result = self.run_qualification()
        spans = result["lifetimes"]
        self.assertEqual(min(x["last_live_observed_ms"] for x in spans.values()) -
                         max(x["live_observed_ms"] for x in spans.values()), 1000)
        self.assertTrue(result["deadline_control"]["killed_by_retained_handle"])
        self.assertEqual(self.fixture.release_calls, list(w2.IDS))
        self.assertEqual(self.fixture.stop_calls, [w2.CONTROL])
        self.assertFalse(result["w2_dispatch_authorized"])
        with self.assertRaises(FileExistsError):
            self.run_qualification()

    def test_gate_blocks_before_any_interaction(self):
        with self.assertRaises(PermissionError):
            self.run_qualification(replace(self.accepted, fresh_clock_audit=False))
        self.assertEqual(list(self.out.iterdir()), [])
        self.assertFalse(self.fixture.live_workers)

    def test_pid_reuse_closes_all_workers_without_releasing(self):
        self.fixture.reuse_identity = True
        with self.assertRaisesRegex(ValueError, "shared lifetime"):
            self.run_qualification()
        self.assertFalse(self.fixture.release_calls)
        self.assertFalse(self.fixture.live_workers)
        self.assertEqual(set(self.fixture.stop_calls), {*w2.IDS, w2.CONTROL})
        self.assertEqual(self.fixture.cleanup_calls, 1)

    def test_wrong_handle_is_never_accepted(self):
        self.fixture.bad_control = True
        with self.assertRaisesRegex(ValueError, "original retained handle"):
            self.run_qualification()
        self.assertFalse((self.out / "control-exit.json").exists())
        self.assertTrue((self.out / "cleanup.json").exists())

    def test_missing_owned_path_cleanup_invalidates_run(self):
        self.fixture.cleanup_confirmed = False
        with self.assertRaisesRegex(ValueError, "cleanup"):
            self.run_qualification()
        self.assertFalse(load_json(self.out / "cleanup.json")["observations"]["workload_paths_absent"])


def stat(pid, parent, comm, birth):
    return f"{pid} ({comm}) S {parent} " + ("0 " * 17) + str(birth)


class SudoTests(unittest.TestCase):
    controller_boot = "700a26ef-dbde-4a9a-a1f9-7e38e6308a84"
    target_boot = "3fb47b20-1e21-4094-980b-f19540ac98fc"

    def setUp(self):
        self.proc = sudo.ProcessProbe(sudo.Probe("procfs", "proc-raw-stream", self.target_boot, 90),
                                     stat(30, 20, "python3", 50), stat(20, 10, "python3", 40),
                                     stat(10, 1, "sshd", 30), (12, 12, 12), (1000, 1000, 1000))
        origin = ("192.0.2.55", 50400)
        target = ("192.0.2.66", 22)
        self.client = sudo.SocketProbe(sudo.Probe("tcp-local", "tcp-client", self.controller_boot, 605),
                                       200, origin, target, "ESTABLISHED")
        self.server = sudo.SocketProbe(sudo.Probe("tcp-server", "tcp-guest", self.target_boot, 92),
                                       10, target, origin, "ESTABLISHED")
        self.params = dict(controller_pid=200, expected_child_pid=30, expected_child_start_ticks=50,
                           controller_boot=self.controller_boot, target_boot=self.target_boot,
                           controller_window_ns=(590, 610), target_window_ns=(80, 100),
                           maximum_age_ns=12, reserved_target=target, worker_stream_id="sealed-worker")

    def bind(self):
        return sudo.bind_before_release(self.proc, self.client, self.server, **self.params)

    def test_binds_distinct_kernel_observers_and_host_specific_clocks(self):
        result = self.bind()
        self.assertTrue(result["pre_release_proof_bound"])
        self.assertFalse(result["training_ready"])

    def test_same_socket_stream_is_not_independent(self):
        self.server = replace(self.server, source=replace(self.server.source, stream_id="tcp-client"))
        with self.assertRaisesRegex(ValueError, "provenance"):
            self.bind()

    def test_reused_pid_and_stale_sample_are_rejected(self):
        self.proc = replace(self.proc, stat_raw=stat(30, 20, "python3", 51))
        with self.assertRaisesRegex(ValueError, "lineage"):
            self.bind()
        self.proc = replace(self.proc, source=replace(self.proc.source, at_ns=82))
        with self.assertRaisesRegex(ValueError, "stale"):
            self.bind()

    def test_target_socket_must_belong_to_the_observed_sshd(self):
        self.server = replace(self.server, pid=11)
        with self.assertRaisesRegex(ValueError, "socket"):
            self.bind()

    def test_audit_session_must_be_consistent_on_whole_lineage(self):
        self.proc = replace(self.proc, audit_sessions=(12, 12, 4294967295))
        with self.assertRaisesRegex(ValueError, "audit identity"):
            self.bind()


if __name__ == "__main__":
    unittest.main(verbosity=2)
