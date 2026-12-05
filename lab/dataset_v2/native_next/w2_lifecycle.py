"""Bounded W2 qualification coordinator with an injected observer interface.

The module has no CLI or transport. This is a candidate for a separate seal.
"""

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol

from lab.dataset_v2.io_utils import load_json, sha256_file, write_new_json

IDS = ("worker-1", "worker-2", "worker-3")
CONTROL = "deadline-control"


@dataclass(frozen=True)
class Gates:
    authenticated_activation_receipt: bool
    native_harness_sealed: bool
    separate_manager_cursors: bool
    fresh_clock_audit: bool
    exact_run_authorized: bool


@dataclass(frozen=True)
class Live:
    pid: int
    creation_filetime: int
    ms: int


@dataclass(frozen=True)
class Exit:
    pid: int
    creation_filetime: int
    ms: int
    retained_handle: bool
    exit_confirmed: bool
    killed: bool
    exit_code: int


class Observer(Protocol):
    clock_id: str

    def wait_until(self, ms: int) -> None: ...
    def start(self, operation: str) -> None: ...
    def live(self, operation: str) -> Live: ...
    def release(self, operation: str) -> None: ...
    def wait_exit(self, operation: str, deadline_ms: int) -> Exit: ...
    def stop(self, operation: str, deadline_ms: int) -> Exit: ...
    def cleanup(self) -> dict: ...


def identity(sample: Live | Exit) -> tuple[int, int]:
    value = sample.pid, sample.creation_filetime
    if any(type(part) is not int or part <= 0 for part in value):
        raise ValueError("empty or invalid process identity")
    return value


def prove_exit(before: Live, after: Exit, deadline: int, *, killed: bool) -> None:
    if (identity(after) != identity(before) or
            after.exit_confirmed is not True or after.retained_handle is not True or
            after.killed is not killed or type(after.ms) is not int or
            not before.ms < after.ms <= deadline or
            (not killed and (type(after.exit_code) is not int or after.exit_code != 0))):
        raise ValueError("termination not proved on the original retained handle")


def qualify(reservation: Path, seal: Path, output: Path, observer: Observer, gates: Gates,
            *, expected_id: str, workspace: Path | None = None) -> dict:
    if not all(value is True for value in vars(gates).values()):
        raise PermissionError("W2 qualification gates not accepted")
    spec = load_json(reservation)
    if (load_json(seal)["reservation_sha256"] != sha256_file(reservation) or
            not expected_id or spec["id"] != expected_id):
        raise ValueError("unexpected Windows qualification reservation")
    base = (workspace if workspace is not None else Path.cwd()).resolve()
    for relative, digest in spec["immutable_input_sha256"].items():
        source = (base / relative).resolve()
        if not source.is_relative_to(base) or sha256_file(source) != digest:
            raise ValueError("qualification source differs from its sealed digest")
    if not observer.clock_id:
        raise ValueError("missing independent guest clock identity")
    timing = spec["timing"]
    starts = timing["planned_starts_ms"]
    shared = timing["minimum_proven_shared_lifetime_ms"]
    bound = timing["guest_workload_deadline_ms"]
    control_deadline = bound - 2_000
    write_new_json(output / "dispatch-claim.json", {
        "qualification_id": spec["id"], "reservation_sha256": sha256_file(reservation),
        "clock_id": observer.clock_id, "automatic_retry": False,
    })
    initial = {}
    open_workers = set()
    final = {}
    failures = {}
    result = {}

    def start(operation, earliest):
        observer.wait_until(earliest)
        open_workers.add(operation)
        observer.start(operation)
        item = observer.live(operation)
        if identity(item) in {identity(prior) for prior in initial.values()} or not earliest <= item.ms < bound:
            raise ValueError("worker identity or start time invalid")
        initial[operation] = item
        write_new_json(output / f"{operation}-live.json", asdict(item))

    try:
        for operation, earliest in zip(IDS, starts, strict=True):
            start(operation, earliest)
        start(CONTROL, starts[-1])
        latest = max(initial[op].ms for op in IDS)
        observer.wait_until(latest + shared)
        for operation in IDS:
            item = observer.live(operation)
            if identity(item) != identity(initial[operation]) or not latest + shared <= item.ms < control_deadline:
                raise ValueError("shared lifetime not established for original worker")
            final[operation] = item
        for operation in IDS:
            observer.release(operation)
        for operation in IDS:
            item = observer.wait_exit(operation, control_deadline)
            prove_exit(final[operation], item, control_deadline, killed=False)
            open_workers.remove(operation)
            result[operation] = dict(pid=item.pid, creation_filetime=item.creation_filetime,
                                     clock_id=observer.clock_id, live_observed_ms=initial[operation].ms,
                                     last_live_observed_ms=final[operation].ms,
                                     exit_observed_ms=item.ms, exit_confirmed=item.exit_confirmed,
                                     handle_retained_until_exit=item.retained_handle)
            write_new_json(output / f"{operation}-exit.json", result[operation])
        observer.wait_until(control_deadline)
        last = observer.live(CONTROL)
        if identity(last) != identity(initial[CONTROL]) or not control_deadline <= last.ms < bound:
            raise ValueError("deadline control not observed alive at the deadline")
        item = observer.stop(CONTROL, bound)
        prove_exit(last, item, bound, killed=True)
        open_workers.remove(CONTROL)
        write_new_json(output / "control-exit.json", asdict(item))
    finally:
        for operation in sorted(open_workers):
            try:
                observation = observer.stop(operation, bound)
                prove_exit(initial[operation], observation, bound, killed=observation.killed)
            except Exception as error:
                failures[operation] = type(error).__name__
        try:
            cleanup = observer.cleanup()
        except Exception as error:
            cleanup = {}
            failures["cleanup"] = type(error).__name__
        write_new_json(output / "cleanup.json", {"observations": cleanup, "uncertain": failures})

    verified = all(cleanup.get(key) is True for key in
                   ("workload_paths_absent", "sessions_closed", "verified_owned_paths_only"))
    if failures or not verified or cleanup.get("control_file_absent") is not True:
        raise ValueError("qualification cleanup or no-write control unproved")
    evidence = {"lifetimes": result, "cleanup": cleanup,
                "deadline_control": {"operation_id": CONTROL, "clock_id": observer.clock_id, "pid": item.pid,
                                     "creation_filetime": item.creation_filetime, "deadline_ms": control_deadline,
                                     "exit_observed_ms": item.ms, "live_at_deadline": True, "exit_confirmed": True,
                                     "killed_by_retained_handle": True, "created_file": False},
                "w2_dispatch_authorized": False, "training_ready": False}
    write_new_json(output / "lifecycle-result.json", evidence)
    return evidence
