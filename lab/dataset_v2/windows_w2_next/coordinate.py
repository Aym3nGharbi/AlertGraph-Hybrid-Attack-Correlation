"""Coordinate a W2 scheduler and a bounded native adapter with fail-closed admission.

The module has no executable entry point. Binding an actual adapter is a separate
operational revision and is subject to the sealed campaign's launch conditions.
"""
from dataclasses import dataclass
from typing import Protocol

from .scheduler import Receipt, Scheduler, Window


@dataclass(frozen=True)
class Gates:
    profile_verified: bool
    current_e11_coverage: bool
    native_adapter_qualified: bool
    archive_and_alert_streams: bool
    audit_fresh: bool
    exact_run_authorized: bool


class Adapter(Protocol):
    def launch(self, phase: Window) -> None: ...
    def finished(self) -> list[Receipt]: ...
    def stop(self, operation: str) -> bool: ...


def coordinate(windows, adapter, *, gates, clock_ms, pause, checkpoint):
    if not all(value is True for value in vars(gates).values()):
        raise PermissionError('W2 preflight or authorization not accepted')
    state = Scheduler(windows)
    bound = max(w.end_ms for w in state.windows.values())
    open_workers = set()
    cleanups = {}
    cutoff = clock_ms()
    try:
        while True:
            receipts = adapter.finished()
            now = clock_ms() - cutoff
            for receipt in receipts:
                if receipt.ended_ms > now:
                    raise ValueError('receipt ends in the future')
                state.finish(receipt)
                open_workers.remove(receipt.operation)
                checkpoint('receipt', receipt)
            starts, stops = state.advance(now)
            for operation in stops:
                cleanups[operation] = adapter.stop(operation)
                checkpoint('stop', (operation, cleanups[operation]))
                if cleanups[operation] is not True:
                    raise RuntimeError('Native worker termination not confirmed')
                open_workers.remove(operation)
            for window in starts:
                checkpoint('dispatch', window)  # Persist dispatch before touching the target.
                open_workers.add(window.operation)
                adapter.launch(window)
            if now >= bound or len(state.finished)==len(state.windows):
                break
            pause()
    finally:
        for operation in sorted(open_workers):
            try:
                cleanups[operation] = adapter.stop(operation)
            except Exception:
                cleanups[operation] = False
            checkpoint('final-stop', (operation,cleanups[operation]))
    return dict(**state.summary(),cleanup=cleanups)
