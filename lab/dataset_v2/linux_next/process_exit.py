"""Bounded read-only exit observer for an independently identified Linux worker."""

import os
import select
import socket
import time

from ..boot_id import canonical_boot_id
from ..linux_supervised.observe import process_pair


def _identity(event):
    keys = ("pid", "ppid", "start_ticks", "login_uid", "audit_session")
    values = tuple(event[k] for k in keys)
    if (any(type(value) is not int for value in values)
            or min(values[:3]) <= 0 or any(not 0 <= value < 4294967295 for value in values[3:])):
        raise ValueError("invalid witnessed process identity")
    return event["hostname"], canonical_boot_id(event["boot_id"]), values


def observe_exit(expected, timeout_ms):
    """Observe exit through the same retained pidfd, without launching or signaling."""
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= 30_000:
        raise ValueError("timeout outside qualification bound")
    if not hasattr(os, "pidfd_open") or not hasattr(select, "poll"):
        raise RuntimeError("pidfd or poll unavailable")
    identity = _identity(expected)
    if identity[0] != socket.gethostname():
        raise ValueError("wrong host for witnessed process")
    pid, ppid, _, _, _ = identity[2]
    before = process_pair(pid, ppid)["child"]
    if _identity(before) != identity or before["state"] in {"Z", "X", "x"}:
        raise ValueError("witnessed process identity changed or has exited")
    descriptor = os.pidfd_open(pid, 0)
    try:
        after = process_pair(pid, ppid)["child"]
        if _identity(after) != identity or after["state"] in {"Z", "X", "x"}:
            raise ValueError("witnessed process identity changed or has exited")
        watcher = select.poll()
        watcher.register(descriptor, select.POLLIN)
        start = time.monotonic_ns()
        events = watcher.poll(timeout_ms)
        end = time.monotonic_ns()
        if events:
            if len(events) != 1 or events[0][0] != descriptor:
                raise ValueError("unexpected readiness descriptor")
            flags = events[0][1]
            if (flags & ~(select.POLLIN | select.POLLHUP)) or not (flags & select.POLLIN):
                raise ValueError("uncertain process exit readiness")
        return {
            "host": identity[0],
            "boot_id": identity[1],
            "pid": pid,
            "start_ticks": identity[2][2],
            "watch_scope": "witnessed-process",
            "wait_started_monotonic_ns": start,
            "wait_finished_monotonic_ns": end,
            "exit_confirmed": bool(events),
        }
    finally:
        os.close(descriptor)
