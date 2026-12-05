"""Qualification-only comparison of Linux Audit event-closure evidence."""

from collections import Counter
from dataclasses import dataclass
import hashlib
import re

from ..boot_id import same_boot_id
from ..linux_supervised.evidence import ARCH, argv_from, audit_groups, parse_fields, text
from .capture import MAX_DELTA


@dataclass(frozen=True)
class CaptureWindow:
    data: bytes
    hostname: str
    boot_id: str
    continuous: bool
    loss_delta: int


def _groups(window):
    data = window.data
    if len(data) > MAX_DELTA or (data and not data.endswith(b"\n")):
        raise ValueError("out-of-bounds or unfinished capture")
    lines = data[:-1].split(b"\n") if data else ()
    return audit_groups(
        lines,
        hostname=window.hostname,
        boot_id=window.boot_id,
        continuous=window.continuous,
        lost_delta=window.loss_delta,
    )


def _raw_columns(payload):
    # The auditd ENRICHED format appends interpreted fields after ASCII GS.
    return payload.split(b"\x1d", 1)[0]


def _structural_profile(records):
    types = Counter(kind for kind, _, _ in records)
    if (records[0][0] != b"SYSCALL" or records[-1][0] != b"PROCTITLE"
            or types[b"SYSCALL"] != 1 or types[b"PROCTITLE"] != 1
            or types[b"CWD"] > 1 or len({line for _, _, line in records}) != len(records)):
        return False
    allowed = {b"SYSCALL", b"PROCTITLE", b"PATH", b"CWD", b"EXECVE"}
    if not set(types) <= allowed:
        return False
    try:
        syscall = parse_fields(_raw_columns(records[0][1]), exact=True)
        proctitle = parse_fields(_raw_columns(records[-1][1]), exact=True)
        if (syscall["arch"] != ARCH or syscall["success"] != b"yes"
                or not text(proctitle["proctitle"])):
            return False
        count = syscall["items"]
        if not re.fullmatch(rb"(?:0|[1-9][0-9]{0,2})", count):
            return False
        indexes = [
            int(parse_fields(_raw_columns(payload), exact=True)["item"])
            for kind, payload, _ in records if kind == b"PATH"
        ]
        if sorted(indexes) != list(range(int(count))):
            return False
        if syscall["syscall"] == b"59" and syscall["exit"] == b"0" and types[b"EXECVE"] == 1:
            payload = next(payload for kind, payload, _ in records if kind == b"EXECVE")
            return bool(argv_from(_raw_columns(payload)))
        return (syscall["syscall"] == b"257" and int(syscall["exit"]) >= 0
                and types[b"EXECVE"] == 0 and bool(indexes))
    except (KeyError, ValueError, OverflowError):
        return False


def compare_closure(disk, dispatcher=None):
    """Measure alternatives against externally verified bounded capture windows.

    Disk and dispatcher data remain separate. The dispatcher branch allows
    comparison only if every non-EOE line is identical, with a unique native
    terminal EOE. The disk branch reports structure only. This result is not
    a receipt, supervision decision, or substitute for the sealed reviewer.
    """
    disk_groups = _groups(disk)
    dispatcher_groups = {}
    if dispatcher is not None:
        if disk.hostname != dispatcher.hostname or not same_boot_id(disk.boot_id, dispatcher.boot_id):
            raise ValueError("capture host or boot mismatch")
        dispatcher_groups = _groups(dispatcher)
    result = []
    for key, disk_records in disk_groups.items():
        if not any(kind == b"SYSCALL" for kind, _, _ in disk_records):
            continue
        native = dispatcher_groups.get(key, [])
        native_eoe = (
            bool(native)
            and native[-1][0] == b"EOE"
            and sum(kind == b"EOE" for kind, _, _ in native) == 1
            and native[-1][1] == b""
        )
        exact = (native_eoe and native[:-1] == disk_records
                 and len({line for _, _, line in native}) == len(native))
        result.append({
            "host": key[0],
            "boot_id": key[1],
            "timestamp": key[2],
            "serial": key[3],
            "dispatcher_terminal_eoe": native_eoe,
            "dispatcher_exact_disk_mirror": exact,
            "disk_structure_screen": _structural_profile(disk_records),
        })
    result.sort(key=lambda row: (row["timestamp"], row["serial"]))
    return {
        "disk_sha256": hashlib.sha256(disk.data).hexdigest(),
        "dispatcher_sha256": hashlib.sha256(dispatcher.data).hexdigest() if dispatcher else None,
        "rows": result,
        "qualification_only": True,
        "training_ready": False,
        "execution_authorized": False,
    }
