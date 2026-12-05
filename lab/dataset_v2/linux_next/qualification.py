"""Review the raw audit serialization needed by the sealed Linux campaign."""
from collections import Counter, defaultdict
from pathlib import Path

from ..linux_supervised.evidence import HEADER, MAX_LINES
from .capture import MAX_DELTA


def inspect_serialization(path: Path) -> dict:
    if path.stat().st_size > MAX_DELTA:
        raise ValueError("capture outside qualified byte bound")
    groups = defaultdict(list)
    counts = Counter()
    with path.open("rb") as source:
        for index, line in enumerate(source, 1):
            if index > MAX_LINES or len(line) > 16385:
                raise ValueError("raw audit record limit exceeded")
            item = HEADER.fullmatch(line.removesuffix(b"\n"))
            if item is None or not line.endswith(b"\n"):
                counts["malformed_or_unterminated"] += 1
                continue
            node, kind, stamp, serial, body = item.groups()
            if b"\x1d" in body:
                counts["enriched_records"] += 1
            counts["records"] += 1
            groups[node, stamp, serial].append(kind)

    syscall_groups = [kinds for kinds in groups.values() if b"SYSCALL" in kinds]
    complete = [
        kinds for kinds in syscall_groups
        if kinds.count(b"SYSCALL") == 1 and kinds.count(b"EOE") == 1 and kinds[-1] == b"EOE"
    ]
    return {
        "records": counts["records"],
        "malformed_or_unterminated": counts["malformed_or_unterminated"],
        "enriched_records": counts["enriched_records"],
        "syscall_series": len(syscall_groups),
        "syscall_series_with_terminal_eoe": len(complete),
        "execve_series_with_terminal_eoe": sum(b"EXECVE" in kinds for kinds in complete),
        "path_series_with_terminal_eoe": sum(b"PATH" in kinds for kinds in complete),
        "supervised_pairs_exported": 0,
    }
