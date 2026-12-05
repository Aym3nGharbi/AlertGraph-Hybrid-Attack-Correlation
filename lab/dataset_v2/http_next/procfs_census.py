"""Read-only descriptor census on an already running Linux application owner."""

from pathlib import Path
import time

from .lifecycle import DescriptorCensus


def read_scope(proc_root, pid):
    root = Path(proc_root)
    owner = root / str(pid)
    stat = (owner / "stat").read_text(encoding="ascii")
    fields = stat[stat.rindex(")") + 2:].split()
    return ((root / "sys/kernel/random/boot_id").read_text(encoding="ascii").strip(),
            (owner / "ns/net").readlink().as_posix(), int(fields[19]))


def count_socket_descriptors(owner_dir, inode):
    canonical = f"socket:[{inode}]"
    entries = []
    for path in owner_dir.iterdir():
        if not path.name.isascii() or not path.name.isdecimal() or len(entries) >= 4096:
            raise ValueError("descriptor census outside its admitted bound")
        entries.append(path)
    return sum(path.readlink().as_posix() == canonical for path in entries)


def census(owner, inode, *, host, sensor, record, proc_root=Path("/proc"), clock=time.time_ns):
    """Certify scoped absence only for a stable accessible process lifetime."""
    if host != owner.host or type(inode) is not int or inode <= 0:
        raise ValueError("mismatched host or invalid socket inode")
    if sensor == "" or record == "":
        raise ValueError("missing independent census identity")
    expected = owner.boot, owner.network_namespace, owner.start_ticks
    fd_dir = Path(proc_root) / str(owner.pid) / "fd"
    before = clock()
    try:
        if read_scope(proc_root, owner.pid) != expected:
            raise ValueError("owner lifetime changed")
        first_count = count_socket_descriptors(fd_dir, inode)
        second_count = count_socket_descriptors(fd_dir, inode)
        if read_scope(proc_root, owner.pid) != expected or first_count != second_count:
            raise ValueError("descriptor census changed during observation")
    except OSError as error:
        raise ValueError("owner or descriptor census unavailable") from error
    after = clock()
    if type(before) is not int or type(after) is not int or not 0 < before <= after:
        raise ValueError("invalid census observation time")
    # The first timestamp conservatively brackets the start of both reads.
    state = "descriptor-present" if first_count else "descriptor-absent"
    return DescriptorCensus(record, sensor, owner, before, state)
