"""Linux read-only independent observations for a future supervised capture."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import socket
import stat
import time

from ..sudo_target_probe import read_identity

MAX_FILE_BYTES = 4096


def process_pair(child_pid, parent_pid, *, proc_root="/proc"):
    """Pin lineage using procfs and re-read both endpoints to detect PID recycling."""
    child = read_identity(child_pid, proc_root)
    parent = read_identity(parent_pid, proc_root)
    child_after = read_identity(child_pid, proc_root)
    parent_after = read_identity(parent_pid, proc_root)
    keys = ("pid", "ppid", "start_ticks", "boot_id", "login_uid", "audit_session")
    if any(left[k] != right[k] for left, right in ((child, child_after), (parent, parent_after)) for k in keys):
        raise ValueError("unstable procfs identity")
    if child["ppid"] != parent["pid"] or any(child[k] != parent[k] for k in ("boot_id", "login_uid", "audit_session")):
        raise ValueError("parent or audit identity mismatch")
    if any(not 0 <= child[k] < 4294967295 for k in ("login_uid", "audit_session")):
        raise ValueError("audit identity unavailable")
    observed = time.time_ns()
    hostname = socket.gethostname()
    return {role: {**item,"hostname":hostname,"observed_epoch_ns":observed}
            for role, item in (("child", child), ("parent", parent))}


def read_witness(directory, leaf):
    """Read a small regular file under a fixed no-symlink directory."""
    root = Path(directory)
    if (not root.is_absolute() or root.resolve(strict=True) != root or
            not leaf or leaf in (".", "..") or "/" in leaf or "\\" in leaf):
        raise ValueError("noncanonical witness path")
    dflags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root_fd = os.open(root, dflags)
    try:
        if Path(f"/proc/self/fd/{root_fd}").resolve(strict=True) != root:
            raise ValueError("directory changed")
        descriptor = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root_fd)
        try:
            first = os.fstat(descriptor)
            if not stat.S_ISREG(first.st_mode) or first.st_nlink != 1 or not 0 < first.st_size <= MAX_FILE_BYTES:
                raise ValueError("witness type, links or size outside plan")
            blob = bytearray()
            while len(blob) <= MAX_FILE_BYTES:
                block = os.read(descriptor, MAX_FILE_BYTES + 1 - len(blob))
                if not block:
                    break
                blob.extend(block)
            last = os.fstat(descriptor)
            anchored = os.stat(leaf, dir_fd=root_fd, follow_symlinks=False)
            fields = ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_nlink")
            if len(blob) != first.st_size or any(getattr(first,k) != getattr(last,k) or getattr(first,k) != getattr(anchored,k) for k in fields):
                raise ValueError("witness changed during readback")
            return {"path":str(root/leaf),"inode":first.st_ino,
                    "device":f"{os.major(first.st_dev):x}:{os.minor(first.st_dev):x}",
                    "sha256":hashlib.sha256(blob).hexdigest(),"length":len(blob),"link_count":first.st_nlink}
        finally:
            os.close(descriptor)
    finally:
        os.close(root_fd)
