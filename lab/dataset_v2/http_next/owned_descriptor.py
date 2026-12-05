"""Attach a procfs inode to the existing socket-cookie observation."""

from dataclasses import dataclass
from pathlib import Path
import re
import time

from .capture import SocketObservation, observe_owned_socket
from .lifecycle import Owner


@dataclass(frozen=True)
class OwnedDescriptor:
    observation: SocketObservation
    inode: int

    @property
    def owner(self):
        scope = self.observation
        return Owner(scope.host, scope.boot, scope.namespace, scope.pid, scope.start_ticks, scope.sock_cookie)


def observe(sock, *, side, proc_root=Path("/proc"), clock=time.time_ns):
    """Read the descriptor twice around the existing native socket identity checks."""
    fd = sock.fileno()
    if type(fd) is not int or fd < 0:
        raise ValueError("open descriptor required")
    first = observe_owned_socket(sock, side=side, proc_root=proc_root, clock=clock)
    path = proc_root / str(first.pid) / "fd" / str(fd)
    first_target = path.readlink().as_posix()
    last = observe_owned_socket(sock, side=side, proc_root=proc_root, clock=clock)
    last_target = path.readlink().as_posix()
    stable = (first.host, first.boot, first.namespace, first.pid, first.start_ticks, first.sock_cookie,
              first.client, first.server)
    if stable != (last.host, last.boot, last.namespace, last.pid, last.start_ticks, last.sock_cookie,
                  last.client, last.server) or first_target != last_target or fd != sock.fileno():
        raise ValueError("socket identity changed while observing the descriptor")
    match = re.fullmatch(r"socket:\[([1-9][0-9]*)\]", first_target)
    if match is None:
        raise ValueError("native socket inode unavailable")
    return OwnedDescriptor(first, int(match.group(1)))
