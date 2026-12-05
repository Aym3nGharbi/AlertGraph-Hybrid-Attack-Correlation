"""Passive HTTP/1.1 observation hooks for an existing lab application."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
import json
import os
import platform
import socket
import sys
import time


@dataclass(frozen=True)
class SocketObservation:
    host: str
    boot: str
    namespace: str
    pid: int
    start_ticks: int
    sock_cookie: int
    client: tuple[str, int]
    server: tuple[str, int]
    observed_from_ns: int


def observe_owned_socket(sock, *, side, proc_root=Path("/proc"), clock=time.time_ns):
    """Observe an open connected socket in the process that owns the descriptor."""
    if sys.platform != "linux" or platform.machine().lower() not in {"x86_64", "amd64", "aarch64"}:
        raise OSError("Linux native socket profile unavailable")
    if side not in {"client", "server"} or sock.family not in {socket.AF_INET, socket.AF_INET6}:
        raise ValueError("direct IP client/server socket required")
    if (sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM or
            sock.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_PROTOCOL", 38)) != socket.IPPROTO_TCP):
        raise ValueError("direct TCP socket required")
    pid = os.getpid()
    start = clock()
    home = proc_root / str(pid)
    stat = (home / "stat").read_text(encoding="ascii")
    fields = stat[stat.rindex(")") + 2:].split()
    identity = int(fields[19])
    if not identity or not (boot := (proc_root / "sys/kernel/random/boot_id").read_text().strip()):
        raise ValueError("missing process birth scope")
    namespace = os.readlink(home / "ns/net")
    # SO_COOKIE from Linux uapi asm-generic/socket.h (supported architectures above).
    cookie = int.from_bytes(sock.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_COOKIE", 57), 8), sys.byteorder)
    if not cookie:
        raise ValueError("missing native socket cookie")
    local, peer = sock.getsockname(), sock.getpeername()
    if (len(local) > 2 and local[3]) or (len(peer) > 2 and peer[3]):
        raise ValueError("scoped IPv6 endpoints require an explicit mapping")
    client, server = (local[:2], peer[:2]) if side == "client" else (peer[:2], local[:2])
    return SocketObservation(platform.node(), boot, namespace, pid, identity, cookie, client, server, start)


class ExchangeCapture:
    """One connection. Record sequential requests, then seal after the observed close."""

    def __init__(self, sensor, scope, *, clock=time.time_ns):
        if not isinstance(sensor, str) or not sensor.strip():
            raise ValueError("sensor required")
        self.sensor = sensor
        self.scope = scope
        self.clock = clock
        self.exchanges = []
        self.closed = False

    def recorded(self, *, method, target, status, response_body, request_ns, response_ns):
        if self.closed or len(self.exchanges) >= 128:
            raise ValueError("sealed or full capture")
        if (method not in {"GET", "HEAD"} or not target.startswith("/") or
            any(c.isspace() for c in target) or type(status) is not int or not 200 <= status <= 599 or
            type(response_body) is not bytes or len(response_body) > 1_048_576):
            raise ValueError("outside HTTP/1.1 profile")
        previous = self.exchanges[-1]["response_ns"] if self.exchanges else self.scope.observed_from_ns
        if not previous <= request_ns <= response_ns <= self.clock():
            raise ValueError("overlap, invalid order or observation after clock")
        ordinal = len(self.exchanges) + 1
        self.exchanges.append(dict(sensor=self.sensor, record=f"{self.scope.sock_cookie}:{ordinal}", ordinal=ordinal,
                                   method=method, target=target, status=status, response_size=len(response_body),
                                   response_sha256=sha256(response_body).hexdigest(),
                                   request_ns=request_ns, response_ns=response_ns))

    def finish(self, file):
        if self.closed or not self.exchanges:
            raise ValueError("capture is empty or already sealed")
        when = self.clock()
        if when < self.exchanges[-1]["response_ns"]:
            raise ValueError("close before recorded response")
        evidence = asdict(self.scope)
        evidence["opened_ns"] = evidence.pop("observed_from_ns")
        evidence["closed_ns"] = when
        def endpoint(v):
            return dict(ip=v[0], port=v[1])
        evidence["client"] = endpoint(evidence["client"])
        evidence["server"] = endpoint(evidence["server"])
        payload = b"".join(
            (json.dumps(dict(event, socket=evidence), sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
            for event in self.exchanges
        )
        with Path(file).open("xb") as stream:
            stream.write(payload)
        self.closed = True
        return sha256(payload).hexdigest()
