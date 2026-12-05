"""Review offline terminal TCP evidence and independent owner cleanup observations."""

from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class Owner:
    host: str
    boot: str
    network_namespace: str
    pid: int
    start_ticks: int
    socket_cookie: int

    def __post_init__(self):
        if any(not isinstance(value, str) or not value.strip() for value in
               (self.host, self.boot, self.network_namespace)):
            raise ValueError("missing owner scope")
        if any(type(value) is not int or value <= 0 for value in
               (self.pid, self.start_ticks, self.socket_cookie)):
            raise ValueError("invalid owner identity")

    @property
    def socket_identity(self):
        return self.host, self.boot, self.network_namespace, self.socket_cookie


@dataclass(frozen=True)
class Lifetime:
    record: str
    owner: Owner
    first_request_ns: int
    last_response_ns: int


@dataclass(frozen=True)
class Transition:
    record: str
    sensor: str
    host: str
    boot: str
    network_namespace: str
    socket_cookie: int
    observed_ns: int
    state: str

    def matches(self, owner):
        return (self.host, self.boot, self.network_namespace, self.socket_cookie) == owner.socket_identity


@dataclass(frozen=True)
class DescriptorCensus:
    record: str
    sensor: str
    owner: Owner
    observed_ns: int
    state: str


@dataclass(frozen=True)
class ChannelWindow:
    sensor: str
    start_ns: int
    end_ns: int
    lost: int
    continuous: bool

    def covers(self, start, end):
        return (type(self.lost) is int and self.lost == 0 and self.continuous is True
                and 0 < self.start_ns <= start <= end <= self.end_ns)


def review(lifetimes, transitions, censuses, *, terminal_window, census_window, application_sensor):
    """Confirm endpoint terminal state and descriptor cleanup as separate observations."""
    sensors = {terminal_window.sensor, census_window.sensor, application_sensor}
    if len(sensors) != 3 or any(not isinstance(value, str) or not value.strip() for value in sensors):
        raise ValueError("three separate producer identities required")
    lifetimes, transitions, censuses = tuple(lifetimes), tuple(transitions), tuple(censuses)
    if len({row.owner.socket_identity for row in lifetimes}) != len(lifetimes):
        raise ValueError("ambiguous application socket ownership")
    seen = Counter(row.record for row in (*lifetimes, *transitions, *censuses))
    if any(not isinstance(key, str) or not key.strip() or count != 1 for key, count in seen.items()):
        raise ValueError("invalid or reused proof record")
    if any(row.sensor != terminal_window.sensor or type(row.observed_ns) is not int
           or row.observed_ns <= 0 for row in transitions):
        raise ValueError("invalid terminal transition source")
    if any(row.sensor != census_window.sensor or type(row.observed_ns) is not int
           or row.observed_ns <= 0 for row in censuses):
        raise ValueError("invalid descriptor census source")

    results = []
    for life in lifetimes:
        if any(type(value) is not int for value in (life.first_request_ns, life.last_response_ns)) or (
                not 0 < life.first_request_ns <= life.last_response_ns):
            raise ValueError("invalid HTTP interval")
        terminal = [row for row in transitions if row.matches(life.owner)
                    and row.state == "TCP_CLOSE" and row.observed_ns >= life.last_response_ns]
        measured = (len(terminal) == 1 and
                    terminal_window.covers(life.first_request_ns, terminal[0].observed_ns))
        descriptor = [row for row in censuses if measured and row.owner == life.owner
                      and row.observed_ns >= terminal[0].observed_ns]
        cleaned = (len(descriptor) == 1 and descriptor[0].state in {"descriptor-absent", "owner-exited"}
                   and census_window.covers(terminal[0].observed_ns, descriptor[0].observed_ns))
        results.append({
            "record": life.record,
            "terminal_record": terminal[0].record if measured else None,
            "cleanup_record": descriptor[0].record if cleaned else None,
            "status": "verified-endpoint-cleanup" if cleaned else "unmeasured",
        })
    return results
