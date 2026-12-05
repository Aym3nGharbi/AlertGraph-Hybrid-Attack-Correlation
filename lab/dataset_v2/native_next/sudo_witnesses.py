"""Offline prospective SSH lineage and independent pre-release proof binding."""

from dataclasses import dataclass
from hashlib import sha256
from ipaddress import ip_address

from lab.dataset_v2.boot_id import canonical_boot_id
from lab.dataset_v2.sudo_target_probe import parse_stat


@dataclass(frozen=True)
class Probe:
    observer_id: str
    stream_id: str
    boot_id: str
    at_ns: int


@dataclass(frozen=True)
class ProcessProbe:
    source: Probe
    stat_raw: str
    parent_stat_raw: str
    sshd_stat_raw: str
    # Read individually for child, parent and SSH daemon from the procfs files.
    audit_sessions: tuple[int, int, int]
    login_uids: tuple[int, int, int]


@dataclass(frozen=True)
class SocketProbe:
    source: Probe
    pid: int
    local: tuple[str, int]
    peer: tuple[str, int]
    state: str


def endpoint(value):
    ip, port = value
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid socket port")
    return ip_address(ip), port


def same_fresh_session(actual, expected, floor, release, maximum_age_ns):
    if (not actual.observer_id or not actual.stream_id or
            any(type(value) is not int or value < 0 for value in (floor, release, actual.at_ns)) or
            canonical_boot_id(actual.boot_id) != canonical_boot_id(expected) or
            not floor <= actual.at_ns < release or release - actual.at_ns > maximum_age_ns):
        raise ValueError("stale observer record or unexpected boot identity")


def bind_before_release(proc: ProcessProbe, client: SocketProbe, server: SocketProbe, *,
                        controller_pid, expected_child_pid, expected_child_start_ticks,
                        controller_boot, target_boot, controller_window_ns, target_window_ns,
                        maximum_age_ns, reserved_target, worker_stream_id):
    # Monotonic readings are compared only within the host on which they were recorded.
    if type(maximum_age_ns) is not int or maximum_age_ns <= 0:
        raise ValueError("unbounded observer freshness")
    all_probes = [proc.source, client.source, server.source]
    if (not worker_stream_id or len({p.observer_id for p in all_probes}) != len(all_probes) or
            len({p.stream_id for p in all_probes} | {worker_stream_id}) != len(all_probes) + 1):
        raise ValueError("worker and independent observer provenance overlap")
    same_fresh_session(client.source, controller_boot, *controller_window_ns, maximum_age_ns)
    for observed in (proc.source, server.source):
        same_fresh_session(observed, target_boot, *target_window_ns, maximum_age_ns)
    child = parse_stat(proc.stat_raw)
    parent = parse_stat(proc.parent_stat_raw)
    sshd = parse_stat(proc.sshd_stat_raw)
    if ((child["pid"], child["start_ticks"]) != (expected_child_pid, expected_child_start_ticks) or
            child["ppid"] != parent["pid"] or parent["ppid"] != sshd["pid"] or sshd["comm"] != "sshd" or
            len({child["pid"], parent["pid"], sshd["pid"]}) != 3 or
            not sshd["start_ticks"] <= parent["start_ticks"] <= child["start_ticks"]):
        raise ValueError("independent procfs lineage does not identify the original worker")
    if any(len(values) != 3 or len(set(values)) != 1 or
           any(type(value) is not int or not 0 <= value < 4294967295 for value in values)
           for values in (proc.audit_sessions, proc.login_uids)):
        raise ValueError("missing or inconsistent native audit identity")
    if (client.pid != controller_pid or server.pid != sshd["pid"] or
            client.state != "ESTABLISHED" or server.state != "ESTABLISHED" or
            endpoint(client.local) != endpoint(server.peer) or
            endpoint(client.peer) != endpoint(server.local) or
            endpoint(client.peer) != endpoint(reserved_target)):
        raise ValueError("both kernel socket witnesses must identify the reserved SSH connection")
    return {"pre_release_proof_bound": True, "pid": child["pid"], "start_ticks": child["start_ticks"],
            "sshd_pid": sshd["pid"], "observer_streams": sorted(p.stream_id for p in all_probes),
            "lineage_sha256": [sha256(raw.encode()).hexdigest() for raw in
                               (proc.stat_raw, proc.parent_stat_raw, proc.sshd_stat_raw)],
            "training_ready": False}
