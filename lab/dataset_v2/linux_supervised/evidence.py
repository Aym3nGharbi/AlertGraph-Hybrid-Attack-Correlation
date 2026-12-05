"""Strict offline auditd/receipt adjudication for a bounded Linux development plan."""
from __future__ import annotations

from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import PurePosixPath
import re

from ..boot_id import canonical_boot_id

HEADER = re.compile(rb"(?:node=([A-Za-z0-9_.-]+) )?type=([A-Z0-9_]+) msg=audit\((\d{1,12}\.\d{1,6}):([1-9]\d*)\): (.*)")
FIELD = re.compile(rb'([A-Za-z][A-Za-z_0-9]*)=("(?:[^"\\])*"|[^\s"=]+)')
ARCH = b"c000003e"
MAX_LINES = 100_000
UID_UNSET = 4294967295


def parse_fields(payload, *, exact=False):
    result = {}
    offset = 0
    for item in FIELD.finditer(payload):
        if exact and payload[offset:item.start()].strip():
            raise ValueError("unparsed audit token")
        offset = item.end()
        key = item.group(1).decode("ascii")
        if key in result:
            raise ValueError("duplicate audit field")
        result[key] = item.group(2)
    if exact and payload[offset:].strip():
        raise ValueError("unparsed audit token")
    return result


def text(raw):
    if raw.startswith(b'"') and raw.endswith(b'"'):
        return raw[1:-1].decode("utf-8")
    if re.fullmatch(rb"[0-9a-fA-F]+", raw) and len(raw) % 2 == 0:
        return bytes.fromhex(raw.decode("ascii")).decode("utf-8")
    raise ValueError("audit string encoding unavailable")


def audit_groups(lines, *, hostname, boot_id, continuous, lost_delta):
    """Split original bytes by exact audit identity. Capture metadata comes from the collector."""
    if continuous is not True or lost_delta != 0 or type(lost_delta) is not int:
        raise ValueError("audit continuity or loss unknown")
    boot = canonical_boot_id(boot_id)
    group = defaultdict(list)
    for index, line in enumerate(lines, 1):
        if index > MAX_LINES:
            raise ValueError("audit evidence exceeds preregistered bound")
        item = HEADER.fullmatch(line)
        if item is None or len(line) > 16384:
            raise ValueError("unsupported raw audit record")
        node, kind, stamp, serial, payload = item.groups()
        if node is not None and node.decode("ascii") != hostname:
            raise ValueError("unexpected host in native log")
        key = hostname, boot, stamp.decode("ascii"), int(serial)
        group[key].append((kind, payload, line))
    return group


def identities(receipt, event_epoch, syscall):
    before = receipt["before"]
    after = receipt["after"]
    parent_before = receipt["parent_before"]
    parent_after = receipt["parent_after"]
    connection = receipt["controller_socket"]
    target_socket = receipt["target_socket"]
    hostname = receipt["hostname"]
    boot = canonical_boot_id(receipt["boot_id"])
    if any(canonical_boot_id(w["boot_id"]) != boot or w["hostname"] != hostname
           for w in (before, after, parent_before, parent_after)):
        return False
    if any(not isinstance(before[k], int) or type(before[k]) is bool
           for k in ("pid", "ppid", "start_ticks", "login_uid", "audit_session")):
        return False
    scope = ("pid", "ppid", "start_ticks", "login_uid", "audit_session")
    if any(before[k] != after[k] or parent_before[k] != parent_after[k] for k in scope):
        return False
    if (before["ppid"] != parent_before["pid"] or before["start_ticks"] <= 0 or
            parent_before["start_ticks"] <= 0 or before["pid"] <= 0 or
            before["pid"] == before["ppid"] or before["start_ticks"] < parent_before["start_ticks"]):
        return False
    for key in ("login_uid", "audit_session"):
        nak = before[key]
        if not 0 <= nak < UID_UNSET or parent_before[key] != nak:
            return False
    if (int(syscall["pid"]), int(syscall["ppid"]), int(syscall["auid"]), int(syscall["ses"])) != (
            before["pid"], before["ppid"], before["login_uid"], before["audit_session"]):
        return False
    fields = ("source_ip", "source_port", "target_ip", "target_port")
    if any(not connection[k] or connection[k] != target_socket[k] for k in fields):
        return False
    event_ns = int(Decimal(event_epoch) * 10**9)
    return max(before["observed_epoch_ns"], parent_before["observed_epoch_ns"]) <= event_ns <= min(
        after["observed_epoch_ns"], parent_after["observed_epoch_ns"])


def argv_from(payload):
    if re.search(rb"(?<!\S)a\d+(?:\[\d+\]|_len)=", payload):
        raise ValueError("fragmented arguments outside adapter")
    data = parse_fields(payload, exact=True)
    count = int(data.pop("argc"))
    if not 1 <= count <= 32 or set(data) != {f"a{i}" for i in range(count)}:
        raise ValueError("incomplete arguments")
    return [text(data[f"a{i}"]) for i in range(count)]


def canonical_device(raw):
    match = re.fullmatch(r"([0-9A-Fa-f]+):([0-9A-Fa-f]+)", raw)
    if match is None:
        raise ValueError("invalid audit device")
    return tuple(map(lambda x: int(x, 16), match.groups()))


def match_receipt(key, rows, receipt):
    """Test exact native keys against a separately captured activity receipt."""
    if key[:2] != (receipt["hostname"], canonical_boot_id(receipt["boot_id"])):
        return False
    if len({line for _, _, line in rows}) != len(rows) or rows[-1][0] != b"EOE":
        return False
    by_kind = defaultdict(list)
    for kind, body, _ in rows:
        by_kind[kind].append(body)
    if len(by_kind[b"EOE"]) != 1 or len(by_kind[b"SYSCALL"]) != 1:
        return False
    syscall = parse_fields(by_kind[b"SYSCALL"][0])
    if syscall["arch"] != ARCH or syscall["success"] != b"yes" or not identities(receipt, key[2], syscall):
        return False
    if text(syscall["exe"]) != receipt["executable"]:
        return False
    if receipt["kind"] == "exec":
        return (syscall["syscall"] == b"59" and syscall["exit"] == b"0" and
                len(by_kind[b"EXECVE"]) == 1 and argv_from(by_kind[b"EXECVE"][0]) == receipt["argv"])
    if receipt["kind"] != "file-create" or syscall["syscall"] != b"257" or int(syscall["exit"]) < 0:
        return False
    flags = int(syscall["a2"], 16)
    if flags & 0xC0 != 0xC0 or flags & 0x3 not in (1, 2):
        return False
    paths = [parse_fields(p) for p in by_kind[b"PATH"]]
    creations = [p for p in paths if p.get("nametype") == b"CREATE"]
    if len(creations) != 1 or len(paths) != int(syscall["items"]):
        return False
    created = creations[0]
    file_witness = receipt["file"]
    path = text(created["name"])
    if not PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts:
        return False
    for k in ("device", "inode", "path", "sha256", "length"):
        if file_witness[k] != receipt["readback"][k]:
            return False
    return (receipt["open_mode"] == "create-exclusive" and file_witness["link_count"] == 1
            and receipt["readback"]["link_count"] == 1
            and re.fullmatch(r"[0-9a-f]{64}", file_witness["sha256"]) and file_witness["length"] > 0
            and path == file_witness["path"] and int(created["inode"]) == file_witness["inode"]
            and canonical_device(created["dev"].decode("ascii")) == canonical_device(file_witness["device"]))


def adjudicate(groups, receipts, archives, alerts, *, agent, location):
    """Separate source coverage from candidate strict memberships. Produce no pairs or ML features.

    An eligible archive/alert currently requires exact native full_log bytes; alternate encodings
    and kernel/log gaps deliberately remain unavailable.
    """
    source_records = {}
    candidates = defaultdict(list)
    for key, rows in groups.items():
        for kind, _, line in rows:
            if kind in (b"SYSCALL", b"EXECVE", b"PATH"):
                source_records[line] = key if line not in source_records else None
        for receipt in receipts:
            try:
                if match_receipt(key, rows, receipt):
                    candidates[receipt["operation_id"]].append(key)
            except (KeyError, TypeError, ValueError, OverflowError):
                continue
    operation_counts = Counter(r["operation_id"] for r in receipts)
    ownership = Counter(key for keys in candidates.values() for key in keys)
    process_uses = Counter((r["hostname"], canonical_boot_id(r["boot_id"]), r["before"]["pid"],
                            r["before"]["start_ticks"], r["kind"]) for r in receipts)
    paths = Counter(r["file"]["path"] for r in receipts if r["kind"] == "file-create")
    files = Counter((r["hostname"],r["file"]["device"],r["file"]["inode"])
                    for r in receipts if r["kind"] == "file-create")

    def index(rows):
        result = defaultdict(list)
        for row in rows:
            if row.get("agent", {}).get("name") != agent or row.get("location") != location:
                continue
            payload = row.get("full_log")
            if type(payload) is str:
                key = source_records.get(payload.encode("utf-8"))
                if key is not None:
                    result[key].append(row)
        return result

    in_archive, in_alert = index(archives), index(alerts)
    alert_ids = Counter(row.get("id") for row in alerts)
    rows = []
    for receipt in receipts:
        op = receipt["operation_id"]
        keys = candidates[op]
        pid_key = (receipt["hostname"], canonical_boot_id(receipt["boot_id"]), receipt["before"]["pid"],
                   receipt["before"]["start_ticks"], receipt["kind"])
        exclusive = (operation_counts[op] == process_uses[pid_key] == len(keys) == 1
                     and ownership[keys[0]] == 1)
        if receipt["kind"] == "file-create":
            f = receipt["file"]
            exclusive = exclusive and paths[f["path"]] == files[receipt["hostname"],f["device"],f["inode"]] == 1
        key = keys[0] if exclusive else None
        alert = in_alert[key]
        archive = in_archive[key]
        good = key is not None and len(alert) == len(archive) == 1 and alert[0].get("full_log") == archive[0].get("full_log")
        good = good and isinstance(alert[0].get("id"), str) and alert_ids[alert[0]["id"]] == 1 and bool(alert[0].get("rule", {}).get("id"))
        rows.append({"operation_id": op, "kind": receipt["kind"], "native_matches": len(keys),
                     "exclusive": exclusive, "archive_matches": len(archive), "alert_matches": len(alert),
                     "decision": "member-verified-candidate" if good else "excluded",
                     "alert_id": alert[0]["id"] if good else None})
    return {"coverage": rows, "training_ready": False, "execution_authorized": False}
