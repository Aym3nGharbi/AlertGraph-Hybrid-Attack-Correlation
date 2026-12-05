"""Targeted offline proof fixtures for the new Linux development campaigns."""
import copy
import hashlib
import unittest
from unittest.mock import patch

from .evidence import adjudicate, audit_groups
from .observe import process_pair


BOOT = "11335577-1212-3434-5656-101010101010"
OTHER_BOOT = "aabbccdd-1212-3434-5656-101010101010"
HOST = "synthetic"
AGENT = "synthetic-agent"
LOCATION = "/var/log/audit/audit.log"


def fixture(kind="exec"):
    socket = dict(source_ip="192.0.2.10", source_port=32000, target_ip="192.0.2.11", target_port=22)
    common = dict(boot_id=BOOT, hostname=HOST, login_uid=1000, audit_session=4)
    parent = dict(common, pid=40, ppid=2, start_ticks=300)
    child = dict(common, pid=41, ppid=40, start_ticks=301)
    raw_file = dict(path="/var/tmp/lab-proof/item", sha256=hashlib.sha256(b"x").hexdigest(),
                    length=1, link_count=1, inode=800, device="08:01")
    receipt = dict(operation_id="op", kind=kind, hostname=HOST, boot_id=BOOT, argv=["sleep", "2"],
                   executable="/usr/bin/sleep" if kind=="exec" else "/usr/bin/python3",
                   parent_before=dict(parent, observed_epoch_ns=1700000000100000000),
                   parent_after=dict(parent, observed_epoch_ns=1700000000300000000),
                   before=dict(child, observed_epoch_ns=1700000000100000000),
                   after=dict(child, observed_epoch_ns=1700000000300000000),
                   controller_socket=socket, target_socket=dict(socket),
                   file=raw_file, readback=dict(raw_file), open_mode="create-exclusive")
    syscall = (b'arch=c000003e syscall=59 success=yes exit=0 items=0 exe="/usr/bin/sleep"'
               if kind=="exec" else b'arch=c000003e syscall=257 success=yes exit=3 items=1 a2=c1 exe="/usr/bin/python3"')
    syscall += b" pid=41 ppid=40 ses=4 auid=1000"
    relation=(b"EXECVE",b'argc=2 a0="sleep" a1=32') if kind=="exec" else (
        b"PATH",b'item=0 name="/var/tmp/lab-proof/item" inode=800 dev=08:01 nametype=CREATE')
    lines=[b"type="+t+b" msg=audit(1700000000.200:10): "+b
           for t,b in ((b"SYSCALL",syscall),relation,(b"EOE",b""))]
    archive=dict(agent=dict(name=AGENT), location=LOCATION, full_log=lines[0].decode(), id="archive")
    alert=dict(archive, id="alert", rule={"id":"synthetic"})
    return lines,receipt,archive,alert


def evaluate(lines, receipt, archive, alert, **options):
    groups=audit_groups(lines, hostname=HOST, boot_id=BOOT, continuous=True, lost_delta=0)
    return adjudicate(groups,[receipt],archive,alert,agent=AGENT,location=LOCATION)["coverage"][0]


class EvidenceTests(unittest.TestCase):
    def test_native_exec_group_exact_copy(self):
        lines,rec,archive,alert=fixture()
        row=evaluate(lines,rec,[archive],[alert])
        self.assertEqual(row["decision"],"member-verified-candidate")
        self.assertEqual(row["alert_id"],"alert")

    def test_native_create_group_with_independent_inode_readback(self):
        lines,rec,archive,alert=fixture("file-create")
        self.assertEqual(evaluate(lines,rec,[archive],[alert])["decision"],"member-verified-candidate")
        rec["readback"]["inode"]+=1
        self.assertEqual(evaluate(lines,rec,[archive],[alert])["decision"],"excluded")

    def test_archive_only_never_creates_an_alert(self):
        lines,rec,archive,_=fixture()
        row=evaluate(lines,rec,[archive],[])
        self.assertEqual((row["archive_matches"],row["alert_matches"],row["decision"]),(1,0,"excluded"))

    def test_one_byte_serialization_change_rejected(self):
        lines,rec,archive,alert=fixture()
        alert["full_log"]+=" "
        self.assertEqual(evaluate(lines,rec,[archive],[alert])["decision"],"excluded")

    def test_duplicate_alerts_exclude(self):
        lines,rec,archive,alert=fixture()
        self.assertEqual(evaluate(lines,rec,[archive],[alert,alert])["decision"],"excluded")

    def test_pid_reuse_and_other_boot_exclude(self):
        lines,rec,archive,alert=fixture()
        unstable=copy.deepcopy(rec)
        unstable["after"]["start_ticks"]+=1
        self.assertEqual(evaluate(lines,unstable,[archive],[alert])["decision"],"excluded")
        rec["after"]["boot_id"]=OTHER_BOOT
        self.assertEqual(evaluate(lines,rec,[archive],[alert])["decision"],"excluded")

    def test_socket_conflict_or_temporal_nonoverlap_exclude(self):
        lines,rec,archive,alert=fixture()
        far=copy.deepcopy(rec)
        far["after"]["observed_epoch_ns"]=1700000000199999999
        self.assertEqual(evaluate(lines,far,[archive],[alert])["decision"],"excluded")
        rec["target_socket"]["source_port"]+=1
        self.assertEqual(evaluate(lines,rec,[archive],[alert])["decision"],"excluded")

    def test_truncated_or_duplicated_serial_excludes(self):
        lines,rec,archive,alert=fixture()
        self.assertEqual(evaluate(lines[:-1],rec,[archive],[alert])["decision"],"excluded")
        self.assertEqual(evaluate([lines[0],*lines],rec,[archive],[alert])["decision"],"excluded")

    def test_loss_and_discontinuity_rejected(self):
        lines,*_=fixture()
        for continuous,lost in ((False,0),(True,1),(True,None),(True,False)):
            with self.assertRaises(ValueError):
                audit_groups(lines, hostname=HOST, boot_id=BOOT, continuous=continuous,lost_delta=lost)

    def test_reserved_inode_cannot_be_reused_for_another_operation(self):
        lines,rec,archive,alert=fixture("file-create")
        conflict=dict(rec,operation_id="other")
        groups=audit_groups(lines,hostname=HOST,boot_id=BOOT,continuous=True,lost_delta=0)
        result=adjudicate(groups,[rec,conflict],[archive],[alert],agent=AGENT,location=LOCATION)
        self.assertEqual([row["decision"] for row in result["coverage"]],["excluded","excluded"])

    def test_observer_rechecks_both_identities(self):
        _,rec,*_=fixture()
        with patch("lab.dataset_v2.linux_supervised.observe.read_identity",
                   side_effect=[rec["before"],rec["parent_before"],rec["after"],
                                dict(rec["parent_after"],start_ticks=0)]):
            with self.assertRaisesRegex(ValueError,"unstable"):
                process_pair(41,40)


if __name__ == "__main__":
    unittest.main()
