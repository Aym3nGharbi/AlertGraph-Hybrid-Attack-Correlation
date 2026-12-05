"""Offline qualification scenarios. No launcher or sensor is invoked."""

from dataclasses import replace
import unittest

from ..linux_supervised.test_evidence import BOOT, HOST, OTHER_BOOT, fixture
from .closure import CaptureWindow, compare_closure


def capture(lines):
    return CaptureWindow(b"".join(line + b"\n" for line in lines), HOST, BOOT, True, 0)


def records(kind="exec"):
    lines, *_ = fixture(kind)
    proctitle = lines[-1].replace(b"EOE", b"PROCTITLE") + b"proctitle=736C6565700032"
    return [*lines[:-1], proctitle], lines[-1]


class ClosureTests(unittest.TestCase):
    def test_disk_only_is_structural_screen(self):
        disk, _ = records()
        report = compare_closure(capture(disk))
        row, = report["rows"]
        self.assertTrue(row["disk_structure_screen"])
        self.assertFalse(row["dispatcher_terminal_eoe"])
        self.assertFalse(row["dispatcher_exact_disk_mirror"])
        self.assertTrue(report["qualification_only"])
        self.assertFalse(report["training_ready"])

    def test_dispatcher_requires_exact_native_contents_for_same_serial(self):
        disk, eoe = records()
        row, = compare_closure(capture(disk), capture([*disk, eoe]))["rows"]
        self.assertTrue(row["dispatcher_exact_disk_mirror"])
        changed = [disk[0].replace(b"pid=41", b"pid=42"), *disk[1:], eoe]
        row, = compare_closure(capture(disk), capture(changed))["rows"]
        self.assertTrue(row["dispatcher_terminal_eoe"])
        self.assertFalse(row["dispatcher_exact_disk_mirror"])

    def test_enrichment_bytes_are_retained_for_dispatcher_comparison(self):
        disk, eoe = records()
        enriched = [line + b"\x1d INFO=SYNTHETIC" for line in disk]
        row, = compare_closure(capture(enriched), capture([*disk, eoe]))["rows"]
        self.assertTrue(row["disk_structure_screen"])
        self.assertFalse(row["dispatcher_exact_disk_mirror"])
        row, = compare_closure(capture(enriched), capture([*enriched, eoe]))["rows"]
        self.assertTrue(row["dispatcher_exact_disk_mirror"])

    def test_no_duplicate_or_post_eoe_record(self):
        disk, eoe = records()
        cases = ([*disk, eoe, eoe], [*disk, eoe, disk[0]], [disk[0], *disk, eoe],
                 [eoe], [*disk, eoe + b"not-empty"])
        for dispatcher in cases:
            with self.subTest(dispatcher=dispatcher):
                row, = compare_closure(capture(disk), capture(dispatcher))["rows"]
                self.assertFalse(row["dispatcher_exact_disk_mirror"])

    def test_interleaving_is_partitioned_by_native_identity(self):
        left, eoe = records()
        right = [line.replace(b":10)", b":11)") for line in left]
        right_eoe = eoe.replace(b":10)", b":11)")
        disk = [line for pair in zip(left, right) for line in pair]
        result = compare_closure(capture(disk), capture([*disk, right_eoe, eoe]))
        self.assertEqual(len(result["rows"]), 2)
        self.assertTrue(all(row["dispatcher_exact_disk_mirror"] for row in result["rows"]))

    def test_requires_complete_file_path_cardinality_and_distinct_indexes(self):
        disk, _ = records("file-create")
        complete, = compare_closure(capture(disk))["rows"]
        self.assertTrue(complete["disk_structure_screen"])
        more_items = disk[0].replace(b"items=1", b"items=2")
        for missing in ([more_items, *disk[1:]], [disk[0], disk[-1]],
                        [more_items, disk[1], disk[1] + b" optional=other", disk[-1]]):
            row, = compare_closure(capture(missing))["rows"]
            self.assertFalse(row["disk_structure_screen"])

    def test_requires_full_argv_and_proctitle_terminal(self):
        disk, _ = records()
        cases = ([disk[0], disk[2]], [disk[0], disk[2], disk[1]],
                 [disk[0], disk[1].replace(b"argc=2", b"argc=3"), disk[2]])
        for incomplete in cases:
            row, = compare_closure(capture(incomplete))["rows"]
            self.assertFalse(row["disk_structure_screen"])

    def test_refuses_foreign_boot_loss_rotation_and_truncated_record(self):
        disk, eoe = records()
        good = capture([*disk, eoe])
        options = (replace(good, boot_id=OTHER_BOOT), replace(good, loss_delta=1),
                   replace(good, continuous=False), replace(good, data=good.data[:-1]))
        for dispatcher in options:
            with self.assertRaises(ValueError):
                compare_closure(capture(disk), dispatcher)
