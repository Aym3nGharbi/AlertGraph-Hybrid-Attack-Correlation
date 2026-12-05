"""Exercise the exit observer with simulated procfs and Linux PID descriptors."""

from contextlib import ExitStack
import unittest
from unittest.mock import patch

from ..linux_supervised.test_evidence import BOOT, HOST
from . import process_exit


IDENTITY = {"pid": 41, "ppid": 40, "start_ticks": 301, "login_uid": 1000,
            "audit_session": 4, "hostname": HOST, "boot_id": BOOT, "state": "S"}


class ExitObserverTests(unittest.TestCase):
    def setUp(self):
        stack = self.enterContext(ExitStack())
        self.pair = stack.enter_context(patch.object(process_exit, "process_pair", return_value={"child": IDENTITY}))
        self.open = stack.enter_context(patch.object(process_exit.os, "pidfd_open", create=True, return_value=3))
        self.close = stack.enter_context(patch.object(process_exit.os, "close"))
        self.poll = stack.enter_context(patch.object(process_exit.select, "poll", create=True))
        stack.enter_context(patch.object(process_exit.select, "POLLIN", 1, create=True))
        stack.enter_context(patch.object(process_exit.select, "POLLHUP", 16, create=True))
        stack.enter_context(patch.object(process_exit.socket, "gethostname", return_value=HOST))

    def test_observer_retains_and_closes_same_descriptor(self):
        self.poll.return_value.poll.return_value = [(3, 17)]
        report = process_exit.observe_exit(IDENTITY, 100)
        self.assertTrue(report["exit_confirmed"])
        self.assertEqual(report["watch_scope"], "witnessed-process")
        self.poll.return_value.register.assert_called_once_with(3, 1)
        self.open.assert_called_once_with(41, 0)
        self.close.assert_called_once_with(3)

    def test_timeout_keeps_exit_unconfirmed(self):
        self.poll.return_value.poll.return_value = []
        self.assertFalse(process_exit.observe_exit(IDENTITY, 100)["exit_confirmed"])
        self.close.assert_called_once_with(3)

    def test_pid_reuse_between_observations_fails_closed(self):
        self.pair.side_effect = [{"child": IDENTITY}, {"child": {**IDENTITY, "start_ticks": 302}}]
        with self.assertRaises(ValueError):
            process_exit.observe_exit(IDENTITY, 100)
        self.close.assert_called_once_with(3)
        self.poll.assert_not_called()

    def test_foreign_host_or_timeout_never_opens_descriptor(self):
        for expected, timeout in (({**IDENTITY, "hostname": "other"}, 10), (IDENTITY, 30_001),
                                  (IDENTITY, True)):
            with self.subTest(expected=expected, timeout=timeout):
                with self.assertRaises(ValueError):
                    process_exit.observe_exit(expected, timeout)
        self.open.assert_not_called()

    def test_uncertain_descriptor_or_flags_fails_closed(self):
        for events in ([(4, 1)], [(3, 16)], [(3, 9)], [(3, 1), (4, 1)]):
            self.poll.return_value.poll.return_value = events
            with self.subTest(events=events):
                with self.assertRaises(ValueError):
                    process_exit.observe_exit(IDENTITY, 100)
        self.assertEqual(self.close.call_count, 4)

    def test_already_exited_process_is_not_adopted(self):
        self.pair.return_value = {"child": {**IDENTITY, "state": "Z"}}
        with self.assertRaises(ValueError):
            process_exit.observe_exit(IDENTITY, 100)
        self.open.assert_not_called()
