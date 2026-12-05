from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from .capture import SocketObservation
from .lifecycle import ChannelWindow, DescriptorCensus, Lifetime, Owner, Transition, review
from .owned_descriptor import observe
from .procfs_census import census


class EndpointLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.owner = Owner("client", "boot", "net:[1]", 31, 50, 8)
        self.life = Lifetime("app:1", self.owner, 10, 20)
        self.terminal = Transition("native:1", "native", "client", "boot", "net:[1]", 8, 21, "TCP_CLOSE")
        self.census = DescriptorCensus("census:1", "census", self.owner, 22, "descriptor-absent")
        self.native_window = ChannelWindow("native", 9, 24, 0, True)
        self.census_window = ChannelWindow("census", 9, 24, 0, True)

    def expected(self, transitions, censuses, **options):
        return review([self.life], transitions, censuses,
                      terminal_window=options.get("terminal_window", self.native_window),
                      census_window=self.census_window, application_sensor=options.get("application", "app"))[0]

    def test_terminal_and_libsocket_census_are_both_required(self):
        row = self.expected([self.terminal], [self.census])
        self.assertEqual(row["status"], "verified-endpoint-cleanup")
        self.assertEqual(row["terminal_record"], "native:1")
        self.assertEqual(row["cleanup_record"], "census:1")

    def test_timeout_or_application_finish_never_proves_tcp_close(self):
        for state in ("TCP_TIME_WAIT", "adapter-finished", "deadline"):
            with self.subTest(state=state):
                self.assertIsNone(self.expected([replace(self.terminal, state=state)], [self.census])["terminal_record"])

    def test_native_loss_reuse_wrong_boot_and_early_census_fail_closed(self):
        variants = (
            ([self.terminal], [self.census], {"terminal_window": replace(self.native_window, lost=1)}),
            ([self.terminal, replace(self.terminal, record="native:2")], [self.census], {}),
            ([replace(self.terminal, boot="other")], [self.census], {}),
            ([self.terminal], [replace(self.census, observed_ns=20)], {}),
            ([self.terminal], [replace(self.census, owner=replace(self.owner, start_ticks=51))], {}),
        )
        for terminals, censuses, options in variants:
            with self.subTest(terminals=terminals, censuses=censuses, options=options):
                self.assertEqual(self.expected(terminals, censuses, **options)["status"], "unmeasured")

    def test_same_producer_cannot_supply_independent_cleanup(self):
        with self.assertRaisesRegex(ValueError, "separate"):
            self.expected([self.terminal], [self.census], application="native")

    def test_single_terminal_record_cannot_prove_two_owners_of_one_socket(self):
        other = replace(self.life, record="app:2", owner=replace(self.owner, pid=52))
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            review([self.life, other], [self.terminal], [self.census],
                   terminal_window=self.native_window, census_window=self.census_window, application_sensor="app")

    def test_procfs_stable_owner_and_descriptor_observation(self):
        expected = self.owner.boot, self.owner.network_namespace, self.owner.start_ticks
        with patch("lab.dataset_v2.http_next.procfs_census.read_scope", return_value=expected), patch(
                "lab.dataset_v2.http_next.procfs_census.count_socket_descriptors", side_effect=[0, 0, 1, 1]):
            for state in ("descriptor-absent", "descriptor-present"):
                row = census(self.owner, 701, host="client", sensor="census", record="census:2", clock=lambda: 22)
                self.assertEqual(row.state, state)

    def test_procfs_exit_or_read_race_is_unavailable(self):
        expected = self.owner.boot, self.owner.network_namespace, self.owner.start_ticks
        with patch("lab.dataset_v2.http_next.procfs_census.read_scope", return_value=expected), patch(
                "lab.dataset_v2.http_next.procfs_census.count_socket_descriptors", side_effect=[0, 1]):
            with self.assertRaisesRegex(ValueError, "changed"):
                census(self.owner, 701, host="client", sensor="census", record="census:2")
        with patch("lab.dataset_v2.http_next.procfs_census.read_scope", side_effect=FileNotFoundError):
            with self.assertRaisesRegex(ValueError, "unavailable"):
                census(self.owner, 701, host="client", sensor="census", record="census:2")

    def test_inode_is_joined_to_stable_socket_cookie_without_recycling(self):
        sock = Mock()
        sock.fileno.return_value = 12
        native = SocketObservation("client", "boot", "net:[1]", 31, 50, 8, ("a", 1), ("b", 2), 10)
        with patch("lab.dataset_v2.http_next.owned_descriptor.observe_owned_socket", return_value=native), patch(
                "pathlib.Path.readlink", return_value=Path("socket:[701]")):
            bounded = observe(sock, side="client")
            self.assertEqual(bounded.owner, self.owner)
            self.assertEqual(bounded.inode, 701)
        with patch("lab.dataset_v2.http_next.owned_descriptor.observe_owned_socket",
                   side_effect=[native, replace(native, sock_cookie=9)]), patch(
                "pathlib.Path.readlink", return_value=Path("socket:[701]")):
            with self.assertRaisesRegex(ValueError, "changed"):
                observe(sock, side="client")
