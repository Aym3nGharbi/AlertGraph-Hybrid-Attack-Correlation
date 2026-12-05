import unittest

from ..long_transition_audit import connected_components
from ..ml_next.test_pipeline import pair
from .anchored import select_anchored


class AnchoredSelectionTests(unittest.TestCase):
    def select(self, scores, cores, reverse=False):
        edges = sorted(scores, reverse=reverse)
        nodes = sorted({node for edge in edges for node in edge}, reverse=reverse)
        signals = {edge: {"direct_parent"} for edge in cores}
        return select_anchored(
            nodes, [pair(*edge) for edge in edges], scores, signals, threshold=.5
        )

    def test_redundant_paths_between_cores_and_uncontested_attachment(self):
        cores = {("a", "b"), ("c", "d")}
        scores = {
            ("a", "b"): .9, ("c", "d"): .8, ("a", "t"): .7,
            ("b", "x"): .7, ("x", "c"): .6, ("b", "y"): .65, ("y", "c"): .65,
        }
        result = self.select(scores, cores)
        self.assertEqual(set(result.deferred), {("x", "c"), ("b", "y"), ("y", "c")})
        self.assertEqual(
            connected_components("abcdtxy", result.admitted),
            [["a", "b", "t", "x"], ["c", "d"], ["y"]],
        )

    def test_tied_region_is_order_invariant_and_later_nonconflicting_attach_is_possible(self):
        scores = {
            ("a", "b"): .8, ("c", "d"): .8,
            ("a", "x"): .7, ("x", "c"): .7, ("b", "x"): .6,
        }
        first = self.select(scores, {("a", "b"), ("c", "d")})
        second = self.select(scores, {("a", "b"), ("c", "d")}, reverse=True)
        self.assertEqual(set(first.admitted), set(second.admitted))
        self.assertEqual(set(first.deferred), {("a", "x"), ("x", "c")})
        self.assertIn(("b", "x"), first.admitted)

    def test_zero_or_one_eligible_core_falls_back_to_score(self):
        scores = {("a", "b"): .8, ("b", "c"): .8, ("c", "d"): .49}
        result = self.select(scores, {("a", "b"), ("c", "d")})
        self.assertEqual(set(result.admitted), {("a", "b"), ("b", "c")})
        self.assertEqual(result.deferred, ())
        self.assertEqual(result, self.select(scores, set()))

    def test_distinct_typed_cores_can_remain_fragmented_within_one_true_instance(self):
        scores = {("a", "b"): .9, ("c", "d"): .9, ("b", "c"): .99}
        result = self.select(scores, {("a", "b"), ("c", "d")})
        self.assertEqual(result.deferred, (("b", "c"),))
