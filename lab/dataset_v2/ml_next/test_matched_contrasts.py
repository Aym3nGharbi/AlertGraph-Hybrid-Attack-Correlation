import unittest

from .matched_contrasts import separation, technical_contrasts


class TechnicalContrasts(unittest.TestCase):
    def setUp(self):
        self.keys = [("a", "b"), ("a", "c"), ("b", "c"), ("d", "e"), ("d", "f"), ("b", "f")]
        self.nodes = list("abcdef")
        self.candidates = [
            {"earlier_meta_id": earlier, "later_meta_id": later} for earlier, later in self.keys
        ]
        self.truth = {
            node: {"class": "attack", "attack_instance_id": instance, "confidence": "verified"}
            for node, instance in zip("abcde", ("first", "first", "second", "third", "third"))
        }
        self.rows = {}
        for key, value in zip(self.keys, (1, 0, None, 1, 0, 0), strict=True):
            self.rows[key] = {
                "signatures": ("other", "other") if key[0] == "d" else ("common", "common"),
                "features": {"observed_parent_of": value},
            }

    def evaluate(self):
        return technical_contrasts("fixture", {"fixture": "development"}, self.nodes, self.candidates,
                                   self.rows, self.truth)

    def test_unknown_endpoints_missingness_and_signature_strata(self):
        result = self.evaluate()
        row = next(v for v in result["features"] if v["feature"] == "observed_parent_of")
        self.assertEqual(result["excluded"], 2)
        self.assertEqual((result["matched_strata"], result["matched_positive"], result["matched_negative"]), (1, 1, 2))
        self.assertEqual((row["observed_positive"], row["observed_negative"]), (1, 1))
        self.assertEqual(row["mean_stratum_concordance"], 1.0)
        self.assertEqual(result["pairs_exported"], 0)

    def test_ties_and_all_missing(self):
        self.assertEqual(separation([1, 0], [1, 0]), 0.5)
        self.assertIsNone(separation([], [1]))

    def test_no_private_features_or_unregistered_evaluation(self):
        self.rows[self.keys[0]]["features"]["instance_id"] = 1
        with self.assertRaises(ValueError):
            self.evaluate()
        with self.assertRaises(PermissionError):
            technical_contrasts("fixture", {"fixture": "final-test"}, self.nodes, self.candidates,
                                self.rows, self.truth)
