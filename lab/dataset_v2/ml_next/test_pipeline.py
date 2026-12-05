from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from .observable import TextProfile, relations, validate_text_artifacts
from .pipeline import (PROVENANCE, EvaluationProtocol, combine_campaigns, compare_ablation, development_scope,
                       evaluate_campaign, generate_frozen_candidates, strict_join, transform, validate_partitions)
from lab.dataset_v2.io_utils import sha256_file


def assignments():
    return [dict(campaign=n,partition=p,provenance={k:[f"{k}-{n}"] for k in PROVENANCE})
            for n,p in [("fixture-dev","development"),("fixture-validation","validation"),("fixture-test","final-test")]]


def pair(a,b):
    return dict(earlier_meta_id=a,later_meta_id=b)


def example(arm="alerts"):
    p=EvaluationProtocol("C2","v2-3",("baseline",) if arm=="alerts" else ("baseline","archive"),
                         0.5,arm,"a"*64)
    nodes=["a","b","c","u","isolated"]
    candidates=[pair("a","b"),pair("a","c"),pair("b","u"),pair("c","u")]
    mock=[dict(row,score=score,campaign="fixture-test",partition="final-test",protocol_sha256=p.sha256,origin="mock")
          for row,score in zip(candidates,[.9,.1,.8,.7])]
    truth={n:dict(confidence="verified",**{"class":"attack","attack_instance_id":group})
           for n,group in [("a","one"),("b","one"),("c","two"),("isolated","one")]}
    return p,nodes,candidates,mock,truth


def report(p,nodes,candidates,preds,truth):
    return evaluate_campaign("fixture-test",validate_partitions(assignments()),nodes,candidates,preds,truth,p)


class PipelineTests(unittest.TestCase):
    def test_sources_cannot_cross_partitions(self):
        rows=assignments()
        validate_partitions(rows)
        for key in PROVENANCE:
            rows=assignments()
            rows[0]["provenance"][key]=rows[1]["provenance"][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_partitions(rows)

    def test_campaign_duplicate_and_implied_empty_provenance_rejected(self):
        rows=assignments()
        with self.assertRaises(ValueError):
            validate_partitions(rows+[rows[0]])
        del rows[0]["provenance"]["captures"]
        with self.assertRaises(ValueError):
            validate_partitions(rows)

    def test_unavailable_and_zero_differ(self):
        p, *_=example()
        a,b=transform([{},{"entity_similarity":0}],p)
        self.assertEqual(a["entity_similarity"],b["entity_similarity"])
        self.assertEqual((a["entity_similarity_observed"],b["entity_similarity_observed"]),(0,1))

    def test_private_and_archive_fields_refused_in_alert_arm(self):
        p,*_=example()
        for key in ("activity_id","target","path","archive_parent_link"):
            with self.subTest(key=key),self.assertRaises(ValueError):
                transform([{key:1}],p)
        p,*_=example("bounded-archive-features")
        self.assertEqual(transform([{"archive_parent_link":1}],p)[0]["archive_parent_link"],1)
        with self.assertRaises(ValueError):
            transform([{"archive_parent_link":float("inf")}],p)

    def test_classifier_perfect_and_graph_mixed_due_unknown_bridge(self):
        r=report(*example())
        self.assertEqual(r["classification"],{"AP":1.0,"F1":1.0,"MCC":1.0})
        self.assertEqual(r["unknown_or_excluded"],{"unverified-endpoint":2})
        self.assertEqual(r["graph"]["mixed_components"],1)
        self.assertEqual(r["graph"]["verified_nodes_in_mixed_components"],3)
        self.assertIn(["isolated"],r["graph"]["components"])
        self.assertLess(r["graph"]["b_cubed_f1"],1.0)

    def test_predictions_require_exact_domain_protocol_and_mock_origin(self):
        p,n,c,m,t=example()
        for bad in (m[:-1],m+[m[-1]],[dict(m[0],score=float("nan")),*m[1:]],
                    [dict(m[0],partition="validation"),*m[1:]], [dict(m[0],origin="real"),*m[1:]],
                    [dict(m[0],protocol_sha256="b"*64),*m[1:]]):
            with self.assertRaises(ValueError):
                report(p,n,c,bad,t)

    def test_inverse_duplicate_candidates_rejected(self):
        _,n,c,_,t=example()
        with self.assertRaises(ValueError):
            strict_join(n,c+[pair("b","a")],t)

    def test_weak_membership_rejected(self):
        _,n,c,_,t=example()
        t["a"]["confidence"]="weak"
        with self.assertRaises(ValueError):
            strict_join(n,c,t)

    def test_ablations_fixed_domain_and_truth(self):
        a=report(*example())
        p,n,c,m,t=example("bounded-archive-features")
        transforms=compare_ablation(a,report(p,n,c,m,t))
        self.assertTrue(all(v==0 for v in transforms.values()))
        for modified in (dict(a,candidate_domain_sha256="else"),dict(a,adjudication_sha256="else")):
            with self.assertRaises(ValueError):
                compare_ablation(a,modified)

    def test_macro_reporting_refuses_duplicate_campaign(self):
        r=report(*example())
        self.assertEqual(combine_campaigns([r])["metrics"]["AP"]["campaigns_measured"],1)
        with self.assertRaises(ValueError):
            combine_campaigns([r,r])

    def test_scoped_process_session_object_and_direction(self):
        a={"host":"x","boot":"one","pid":42,"start_ticks":7,"audit_namespace":"n","audit_session":8,
           "volume":"v","file_identity":10,"file_generation":1,"observed_ns":2}
        b=dict(a,start_ticks=9,parent_pid=42,parent_start_ticks=7,writer_pid=42,writer_start_ticks=7,
               file_generation=2,observed_ns=3)
        r=relations(a,b)
        self.assertEqual((r["same_observed_process"],r["same_observed_file"],r["same_observed_session"]),(0,0,1))
        self.assertEqual((r["observed_parent_of"],r["observed_writer_of"]),(1,1))
        self.assertIsNone(relations(a,dict(b,boot="two"))["observed_parent_of"])
        self.assertEqual(relations(a,dict(b,observed_ns=1))["observed_parent_of"],0)
        self.assertEqual(relations(dict(a,secret="private"),b),r)

    def test_text_projected_only_description(self):
        a={"rule":{"description":"SESSION joined marker-111"},"private":"canary"}
        self.assertEqual(TextProfile().descriptions(a,"session joined",markers=("marker-111",)),
                         ("session joined","session joined"))

    def test_local_encoder_digest_pin(self):
        with TemporaryDirectory() as temp:
            model=Path(temp)/"model"
            tokenizer=Path(temp)/"tokenizer"
            model.write_bytes(b"dummy")
            tokenizer.write_bytes(b"tokens")
            args=(model,tokenizer,sha256_file(model),sha256_file(tokenizer),2)
            validate_text_artifacts(*args)
            tokenizer.write_bytes(b"wrong")
            with self.assertRaises(ValueError):
                validate_text_artifacts(*args)

    def test_fit_scope_has_no_validation_or_test(self):
        a=validate_partitions(assignments())
        self.assertEqual(development_scope(["fixture-dev"],a),("fixture-dev",))
        for name in ("fixture-validation","fixture-test","absent"):
            with self.assertRaises(PermissionError):
                development_scope(["fixture-dev",name],a)

    def test_wrapper_uses_frozen_generator_only(self):
        p,*_=example()
        metas=[SimpleNamespace(meta_id=k) for k in ["a","b"]]
        edge=SimpleNamespace(earlier_meta_id="a",later_meta_id="b")
        with patch("lab.dataset_v2.evaluate_experimental_compression.candidates",
                   return_value={"v2-0":[],"v2-3":[edge]}) as source:
            self.assertEqual(generate_frozen_candidates(metas,p),[pair("a","b")])
        source.assert_called_once_with(metas)


if __name__ == "__main__":
    unittest.main()
