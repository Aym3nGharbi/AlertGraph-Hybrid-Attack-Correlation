import unittest
from .bridge import find_bridges, select
from ..ml_next.test_pipeline import example, pair


class Tests(unittest.TestCase):
    def fixture(self):
        protocol, nodes, candidates, rows, _ = example()
        scores = {(r["earlier_meta_id"], r["later_meta_id"]):r["score"] for r in rows}
        return nodes, candidates, scores, protocol.threshold

    def test_unknown_bridge_deferred(self):
        n,c,s,t = self.fixture()
        result = select(n,c,s,{("a","b"):{"direct_parent"}},threshold=t,mode="bridge-support")
        self.assertEqual(result.admitted,(("a","b"),))
        self.assertEqual(set(result.deferred),{("b","u"),("c","u")})

    def test_session_and_external_edges_rejected(self):
        n,c,s,t = self.fixture()
        for invalid in ({("a","b"):{"shared_session"}},{("b","c"):{"direct_parent"}}):
            with self.assertRaises(ValueError):
                select(n,c,s,invalid,threshold=t,mode="typed-only")

    def test_cycle_can_still_merge(self):
        edges = [("a","b"),("b","u"),("u","a")]
        c = [pair(*e) for e in edges]
        for mode, size in (("bridge-support",3),("typed-only",1)):
            result=select(["a","b","u"],c,{e:.8 for e in edges},{("a","b"):{"direct_parent"}},threshold=.5,mode=mode)
            self.assertEqual(len(result.admitted),size)

    def test_deep_graph_iterative(self):
        n=[str(i) for i in range(2500)]
        edges=list(zip(n,n[1:]))
        self.assertEqual(len(find_bridges(n,edges)),2499)

    def test_same_domain_and_scores_required(self):
        n,c,s,t = self.fixture()
        with self.assertRaises(ValueError):
            select(n,c,{**s,("a","b"):float("nan")},{},threshold=t,mode="score-only")
