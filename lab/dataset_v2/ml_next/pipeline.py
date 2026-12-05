"""Offline AlertGraph V2 contract. No model fitting or campaign execution."""
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from math import isfinite
from statistics import mean

from lab.dataset_v2.long_transition_audit import connected_components
from lab.dataset_v2.strict_verified_pairs import label_verified_candidates

PARTITIONS = {"development", "validation", "final-test"}
PROVENANCE = {"events", "captures", "receipts", "process_births", "file_operations", "instances"}
FAMILIES = {
    "baseline": frozenset({"temporal_proximity", "signature_similarity", "entity_similarity", "causal_compatibility"}),
    "technical": frozenset({"same_observed_process", "same_observed_session", "same_observed_socket",
                            "same_observed_file", "observed_parent_of", "observed_writer_of"}),
    "text": frozenset({"description_tfidf_cosine", "description_embedding_cosine"}),
    "archive": frozenset({"archive_parent_link", "archive_writer_link", "archive_session_link"}),
}
FEATURES = frozenset().union(*FAMILIES.values())


def token(value):
    return isinstance(value, str) and bool(value) and value.strip() == value


def validate_partitions(assignments):
    """Require each physical campaign and each declared evidence identity to belong to one split.

    Provenance sidecars carry identity keys for an audit only. Their contents never
    enter the vector path. Completeness of source identities is attested upstream.
    """
    campaigns = {}
    owners = {}
    for row in assignments:
        campaign, split = row["campaign"], row["partition"]
        if not token(campaign) or split not in PARTITIONS or campaign in campaigns:
            raise ValueError("duplicate or invalid campaign assignment")
        values = row["provenance"]
        if set(values) != PROVENANCE or not values["events"] or not values["captures"]:
            raise ValueError("incomplete provenance declaration")
        for name, keys in values.items():
            if not isinstance(keys, list) or any(not token(k) for k in keys) or len(set(keys)) != len(keys):
                raise ValueError("malformed provenance identities")
            for k in keys:
                owner = owners.setdefault((name,k), split)
                if owner != split:
                    raise ValueError("provenance overlap across partitions")
        campaigns[campaign] = split
    if not campaigns:
        raise ValueError("no registered campaigns")
    return campaigns


def digest(data):
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                             allow_nan=False).encode()).hexdigest()


def development_scope(requested, assignments):
    """Guard for a future fit. This contract does not fit any estimator."""
    requested = tuple(requested)
    if not requested or len(set(requested)) != len(requested) or any(
        assignments.get(group) != "development" for group in requested
    ):
        raise PermissionError("fit scope must contain only registered development campaigns")
    return tuple(sorted(requested))


@dataclass(frozen=True)
class EvaluationProtocol:
    compression: str
    generator: str
    families: tuple
    threshold: float
    context: str = "alerts"
    model_sha256: str = ""

    def __post_init__(self):
        if self.compression not in {"C0","C1","C2","U"} or self.generator not in {"v2-0","v2-3"}:
            raise ValueError("unregistered candidate variant")
        if not self.families or type(self.families) is not tuple or set(self.families)-FAMILIES.keys() or len(set(self.families)) != len(self.families):
            raise ValueError("invalid feature ablation")
        if not valid_probability(self.threshold) or self.context not in {"alerts","bounded-archive-features"}:
            raise ValueError("invalid frozen evaluation settings")
        if ("archive" in self.families) != (self.context == "bounded-archive-features"):
            raise ValueError("archive family requires declared separate context arm")
        if len(self.model_sha256) != 64 or any(c not in "0123456789abcdef" for c in self.model_sha256):
            raise ValueError("missing pinned mock or future model digest")

    @property
    def sha256(self):
        return digest(asdict(self))


def valid_probability(value):
    return type(value) in (int,float) and isfinite(value) and 0 <= value <= 1


def transform(rows, protocol):
    """Export only allowlisted numeric features and explicit missingness columns."""
    names = sorted(set().union(*(FAMILIES[key] for key in protocol.families)))
    vectors = []
    for row in rows:
        if row.keys() - FEATURES:
            raise ValueError("unrecognised or private feature")
        if protocol.context == "alerts" and FAMILIES["archive"] & row.keys():
            raise ValueError("archive input present in alert-only arm")
        out = {}
        for key in names:
            val = row.get(key)
            if val is not None and (type(val) not in (int,float) or not isfinite(val) or not -1 <= val <= 1):
                raise ValueError("invalid sensor feature")
            out[key] = 0 if val is None else val
            out[key+"_observed"] = int(val is not None)
        vectors.append(out)
    return vectors


def run_keys(nodes, candidates):
    node_set = set(nodes)
    if len(node_set) != len(nodes) or any(not token(n) for n in nodes):
        raise ValueError("invalid or duplicate alert nodes")
    keys = []
    seen = set()
    for row in candidates:
        a,b = row["earlier_meta_id"],row["later_meta_id"]
        key=frozenset((a,b))
        if a not in node_set or b not in node_set or a == b or key in seen:
            raise ValueError("invalid or duplicate candidate")
        seen.add(key)
        keys.append((a,b))
    return keys


def generate_frozen_candidates(metas, protocol):
    """Call the existing generator after the declared observable compression."""
    from lab.dataset_v2.evaluate_experimental_compression import candidates
    rows = [dict(earlier_meta_id=c.earlier_meta_id, later_meta_id=c.later_meta_id)
            for c in candidates(metas)[protocol.generator]]
    run_keys([m.meta_id for m in metas],rows)
    return rows


def strict_join(nodes, candidates, meta_truth):
    """Form labels after observable feature and candidate generation."""
    run_keys(nodes,candidates)
    if set(meta_truth) - set(nodes) or any(
        row.get("confidence") != "verified" or (
            row.get("class") == "attack" and not token(row.get("attack_instance_id"))) or (
            row.get("class") == "benign" and not token(row.get("benign_activity_id"))) or
        row.get("class") not in {"attack", "benign"}
        for row in meta_truth.values()
    ):
        raise ValueError("invalid strict membership sidecar")
    return label_verified_candidates(candidates,meta_truth)


def evaluate_campaign(campaign, assignments, nodes, candidates, predictions, meta_truth, protocol):
    """Evaluate a frozen model's predictions on one closed alert graph.

    Predictions can be mock scores here. Missing or extra scores fail closed.
    Unknown candidate labels stay out of classification; they remain eligible
    model outputs for reconstruction so coverage effects remain visible.
    """
    from sklearn.metrics import adjusted_rand_score, average_precision_score, f1_score, matthews_corrcoef
    split=assignments[campaign]
    keys=run_keys(nodes,candidates)
    labels,excluded=strict_join(nodes,candidates,meta_truth)
    scores={}
    for row in predictions:
        if row["protocol_sha256"] != protocol.sha256 or row["campaign"] != campaign or row["partition"] != split:
            raise ValueError("prediction does not match frozen evaluation")
        if row.get("origin") != "mock":
            raise ValueError("only synthetic predictions are enabled in this release")
        key=(row["earlier_meta_id"],row["later_meta_id"])
        if key in scores or not valid_probability(row["score"]):
            raise ValueError("invalid or duplicate score")
        scores[key]=row["score"]
    if set(scores) != set(keys):
        raise ValueError("score and candidate domains differ")
    pred=[a for a in keys if scores[a] >= protocol.threshold]
    components=connected_components(nodes,pred)
    y=[a["target"] for a in labels]
    probability=[scores[(a["earlier_meta_id"],a["later_meta_id"])] for a in labels]
    binary=[int(x >= protocol.threshold) for x in probability]
    pair_metrics={"AP":None,"F1":None,"MCC":None}
    if set(y)=={0,1}:
        pair_metrics.update(AP=float(average_precision_score(y,probability)),
                            F1=float(f1_score(y,binary,zero_division=0)),MCC=float(matthews_corrcoef(y,binary)))
    gt={key:(m["class"],m["attack_instance_id"] if m["class"]=="attack" else m["benign_activity_id"])
        for key,m in meta_truth.items()}
    by_node={n:i for i,g in enumerate(components) for n in g}
    # All nodes remain in the prediction. The metric denominator is the fixed set
    # of verified nodes including isolates; unknown nodes may still form bridges.
    observed=defaultdict(set)
    expected=defaultdict(set)
    for n in gt:
        observed[by_node[n]].add(n)
        expected[gt[n]].add(n)
    if gt:
        intersections={n:len(observed[by_node[n]] & expected[gt[n]]) for n in gt}
        precision=mean(intersections[n]/len(observed[by_node[n]]) for n in gt)
        recall=mean(intersections[n]/len(expected[gt[n]]) for n in gt)
        truth_index={k:i for i,k in enumerate(expected)}
        ari=float(adjusted_rand_score([truth_index[gt[n]] for n in gt],[by_node[n] for n in gt]))
    else:
        precision=recall=ari=None
    merges=sum(len({gt[n] for n in g})>1 for g in observed.values())
    merged_verified=sum(len(g) for g in observed.values() if len({gt[n] for n in g})>1)
    harmonic=2*precision*recall/(precision+recall) if precision is not None and precision+recall else None
    return dict(campaign=campaign,partition=split,protocol_sha256=protocol.sha256,
                candidate_domain_sha256=digest({"nodes":sorted(nodes),"candidates":sorted(keys)}),
                adjudication_sha256=digest({"verified_clusters":gt,"labels":sorted(
                    (m["earlier_meta_id"],m["later_meta_id"],m["label_reason"]) for m in labels)}),
                candidate_count=len(keys),unknown_or_excluded=dict(Counter(r["reason"] for r in excluded)),
                supervised=dict(Counter(x["label_reason"] for x in labels)),classification=pair_metrics,
                graph=dict(total_nodes=len(nodes),verified_nodes=len(gt),edges=len(pred),components=components,
                           b_cubed_precision=precision,b_cubed_recall=recall,b_cubed_f1=harmonic,ARI=ari,
                           mixed_components=merges,verified_nodes_in_mixed_components=merged_verified,
                           fragments={f"group-{i}":len({by_node[n] for n in g}) for i,g in enumerate(expected.values())}),
                model_fitted=False,training_ready=False)


def combine_campaigns(reports):
    """Give each independently assigned campaign one vote."""
    if not reports:
        raise ValueError("no evaluated campaigns")
    members={r["campaign"] for r in reports}
    if len(members)!=len(reports) or len({(r["partition"],r["protocol_sha256"]) for r in reports})!=1:
        raise ValueError("duplicate campaign or mixed protocol/partition")
    metrics={}
    for section,keys in (("classification",("AP","F1","MCC")),("graph",("b_cubed_f1","ARI"))):
        for key in keys:
            values=[r[section][key] for r in reports if r[section][key] is not None]
            metrics[key]={"mean":mean(values) if values else None,"campaigns_measured":len(values)}
    return {"campaigns":len(members),"metrics":metrics,"training_ready":False}


def compare_ablation(baseline, variant):
    """A context arm may score existing alert candidates only."""
    for field in ("campaign","partition","candidate_domain_sha256","adjudication_sha256"):
        if baseline[field]!=variant[field]:
            raise ValueError("ablation changed the evaluation population")
    result={}
    for section,keys in (("classification",("AP","F1","MCC")),("graph",("b_cubed_f1","ARI","mixed_components"))):
        for name in keys:
            a,b=baseline[section][name],variant[section][name]
            result[name]=b-a if a is not None and b is not None else None
    return result
