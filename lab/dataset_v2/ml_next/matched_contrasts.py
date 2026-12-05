"""Development-only diagnostics for pairs with identical observable signatures."""
from bisect import bisect_left, bisect_right
from collections import defaultdict

from .pipeline import FAMILIES, development_scope, digest, run_keys, strict_join


def separation(positive, negative):
    """Conditional concordance among measured values, with half credit for ties."""
    if not positive or not negative:
        return None
    baseline = sorted(negative)
    twice_wins = sum(
        bisect_left(baseline, value) + bisect_right(baseline, value)
        for value in positive
    )
    return twice_wins / (2 * len(positive) * len(negative))


def technical_contrasts(campaign, assignments, nodes, candidates, observables, memberships):
    development_scope((campaign,), assignments)
    keys = run_keys(nodes, candidates)
    if set(observables) != set(keys):
        raise ValueError("observable sidecar and candidate domains differ")
    technical = sorted(FAMILIES["technical"])
    for item in observables.values():
        if set(item) != {"signatures", "features"}:
            raise ValueError("unexpected observable sidecar fields")
        signature = item["signatures"]
        if (type(signature) is not tuple or len(signature) != 2 or
                any(type(value) is not str or not value or value.strip() != value for value in signature)):
            raise ValueError("two normalized observable signatures required")
        values = item["features"]
        if set(values) - set(technical) or any(
            value is not None and (type(value) is not int or value not in (0, 1))
            for value in values.values()
        ):
            raise ValueError("only binary technical evidence is accepted")

    labels, excluded = strict_join(nodes, candidates, memberships)
    strata = defaultdict(lambda: {0: [], 1: []})
    for label in labels:
        key = label["earlier_meta_id"], label["later_meta_id"]
        item = observables[key]
        strata[item["signatures"]][label["target"]].append(item["features"])

    comparable = [stratum for stratum in strata.values() if stratum[0] and stratum[1]]
    table = []
    for feature in technical:
        observed_positive = observed_negative = matched_pairs = 0
        concordances = []
        for stratum in comparable:
            positive = [row[feature] for row in stratum[1] if row.get(feature) is not None]
            negative = [row[feature] for row in stratum[0] if row.get(feature) is not None]
            observed_positive += len(positive)
            observed_negative += len(negative)
            matched_pairs += len(positive) * len(negative)
            value = separation(positive, negative)
            if value is not None:
                concordances.append(value)
        table.append({
            "feature": feature,
            "observed_positive": observed_positive,
            "observed_negative": observed_negative,
            "comparisons_with_both_values": matched_pairs,
            "strata_with_both_values": len(concordances),
            "mean_stratum_concordance": sum(concordances) / len(concordances) if concordances else None,
        })
    return {
        "campaign": campaign,
        "candidate_domain_sha256": digest({"nodes": sorted(nodes), "candidates": sorted(keys)}),
        "pair_adjudication_sha256": digest(sorted(
            (label["earlier_meta_id"], label["later_meta_id"], label["target"]) for label in labels
        )),
        "candidates": len(keys),
        "excluded": len(excluded),
        "matched_strata": len(comparable),
        "matched_positive": sum(len(stratum[1]) for stratum in comparable),
        "matched_negative": sum(len(stratum[0]) for stratum in comparable),
        "features": table,
        "pairs_exported": 0,
        "training_ready": False,
    }
