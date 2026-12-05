"""Experimental graph admission with fixed scored edges, independent of supervision."""
from collections import defaultdict
from dataclasses import dataclass

from ..ml_next.pipeline import run_keys, valid_probability

DIRECT = frozenset({"direct_parent", "direct_file_writer"})


@dataclass(frozen=True)
class Selection:
    admitted: tuple
    deferred: tuple


def find_bridges(nodes, edges):
    """Iterative depth-first search for undirected bridges."""
    adjacency = defaultdict(list)
    for a, b in edges:
        adjacency[a].append(b)
        adjacency[b].append(a)
    discovery = {}
    low = {}
    bridges = set()
    for root in nodes:
        if root in discovery:
            continue
        discovery[root] = low[root] = len(discovery)
        stack = [(root, None, iter(adjacency[root]))]
        while stack:
            node, parent, neighbors = stack[-1]
            child = next(neighbors, None)
            if child is None:
                stack.pop()
                if parent is not None:
                    if low[node] > discovery[parent]:
                        bridges.add(frozenset((node, parent)))
                    low[parent] = min(low[parent], low[node])
            elif child != parent:
                if child in discovery:
                    low[node] = min(low[node], discovery[child])
                else:
                    discovery[child] = low[child] = len(discovery)
                    stack.append((child, node, iter(adjacency[child])))
    return bridges


def select(nodes, candidates, scores, direct_signals, *, threshold, mode):
    """Defer fragile bridges without reading strict labels or membership."""
    modes = {"score-only", "bridge-support", "typed-only"}
    if mode not in modes or not valid_probability(threshold):
        raise ValueError("unsupported policy")
    keys = run_keys(nodes, candidates)
    if set(keys) != set(scores) or not all(map(valid_probability, scores.values())):
        raise ValueError("invalid score domain")
    if not set(direct_signals) <= set(keys):
        raise ValueError("observable links outside candidate domain")
    for signals in direct_signals.values():
        if not isinstance(signals, (list, tuple, set, frozenset)) or not set(signals) <= DIRECT:
            raise ValueError("only direct scoped provenance features may support a graph edge")
    selected = [key for key in keys if scores[key] >= threshold]
    if mode == "score-only":
        return Selection(tuple(selected), ())
    fragile = find_bridges(nodes, selected) if mode == "bridge-support" else {frozenset(e) for e in selected}
    deferred = tuple(e for e in selected if frozenset(e) in fragile and not direct_signals.get(e))
    remove = set(deferred)
    return Selection(tuple(e for e in selected if e not in remove), deferred)
