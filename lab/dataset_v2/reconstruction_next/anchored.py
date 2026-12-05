"""Experimental graph policy that keeps distinct observed cores separate."""

from collections import defaultdict
from itertools import groupby

from ..long_transition_audit import connected_components
from .bridge import Selection, select


def select_anchored(nodes, candidates, scores, direct_signals, *, threshold):
    """Defer a score tier where its edges would join multiple typed cores.

    Cores are components of score-eligible links supported by an observed direct
    relationship. Unknown links may attach nodes to a core or connect nodes
    outside cores. Tied conflicts are deferred as a batch so traversal order
    cannot determine which core receives a contested node.
    """
    selected = select(
        nodes, candidates, scores, direct_signals, threshold=threshold, mode="score-only"
    ).admitted
    supported = [edge for edge in selected if direct_signals.get(edge)]
    roots = {node: node for node in nodes}
    anchored = set()
    supported_nodes = {node for edge in supported for node in edge}
    for component in connected_components(supported_nodes, supported):
        root = component[0]
        roots.update(dict.fromkeys(component, root))
        anchored.add(root)

    def find(node):
        while roots[node] != node:
            roots[node] = roots[roots[node]]
            node = roots[node]
        return node

    deferred = set()
    unsupported = (edge for edge in selected if not direct_signals.get(edge))
    ordered = sorted(unsupported, key=scores.__getitem__, reverse=True)
    for _, tier in groupby(ordered, key=scores.__getitem__):
        cross_edges = defaultdict(list)
        participants = set()
        for edge in tier:
            a, b = map(find, edge)
            if a != b:
                cross_edges[a].append((b, edge))
                participants.update((a, b))
        links = ((a, b) for a, group in cross_edges.items() for b, _ in group)
        for component in connected_components(participants, links):
            cores = anchored.intersection(component)
            if len(cores) > 1:
                deferred.update(edge for a in component for _, edge in cross_edges[a])
            else:
                root = next(iter(cores), component[0])
                roots.update(dict.fromkeys(component, root))
    return Selection(
        tuple(edge for edge in selected if edge not in deferred),
        tuple(edge for edge in selected if edge in deferred),
    )
