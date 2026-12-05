"""Monotonic W2 scheduling core for independently bounded native workers."""
from collections import Counter
from dataclasses import dataclass
from typing import Protocol

@dataclass(frozen=True)
class Window:
    operation: str
    instance: str
    phase: int
    start_ms: int
    end_ms: int

@dataclass(frozen=True)
class Receipt:
    operation: str
    started_ms: int
    ended_ms: int
    cleanup_confirmed: bool
    predecessor_verified: bool

class Scheduler:
    def __init__(self, windows):
        self.windows = {w.operation:w for w in windows}
        if len(self.windows) != 6 or any(w.start_ms >= w.end_ms for w in self.windows.values()):
            raise ValueError('expected six bounded operations')
        counts = Counter((w.instance,w.phase) for w in self.windows.values())
        if set(counts) != {(i,p) for i in ('a1','a2','b1') for p in (1,2)} or set(counts.values()) != {1}:
            raise ValueError('ambiguous phase')
        self.active = {}
        self.finished = {}
        self.last_ms = -1

    def finish(self, receipt):
        window = self.active.pop(receipt.operation, None)
        if window is None:
            raise ValueError('receipt without unique dispatch')
        started_as, w = window
        good = (w.start_ms <= started_as <= receipt.started_ms < receipt.ended_ms <= w.end_ms
                and receipt.cleanup_confirmed is True
                and (w.phase == 1 or receipt.predecessor_verified is True))
        self.finished[w.operation] = ('observed' if good else 'invalid-receipt', receipt)

    def advance(self, now_ms):
        if now_ms < self.last_ms:
            raise ValueError('monotonic time regressed')
        self.last_ms = now_ms
        expire = [op for op,(_,w) in self.active.items() if now_ms >= w.end_ms]
        stop = []
        for op in expire:
            self.finished[op] = ('deadline-cleanup-unverified', None)
            self.active.pop(op)
            stop.append(op)
        start = []
        for w in sorted(self.windows.values(),key=lambda w:(w.start_ms,w.operation)):
            op = w.operation
            if op in self.finished or op in self.active or now_ms < w.start_ms:
                continue
            if now_ms >= w.end_ms:
                self.finished[op] = ('missed',None)
                continue
            prior = next(u.operation for u in self.windows.values() if u.instance == w.instance and u.phase == 1)
            if w.phase == 2 and self.finished.get(prior, ('unobserved',None))[0] != 'observed':
                self.finished[op] = ('predecessor-unverified',None)
                continue
            self.active[op] = (now_ms,w)
            start.append(w)
        return start,stop

    def summary(self):
        first = [r for op,(state,r) in self.finished.items() if state=='observed' and self.windows[op].phase==1]
        common = max(0,min(x.ended_ms for x in first)-max(x.started_ms for x in first)) if len(first)==3 else None
        return {'observed_first_phase_concurrency_ms':common,
                'states':{op:state for op,(state,_) in self.finished.items()},'training_ready':False}
