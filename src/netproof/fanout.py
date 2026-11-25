"""Distinct destination ports per (source, destination) in a sliding window.

Not a learned model. Added after the per-flow models turned out to miss most port
scans at the strict 0.1% threshold. They do rank scan flows as unusual (Isolation
Forest reaches 99% recall at the 1% threshold), but at the price of more false
alarms than counting ports directly.
Used unchanged offline (evaluation) and online (API), so both see the same value.
"""

from __future__ import annotations

from collections import deque
from threading import Lock

import numpy as np


class FanOut:
    def __init__(self, window_s: float = 60.0, max_pairs: int = 100_000):
        self.window, self.max_pairs = window_s, max_pairs
        self._pairs: dict[tuple[str, str], tuple[deque, dict[int, int]]] = {}
        self._lock = Lock()

    def _one(self, t: float, src: str, dst: str, port: int) -> int:
        key = (src, dst)
        state = self._pairs.pop(key, None)
        if state is None:
            if len(self._pairs) >= self.max_pairs:  # bound memory: drop the least recently used pair
                self._pairs.pop(next(iter(self._pairs)))
            state = (deque(), {})
        self._pairs[key] = state  # re-inserted last, so the dict is in LRU order
        q, n = state
        q.append((t, port))
        n[port] = n.get(port, 0) + 1
        while q[0][0] < t - self.window:
            _, old = q.popleft()
            n[old] -= 1
            if not n[old]:
                del n[old]
        return len(n)

    def update(self, times, srcs, dsts, ports) -> np.ndarray:
        """Feed flows in any order; returns the count after each, in input order."""
        out = np.empty(len(times))
        with self._lock:
            for i in np.argsort(np.asarray(times, dtype=float), kind="stable"):
                out[i] = self._one(float(times[i]), srcs[i], dsts[i], int(ports[i]))
        return out
