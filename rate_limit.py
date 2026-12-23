"""Small process-wide request budget for the private demo. No AWS calls."""
from collections import deque
from contextlib import contextmanager
from threading import Lock
from time import monotonic


class RequestBudget:
    def __init__(self, clock=monotonic, per_minute=3, per_day=30):
        self.clock = clock
        self.per_minute = per_minute
        self.per_day = per_day
        self.history = deque()
        self.lock = Lock()
        self.active = False

    @contextmanager
    def reserve(self):
        # Reserve before any AWS calls; failed requests count too.
        with self.lock:
            now = self.clock()
            while self.history and now - self.history[0] >= 86400:
                self.history.popleft()
            recent = sum(now - t < 60 for t in self.history)
            accepted = (not self.active and recent < self.per_minute
                        and len(self.history) < self.per_day)
            if accepted:
                self.history.append(now)
                self.active = True
        try:
            yield accepted
        finally:
            if accepted:
                with self.lock:
                    self.active = False


# Shared across Streamlit sessions in one Python process; restarts reset the quota.
REQUEST_BUDGET = RequestBudget()
