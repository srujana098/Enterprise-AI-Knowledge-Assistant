"""Process-local request protection."""
from collections import deque
from threading import Lock
from time import monotonic

_lock = Lock()
_requests = deque()

def allow_request(session, now=None):
    with _lock:
        now = monotonic() if now is None else now

        while _requests and now - _requests[0] >= 86400:
            _requests.popleft()

        previous = session.get("_last_accepted_request")

        if previous is not None and now - previous < 10:
            return False

        if len(_requests) >= 100:
            return False

        if sum(now - t < 60 for t in _requests) >= 10:
            return False

        _requests.append(now)
        session["_last_accepted_request"] = now
        return True
