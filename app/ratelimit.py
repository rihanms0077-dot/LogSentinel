"""A small rate limiter: slows down people who send too many requests.

It counts POST requests per visitor address in memory. That is enough for one
server process (which is how this project is hosted). With several worker
processes each one counts on its own, so the limits become looser.
"""

import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import abort, current_app, request

_lock = threading.Lock()
_hits = defaultdict(deque)           # (name, visitor) -> times of recent requests


def reset() -> None:
    with _lock:
        _hits.clear()


def _visitor() -> str:
    return request.remote_addr or "unknown"


def rate_limit(name: str, count: int, seconds: int):
    """Allow `count` POST requests per `seconds` from one address, then answer 429."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if request.method == "POST" and current_app.config.get("RATELIMIT_ENABLED", True):
                now = time.monotonic()
                key = (name, _visitor())
                with _lock:
                    window = _hits[key]
                    while window and now - window[0] > seconds:
                        window.popleft()
                    if len(window) >= count:
                        wait = int(seconds - (now - window[0])) + 1
                        abort(429, description=str(wait))
                    window.append(now)
                    if len(_hits) > 5000:                 # keep memory small
                        for old in [k for k, v in _hits.items() if not v][:1000]:
                            _hits.pop(old, None)
            return view(*args, **kwargs)
        return wrapper
    return decorator
