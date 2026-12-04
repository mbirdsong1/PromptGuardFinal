"""Small in-memory rate limiter for the login page (sliding window, one counter per client).
State lives in this process, so a restart clears it. Settings can be overridden in .env."""
import math, os, threading, time
import config   # loads .env before the settings below are read

def _env_int(name, default, minimum=1):
    try:
        return max(minimum, int(os.environ.get(name, default)))
    except ValueError:
        return default

MAX_ATTEMPTS = _env_int("LOGIN_MAX_ATTEMPTS", 5)          # failed attempts allowed...
WINDOW_SECONDS = _env_int("LOGIN_WINDOW_SECONDS", 600)    # ...within this many seconds

class LoginLimiter:
    def __init__(self, max_attempts, window_seconds):
        self.max_attempts, self.window = max_attempts, window_seconds
        self._fails = {}                                  # client -> list of failure timestamps
        self._lock = threading.Lock()

    def _recent(self, key, now):
        recent = [t for t in self._fails.get(key, []) if now - t < self.window]
        if recent:
            self._fails[key] = recent
        else:
            self._fails.pop(key, None)                    # forget clients with no recent failures
        return recent

    def retry_after(self, key, now=None):
        """Seconds the client must wait, or 0 if it may try."""
        now = time.time() if now is None else now
        with self._lock:
            recent = self._recent(key, now)
            if len(recent) >= self.max_attempts:
                return max(1, math.ceil(recent[0] + self.window - now))
            return 0

    def attempts_left(self, key, now=None):
        now = time.time() if now is None else now
        with self._lock:
            return max(0, self.max_attempts - len(self._recent(key, now)))

    def record_failure(self, key, now=None):
        now = time.time() if now is None else now
        with self._lock:
            self._fails.setdefault(key, []).append(now)
            if len(self._fails) > 5000:                   # keep memory bounded under a flood of clients
                for k in list(self._fails):
                    self._recent(k, now)

    def reset(self, key):
        with self._lock:
            self._fails.pop(key, None)


class RequestLimiter:
    def __init__(self, max_requests, window_seconds):
        self.max_requests, self.window = max_requests, window_seconds
        self._requests = {}
        self._lock = threading.Lock()

    def consume(self, key, now=None):
        """Record a request; return seconds to wait, or 0 when allowed."""
        now = time.time() if now is None else now
        with self._lock:
            recent = [t for t in self._requests.get(key, []) if now - t < self.window]
            if len(recent) >= self.max_requests:
                self._requests[key] = recent
                return max(1, math.ceil(recent[0] + self.window - now))
            recent.append(now)
            self._requests[key] = recent
            if len(self._requests) > 5000:
                for request_key in list(self._requests):
                    active = [t for t in self._requests[request_key] if now - t < self.window]
                    if active:
                        self._requests[request_key] = active
                    else:
                        self._requests.pop(request_key, None)
            return 0


login_limiter = LoginLimiter(MAX_ATTEMPTS, WINDOW_SECONDS)
