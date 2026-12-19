"""Layer 7 availability controls for Policy: a per-identity rate limit and a gateway circuit breaker.

These controls are not a security boundary and not a Layer 3 decision. They can only DENY or delay a call that
Policy would otherwise forward. They never allow a call that Layer 3 refused, and they never touch
restart_service (the restart branch does not use the breaker, and restart stays gated by RESTART_PATH_ENABLED).

State is in memory, per Policy process, and resets when Policy restarts. That is acceptable for MVP: these are
availability guards. Layer 3 still decides every call.

Rate limit: token bucket per identity. Capacity BURST, refill REFILL_PER_SECOND tokens per second. Every
authenticated /tools/call request spends a token, including denied and restart requests.

Circuit breaker (one breaker, for the MCP Gateway forward path, read-only tools only):
  - A downstream failure is a gateway/backend 5xx or a timeout (status >= 500). A Policy denial (403) and a
    backend 4xx are NOT failures: a denial means Policy worked, and counting denials would let anyone trip the
    breaker and block legitimate investigations.
  - After THRESHOLD consecutive failures the breaker opens for COOLDOWN_SECONDS.
  - Half-open: exactly one trial call is allowed. A success closes the breaker. A failure reopens it.
  - Any success resets the consecutive count.
"""
from __future__ import annotations

import math
import threading
import time
from typing import Callable

RATE_LIMITED = "rate_limited"
CIRCUIT_OPEN = "circuit_open"
LAYER7_ERROR_CODES = frozenset({RATE_LIMITED, CIRCUIT_OPEN})

DEFAULT_BURST = 20
DEFAULT_REFILL_PER_SECOND = 1.0
DEFAULT_BREAKER_THRESHOLD = 5
DEFAULT_BREAKER_COOLDOWN_SECONDS = 30.0

Clock = Callable[[], float]


class TokenBucketLimiter:
    """Per-identity token bucket. Thread-safe."""

    def __init__(self, *, burst: int = DEFAULT_BURST, refill_per_second: float = DEFAULT_REFILL_PER_SECOND,
                 clock: Clock = time.monotonic) -> None:
        self._burst = burst
        self._rate = refill_per_second
        self._clock = clock
        self._buckets: dict[str, tuple[float, float]] = {}  # identity -> (tokens, last_seen)
        self._lock = threading.Lock()

    def take(self, identity: str) -> tuple[bool, int]:
        """Spend one token. Returns (allowed, retry_after_seconds). retry_after is 0 when allowed."""
        with self._lock:
            now = self._clock()
            tokens, last = self._buckets.get(identity, (float(self._burst), now))
            tokens = min(float(self._burst), tokens + (now - last) * self._rate)
            if tokens >= 1.0:
                self._buckets[identity] = (tokens - 1.0, now)
                return True, 0
            self._buckets[identity] = (tokens, now)
            return False, max(1, math.ceil((1.0 - tokens) / self._rate))


class CircuitBreaker:
    """Single breaker for the gateway forward path. Thread-safe.

    Protocol: call allow(). If it returns (True, _), the call proceeds and MUST be followed by exactly one
    record(failure). If allow() returns (False, _), do not forward.
    """

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"

    def __init__(self, *, threshold: int = DEFAULT_BREAKER_THRESHOLD,
                 cooldown_seconds: float = DEFAULT_BREAKER_COOLDOWN_SECONDS, clock: Clock = time.monotonic) -> None:
        self._threshold = threshold
        self._cooldown = cooldown_seconds
        self._clock = clock
        self._state = self.CLOSED
        self._failures = 0
        self._opened_at = 0.0
        self._lock = threading.Lock()

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    def allow(self) -> tuple[bool, int]:
        with self._lock:
            now = self._clock()
            if self._state == self.CLOSED:
                return True, 0
            if self._state == self.OPEN:
                elapsed = now - self._opened_at
                if elapsed >= self._cooldown:
                    self._state = self.HALF_OPEN  # this call is the single trial
                    return True, 0
                return False, max(1, math.ceil(self._cooldown - elapsed))
            # HALF_OPEN: the trial call is already in flight; everyone else is refused until it reports.
            return False, 1

    def record(self, failure: bool) -> None:
        with self._lock:
            now = self._clock()
            if self._state == self.HALF_OPEN:
                if failure:
                    self._state, self._opened_at = self.OPEN, now
                else:
                    self._state, self._failures = self.CLOSED, 0
                return
            if self._state == self.CLOSED:
                if failure:
                    self._failures += 1
                    if self._failures >= self._threshold:
                        self._state, self._opened_at = self.OPEN, now
                else:
                    self._failures = 0


def is_downstream_failure(status: int) -> bool:
    """A gateway/backend failure for the breaker: any 5xx (includes gateway_unavailable, timeouts, invalid 200).

    Policy denials (403) and backend 4xx results are not failures.
    """
    return status >= 500
