"""Deterministic, local request reservations for already-authorized callers.

This module is deliberately only a resource gate.  It does not validate scope,
capabilities, URLs, credentials, or network operations, and acquiring a lease
is not an authorization decision.  A caller must still enforce its capability
and pass the lease through the operation it intends to run.
"""
from __future__ import annotations

import math
import threading
import time
from typing import Callable


class RequestLimiterError(RuntimeError):
    """Base class for limiter failures."""


class InvalidLimit(RequestLimiterError, ValueError):
    """Raised when a limiter setting or acquire argument is invalid."""


class RequestCancelled(RequestLimiterError):
    """Raised when a waiting acquisition is cooperatively cancelled."""


class EmergencyStopped(RequestLimiterError):
    """Raised when the limiter's emergency stop is active."""


class AcquireTimeout(RequestLimiterError):
    """Raised when an acquisition cannot complete before its deadline."""


class RequestLease:
    """An idempotent reservation; use it as a context manager.

    The lease represents only an in-process reservation.  It does not wrap,
    cancel, or guarantee completion of the caller's network operation.
    """

    def __init__(self, limiter: "RequestLimiter", key: str):
        self._limiter = limiter
        self.key = key
        self._released = False
        self._lock = threading.Lock()

    @property
    def released(self) -> bool:
        with self._lock:
            return self._released

    def release(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
        self._limiter._release(self.key)

    def __enter__(self) -> "RequestLease":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        # Resource release is intentionally in the context-manager finally path.
        self.release()


class RequestLimiter:
    """Per-key RPS and concurrency limiter using a monotonic clock.

    RPS is enforced as a minimum inter-acquisition interval.  The first
    acquisition for a key is immediate, and later acquisitions are spaced by
    ``1 / rps`` seconds; there is no token accumulation or implicit burst.
    Waiting is cooperative and bounded by a monotonic deadline.  The limiter
    is thread-safe, but it does not itself make an operation thread-safe.

    ``rps`` and ``max_concurrent`` are immutable after construction and are
    exposed for read-only inspection.  Changing limits requires a coordinated
    replacement mechanism that accounts for outstanding leases; replacing an
    instance by itself is not sufficient while leases from the old instance
    may still be active.
    """

    def __init__(
        self,
        *,
        rps: float,
        max_concurrent: int,
        clock: Callable[[], float] = time.monotonic,
        wait_slice: float = 0.05,
    ) -> None:
        self._validate_rps(rps)
        self._validate_concurrency(max_concurrent)
        if not callable(clock):
            raise InvalidLimit("clock must be callable")
        if isinstance(wait_slice, bool) or not isinstance(wait_slice, (int, float)):
            raise InvalidLimit("wait_slice must be a finite non-negative number")
        if not math.isfinite(wait_slice) or wait_slice <= 0:
            raise InvalidLimit("wait_slice must be positive and finite")

        self._rps = float(rps)
        self._max_concurrent = int(max_concurrent)
        self._clock = clock
        self._wait_slice = float(wait_slice)
        self._interval = 1.0 / self._rps
        self._condition = threading.Condition(threading.RLock())
        self._next_allowed: dict[str, float] = {}
        self._active: dict[str, int] = {}
        self._stopped = False

    @property
    def rps(self) -> float:
        """The configured requests-per-second limit (read-only)."""
        return self._rps

    @property
    def max_concurrent(self) -> int:
        """The configured per-key concurrency limit (read-only)."""
        return self._max_concurrent

    @staticmethod
    def _validate_rps(value: float) -> None:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise InvalidLimit("rps must be a positive finite number")
        if not math.isfinite(value) or value <= 0:
            raise InvalidLimit("rps must be a positive finite number")

    @staticmethod
    def _validate_concurrency(value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise InvalidLimit("max_concurrent must be a positive integer")

    @staticmethod
    def _validate_key(key: str) -> None:
        if not isinstance(key, str) or not key.strip():
            raise InvalidLimit("key must be a non-empty string")

    @staticmethod
    def _validate_timeout(timeout: float | None) -> None:
        if timeout is None:
            return
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise InvalidLimit("timeout must be None or a finite non-negative number")
        if not math.isfinite(timeout) or timeout < 0:
            raise InvalidLimit("timeout must be None or a finite non-negative number")

    def acquire(
        self,
        key: str,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> RequestLease:
        """Wait for and return a lease, or raise without consuming resources."""
        self._validate_key(key)
        self._validate_timeout(timeout)
        if cancel_event is not None and not callable(getattr(cancel_event, "is_set", None)):
            raise InvalidLimit("cancel_event must provide is_set()")

        start = self._clock()
        deadline = None if timeout is None else start + float(timeout)
        with self._condition:
            while True:
                if self._stopped:
                    raise EmergencyStopped("emergency stop is active")
                if cancel_event is not None and cancel_event.is_set():
                    raise RequestCancelled("request acquisition was cancelled")

                now = self._clock()
                active_for_key = self._active.get(key, 0)
                next_allowed = self._next_allowed.get(key, now)
                if active_for_key < self._max_concurrent and now >= next_allowed:
                    self._active[key] = active_for_key + 1
                    # Advance from the previous schedule to avoid burst after
                    # an overrun, while still allowing one immediate first call.
                    self._next_allowed[key] = max(now, next_allowed) + self._interval
                    return RequestLease(self, key)

                if deadline is not None and now >= deadline:
                    raise AcquireTimeout("request acquisition timed out")

                wait_for = self._wait_slice
                if active_for_key >= self._max_concurrent:
                    wait_for = self._wait_slice
                else:
                    wait_for = max(0.0, next_allowed - now)
                if deadline is not None:
                    wait_for = min(wait_for, max(0.0, deadline - now))
                self._condition.wait(wait_for)

    def reservation(self, key: str, *, timeout: float | None = None, cancel_event=None) -> RequestLease:
        """Context-manager spelling that guarantees release on exit."""
        return self.acquire(key, timeout=timeout, cancel_event=cancel_event)

    def _release(self, key: str) -> None:
        with self._condition:
            count = self._active.get(key, 0)
            if count <= 0:
                # A lease is idempotent, so this indicates misuse only if the
                # internal invariant was broken; never create negative counts.
                return
            if count == 1:
                del self._active[key]
            else:
                self._active[key] = count - 1
            self._condition.notify_all()

    def emergency_stop(self) -> int:
        """Stop new acquisitions and wake waiters; active leases must unwind."""
        with self._condition:
            self._stopped = True
            self._condition.notify_all()
            return sum(self._active.values())

    def reset_emergency_stop(self) -> None:
        """Re-enable acquisition only after every active lease was released."""
        with self._condition:
            if sum(self._active.values()):
                raise RuntimeError("cannot reset while leases are active")
            self._stopped = False
            self._condition.notify_all()

    @property
    def emergency_stopped(self) -> bool:
        with self._condition:
            return self._stopped

    @property
    def active_count(self) -> int:
        with self._condition:
            return sum(self._active.values())

    def active_for(self, key: str) -> int:
        self._validate_key(key)
        with self._condition:
            return self._active.get(key, 0)
