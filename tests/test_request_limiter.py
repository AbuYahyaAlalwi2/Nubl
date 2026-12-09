"""Coverage for the local request reservation gate."""
from __future__ import annotations

import threading
import time

import pytest

from nubl.core.request_limiter import (
    AcquireTimeout,
    EmergencyStopped,
    InvalidLimit,
    RequestCancelled,
    RequestLimiter,
)


class FakeClock:
    def __init__(self) -> None:
        self.value = 100.0

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def test_first_acquisition_is_immediate_and_rate_has_no_burst() -> None:
    clock = FakeClock()
    limiter = RequestLimiter(rps=2, max_concurrent=3, clock=clock)

    first = limiter.acquire("capability-a")
    assert limiter.active_for("capability-a") == 1
    first.release()

    with pytest.raises(AcquireTimeout):
        limiter.acquire("capability-a", timeout=0)

    clock.advance(0.5)
    second = limiter.acquire("capability-a", timeout=0)
    second.release()
    assert limiter.active_count == 0


def test_limits_are_read_only_and_rate_behavior_remains_immutable() -> None:
    clock = FakeClock()
    limiter = RequestLimiter(rps=2, max_concurrent=1, clock=clock)

    assert limiter.rps == 2.0
    assert limiter.max_concurrent == 1
    with pytest.raises(AttributeError):
        limiter.rps = 10  # type: ignore[misc]
    with pytest.raises(AttributeError):
        limiter.max_concurrent = 10  # type: ignore[misc]

    first = limiter.acquire("capability")
    first.release()
    with pytest.raises(AcquireTimeout):
        limiter.acquire("capability", timeout=0)
    clock.advance(0.5)
    second = limiter.acquire("capability", timeout=0)
    second.release()


def test_concurrency_limit_remains_immutable_while_lease_is_active() -> None:
    limiter = RequestLimiter(rps=100, max_concurrent=1)
    holder = limiter.acquire("capability")

    with pytest.raises(AttributeError):
        limiter.max_concurrent = 2  # type: ignore[misc]
    with pytest.raises(AcquireTimeout):
        limiter.acquire("capability", timeout=0)

    holder.release()


def test_concurrency_is_per_key_and_release_is_idempotent() -> None:
    limiter = RequestLimiter(rps=100, max_concurrent=1)
    first = limiter.acquire("a")
    # A different authorization key has its own concurrency reservation.
    other = limiter.acquire("b")
    assert limiter.active_count == 2

    first.release()
    first.release()
    assert limiter.active_for("a") == 0
    assert limiter.active_for("b") == 1
    other.release()
    assert limiter.active_count == 0


def test_context_manager_releases_after_exception() -> None:
    clock = FakeClock()
    limiter = RequestLimiter(rps=100, max_concurrent=1, clock=clock)

    with pytest.raises(RuntimeError):
        with limiter.reservation("capability"):
            assert limiter.active_count == 1
            raise RuntimeError("operation failed")

    assert limiter.active_count == 0
    clock.advance(0.01)
    lease = limiter.acquire("capability", timeout=0)
    lease.release()


def test_zero_timeout_is_nonblocking_but_can_take_free_slot() -> None:
    limiter = RequestLimiter(rps=100, max_concurrent=1)
    lease = limiter.acquire("capability", timeout=0)
    with pytest.raises(AcquireTimeout):
        limiter.acquire("capability", timeout=0)
    lease.release()


def test_waiter_can_be_cancelled_without_consuming_capacity() -> None:
    limiter = RequestLimiter(rps=100, max_concurrent=1)
    holder = limiter.acquire("capability")
    cancelled = threading.Event()
    result: list[BaseException] = []

    def waiter() -> None:
        try:
            limiter.acquire("capability", timeout=2, cancel_event=cancelled)
        except BaseException as exc:  # assert the exact cooperative failure below
            result.append(exc)

    thread = threading.Thread(target=waiter)
    thread.start()
    time.sleep(0.03)
    cancelled.set()
    thread.join(1)
    holder.release()

    assert not thread.is_alive()
    assert len(result) == 1 and isinstance(result[0], RequestCancelled)
    assert limiter.active_count == 0


def test_emergency_stop_wakes_waiters_and_requires_release_before_reset() -> None:
    limiter = RequestLimiter(rps=100, max_concurrent=1)
    holder = limiter.acquire("capability")
    result: list[BaseException] = []

    def waiter() -> None:
        try:
            limiter.acquire("capability", timeout=2)
        except BaseException as exc:
            result.append(exc)

    thread = threading.Thread(target=waiter)
    thread.start()
    time.sleep(0.03)
    assert limiter.emergency_stop() == 1
    thread.join(1)

    assert not thread.is_alive()
    assert len(result) == 1 and isinstance(result[0], EmergencyStopped)
    with pytest.raises(RuntimeError):
        limiter.reset_emergency_stop()

    holder.release()
    limiter.reset_emergency_stop()
    lease = limiter.acquire("capability", timeout=0)
    lease.release()


def test_timeout_is_bounded_and_does_not_leave_reservation() -> None:
    limiter = RequestLimiter(rps=100, max_concurrent=1)
    holder = limiter.acquire("capability")
    started = time.monotonic()
    with pytest.raises(AcquireTimeout):
        limiter.acquire("capability", timeout=0.08)
    elapsed = time.monotonic() - started
    holder.release()
    assert elapsed < 0.5
    assert limiter.active_count == 0


def test_invalid_limits_and_arguments_fail_closed() -> None:
    for kwargs in (
        {"rps": 0, "max_concurrent": 1},
        {"rps": -1, "max_concurrent": 1},
        {"rps": float("inf"), "max_concurrent": 1},
        {"rps": 1, "max_concurrent": 0},
        {"rps": 1, "max_concurrent": True},
        {"rps": 1, "max_concurrent": 1, "wait_slice": 0},
    ):
        with pytest.raises(InvalidLimit):
            RequestLimiter(**kwargs)

    limiter = RequestLimiter(rps=1, max_concurrent=1)
    for key in ("", "   ", None, 42):
        with pytest.raises(InvalidLimit):
            limiter.acquire(key)  # type: ignore[arg-type]
    with pytest.raises(InvalidLimit):
        limiter.acquire("x", timeout=-1)
    with pytest.raises(InvalidLimit):
        limiter.acquire("x", cancel_event=object())


def test_emergency_stop_does_not_claim_to_cancel_active_operation() -> None:
    limiter = RequestLimiter(rps=100, max_concurrent=1)
    lease = limiter.acquire("capability")
    assert limiter.emergency_stop() == 1
    # The owner still has to unwind its operation and release in finally.
    assert limiter.active_count == 1
    lease.release()
    assert limiter.active_count == 0
