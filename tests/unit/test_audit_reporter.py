"""Unit tests for the transport-independent bounded audit reporter (fake sinks only).

Synchronisation uses Events/Barriers; the few wall-clock bounds are deliberately
generous and only prove "does not block", never exact timing.
"""
from __future__ import annotations

import contextlib
import io
import threading
import time
import unittest

from watchtower.agent.audit_reporter import (
    MAX_CLOSE_DEADLINE_SECONDS,
    AuditReporter,
    BoundedQueueReporter,
    NoOpReporter,
    ReporterConfigError,
    ReporterStats,
    ReportSink,
)

GENEROUS_SECONDS = 5.0


class RecordingSink:
    def __init__(self) -> None:
        self.items: list[object] = []
        self.threads: set[str] = set()

    def deliver(self, item: object) -> None:
        self.items.append(item)
        self.threads.add(threading.current_thread().name)


class BlockingSink:
    """Blocks inside deliver until released."""

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        self.items: list[object] = []

    def deliver(self, item: object) -> None:
        self.entered.set()
        self.release.wait(timeout=30)
        self.items.append(item)


class RaisingSink:
    """Raises the given exception for the first ``fail_first`` calls, then records."""

    def __init__(self, exc: BaseException, fail_first: int = 1) -> None:
        self.exc = exc
        self.fail_first = fail_first
        self.calls = 0
        self.items: list[object] = []

    def deliver(self, item: object) -> None:
        self.calls += 1
        if self.calls <= self.fail_first:
            raise self.exc
        self.items.append(item)


def assert_invariant(test: unittest.TestCase, stats: ReporterStats) -> None:
    test.assertEqual(
        stats.submitted,
        stats.delivered + stats.failed + stats.abandoned + stats.pending,
        msg=repr(stats),
    )


def wait_until(predicate, timeout: float = GENEROUS_SECONDS) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


class ConfigTests(unittest.TestCase):
    def test_rejects_bad_sink(self) -> None:
        with self.assertRaises(ReporterConfigError):
            BoundedQueueReporter(object())  # type: ignore[arg-type]

    def test_rejects_bad_queue_size(self) -> None:
        for bad in (0, -1, True, 1.5, "4"):
            with self.subTest(bad=bad), self.assertRaises(ReporterConfigError):
                BoundedQueueReporter(RecordingSink(), max_queue_size=bad)  # type: ignore[arg-type]

    def test_rejects_bad_deadline_without_closing(self) -> None:
        sink = RecordingSink()
        reporter = BoundedQueueReporter(sink)
        for bad in (-1, float("nan"), float("inf"), True, "1", 1e12):
            with self.subTest(bad=bad), self.assertRaises(ReporterConfigError):
                reporter.close(bad)  # type: ignore[arg-type]
        # F2: validation failures must not leave the reporter half-closed.
        self.assertTrue(reporter.submit("still-usable"))
        stats = reporter.close(GENEROUS_SECONDS)
        self.assertEqual(sink.items, ["still-usable"])
        self.assertEqual(stats.dropped_closed, 0)

    def test_oversized_deadline_regression_1e12(self) -> None:
        reporter = BoundedQueueReporter(RecordingSink())
        with self.assertRaises(ReporterConfigError):
            reporter.close(1e12)
        self.assertEqual(reporter.stats().dropped_closed, 0)
        self.assertTrue(reporter.submit(1))
        reporter.close(GENEROUS_SECONDS)

    def test_timeout_max_is_accepted_on_idle_reporter(self) -> None:
        reporter = BoundedQueueReporter(RecordingSink())
        stats = reporter.close(MAX_CLOSE_DEADLINE_SECONDS)
        self.assertEqual(stats.abandoned, 0)

    def test_protocol_conformance(self) -> None:
        self.assertIsInstance(RecordingSink(), ReportSink)
        self.assertIsInstance(NoOpReporter(), AuditReporter)
        reporter = BoundedQueueReporter(RecordingSink())
        self.assertIsInstance(reporter, AuditReporter)
        reporter.close(GENEROUS_SECONDS)


class NoOpTests(unittest.TestCase):
    def test_noop_discards(self) -> None:
        reporter = NoOpReporter()
        self.assertFalse(reporter.submit({"a": 1}))
        self.assertEqual(reporter.stats(), ReporterStats())
        self.assertEqual(reporter.close(0.1), ReporterStats())

    def test_noop_validates_deadline(self) -> None:
        for bad in (-1, 1e12):
            with self.subTest(bad=bad), self.assertRaises(ReporterConfigError):
                NoOpReporter().close(bad)


class DeliveryTests(unittest.TestCase):
    def test_delivers_in_order_on_worker_thread(self) -> None:
        sink = RecordingSink()
        reporter = BoundedQueueReporter(sink, thread_name="wt-test-worker")
        for i in range(5):
            self.assertTrue(reporter.submit(i))
        stats = reporter.close(GENEROUS_SECONDS)
        self.assertEqual(sink.items, [0, 1, 2, 3, 4])
        self.assertEqual(sink.threads, {"wt-test-worker"})
        self.assertEqual((stats.submitted, stats.delivered, stats.abandoned), (5, 5, 0))
        self.assertEqual(stats.pending, 0)
        assert_invariant(self, stats)

    def test_worker_is_daemon(self) -> None:
        reporter = BoundedQueueReporter(RecordingSink())
        self.assertTrue(reporter._worker.daemon)  # noqa: SLF001
        reporter.close(GENEROUS_SECONDS)

    def test_submit_after_close_is_rejected_and_counted(self) -> None:
        sink = RecordingSink()
        reporter = BoundedQueueReporter(sink)
        reporter.close(GENEROUS_SECONDS)
        self.assertFalse(reporter.submit("late"))
        self.assertEqual(reporter.stats().dropped_closed, 1)
        self.assertEqual(sink.items, [])

    def test_sequential_close_is_idempotent(self) -> None:
        reporter = BoundedQueueReporter(RecordingSink())
        reporter.submit("x")
        first = reporter.close(GENEROUS_SECONDS)
        second = reporter.close(GENEROUS_SECONDS)
        self.assertEqual(first, second)


class QueueFullAndCapacityTests(unittest.TestCase):
    def test_full_queue_drops_without_blocking(self) -> None:
        sink = BlockingSink()
        reporter = BoundedQueueReporter(sink, max_queue_size=2)
        try:
            self.assertTrue(reporter.submit("in-flight"))
            self.assertTrue(sink.entered.wait(GENEROUS_SECONDS))
            self.assertTrue(reporter.submit("q1"))
            self.assertTrue(reporter.submit("q2"))
            started = time.monotonic()
            results = [reporter.submit(f"over-{i}") for i in range(50)]
            elapsed = time.monotonic() - started
            self.assertFalse(any(results))
            self.assertLess(elapsed, GENEROUS_SECONDS)  # generous: proves non-blocking only
            self.assertEqual(reporter.stats().dropped_full, 50)
        finally:
            sink.release.set()
            reporter.close(GENEROUS_SECONDS)

    def test_effective_capacity_is_queue_size_plus_one_in_flight(self) -> None:
        # F6: max_queue_size queued items plus at most one in-flight item.
        sink = BlockingSink()
        reporter = BoundedQueueReporter(sink, max_queue_size=3)
        try:
            self.assertTrue(reporter.submit("in-flight"))
            self.assertTrue(sink.entered.wait(GENEROUS_SECONDS))
            accepted = [reporter.submit(i) for i in range(10)]
            self.assertEqual(sum(accepted), 3)
            stats = reporter.stats()
            self.assertEqual(stats.pending, 4)  # 3 queued + 1 in flight
            self.assertEqual(stats.submitted, 4)
            assert_invariant(self, stats)
        finally:
            sink.release.set()
            reporter.close(GENEROUS_SECONDS)


class SinkFailureTests(unittest.TestCase):
    def test_exception_is_counted_and_worker_survives(self) -> None:
        sink = RaisingSink(RuntimeError("secret-canary-in-error-text"), fail_first=2)
        reporter = BoundedQueueReporter(sink)
        for i in range(4):
            reporter.submit(i)
        stats = reporter.close(GENEROUS_SECONDS)
        self.assertEqual(sink.items, [2, 3])
        self.assertEqual((stats.failed, stats.delivered), (2, 2))
        self.assertNotIn("secret-canary", repr(stats))
        assert_invariant(self, stats)

    def test_base_exceptions_do_not_kill_worker(self) -> None:
        # F1: SystemExit / KeyboardInterrupt from a sink are contained at the sink boundary.
        for exc in (SystemExit("exit-canary"), KeyboardInterrupt("kbd-canary"), GeneratorExit()):
            with self.subTest(exc=type(exc).__name__):
                sink = RaisingSink(exc, fail_first=1)
                reporter = BoundedQueueReporter(sink)
                self.assertTrue(reporter.submit("poison"))
                self.assertTrue(reporter.submit("after"))
                stats = reporter.close(GENEROUS_SECONDS)
                self.assertEqual(sink.items, ["after"])
                self.assertEqual((stats.failed, stats.delivered), (1, 1))
                self.assertEqual(stats.rejected_worker_dead, 0)
                assert_invariant(self, stats)

    def test_base_exception_after_failure_next_submit_is_processed(self) -> None:
        sink = RaisingSink(SystemExit(3), fail_first=1)
        reporter = BoundedQueueReporter(sink)
        reporter.submit("poison")
        self.assertTrue(wait_until(lambda: reporter.stats().failed == 1))
        self.assertTrue(reporter.submit("next"))
        self.assertTrue(wait_until(lambda: reporter.stats().delivered == 1))
        reporter.close(GENEROUS_SECONDS)
        self.assertEqual(sink.items, ["next"])

    def test_no_stdout_stderr_or_thread_excepthook_output(self) -> None:
        hook_calls: list[object] = []
        original_hook = threading.excepthook
        threading.excepthook = lambda args: hook_calls.append(args)  # type: ignore[assignment]
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                reporter = BoundedQueueReporter(RaisingSink(SystemExit("leak-canary"), fail_first=2))
                reporter.submit(1)
                reporter.submit(2)
                reporter.close(GENEROUS_SECONDS)
        finally:
            threading.excepthook = original_hook
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(hook_calls, [])

    def test_dead_worker_is_explicitly_rejected_not_silently_accepted(self) -> None:
        class DyingWorkerReporter(BoundedQueueReporter):
            def _loop(self) -> None:
                raise RuntimeError("unexpected worker failure")

        reporter = DyingWorkerReporter(RecordingSink())
        reporter._worker.join(timeout=GENEROUS_SECONDS)  # noqa: SLF001
        self.assertFalse(reporter._worker.is_alive())  # noqa: SLF001
        self.assertFalse(reporter.submit("x"))
        self.assertFalse(reporter.submit("y"))
        stats = reporter.close(GENEROUS_SECONDS)
        self.assertEqual(stats.rejected_worker_dead, 2)
        self.assertEqual(stats.submitted, 0)
        assert_invariant(self, stats)


class HangingSinkTests(unittest.TestCase):
    def test_enqueue_never_blocks_with_hanging_sink(self) -> None:
        sink = BlockingSink()
        reporter = BoundedQueueReporter(sink, max_queue_size=8)
        try:
            reporter.submit("first")
            self.assertTrue(sink.entered.wait(GENEROUS_SECONDS))
            started = time.monotonic()
            for i in range(5):
                self.assertTrue(reporter.submit(i))
            self.assertLess(time.monotonic() - started, GENEROUS_SECONDS)
        finally:
            sink.release.set()
            reporter.close(GENEROUS_SECONDS)

    def test_stats_and_submit_not_blocked_by_hanging_sink(self) -> None:
        sink = BlockingSink()
        reporter = BoundedQueueReporter(sink)
        done = threading.Event()

        def probe() -> None:
            reporter.submit("a")
            reporter.stats()
            done.set()

        try:
            reporter.submit("first")
            self.assertTrue(sink.entered.wait(GENEROUS_SECONDS))
            thread = threading.Thread(target=probe, daemon=True)
            thread.start()
            self.assertTrue(done.wait(GENEROUS_SECONDS))
        finally:
            sink.release.set()
            reporter.close(GENEROUS_SECONDS)

    def test_timed_out_close_separates_abandoned_from_in_flight(self) -> None:
        # F4: queued items are abandoned; the running call is NOT abandoned.
        sink = BlockingSink()
        reporter = BoundedQueueReporter(sink, max_queue_size=8)
        reporter.submit("in-flight")
        self.assertTrue(sink.entered.wait(GENEROUS_SECONDS))
        reporter.submit("q1")
        reporter.submit("q2")
        stats = reporter.close(0.05)
        self.assertEqual(stats.abandoned, 2)
        self.assertEqual(stats.in_flight_at_deadline, 1)
        self.assertEqual(stats.pending, 1)
        self.assertEqual(stats.delivered, 0)
        assert_invariant(self, stats)
        # The in-flight call later completes and is counted exactly once, as delivered.
        sink.release.set()
        self.assertTrue(wait_until(lambda: reporter.stats().delivered == 1))
        final = reporter.stats()
        self.assertEqual((final.abandoned, final.pending, final.failed), (2, 0, 0))
        assert_invariant(self, final)
        reporter._worker.join(timeout=GENEROUS_SECONDS)  # noqa: SLF001
        self.assertFalse(reporter._worker.is_alive())  # noqa: SLF001

    def test_no_unstarted_item_begins_delivery_after_timed_out_close(self) -> None:
        # F3: after abort, queued items never start, even once the hung call returns.
        sink = BlockingSink()
        reporter = BoundedQueueReporter(sink, max_queue_size=8)
        reporter.submit("in-flight")
        self.assertTrue(sink.entered.wait(GENEROUS_SECONDS))
        for i in range(5):
            reporter.submit(f"queued-{i}")
        reporter.close(0.0)
        sink.release.set()
        reporter._worker.join(timeout=GENEROUS_SECONDS)  # noqa: SLF001
        self.assertFalse(reporter._worker.is_alive())  # noqa: SLF001
        self.assertEqual(sink.items, ["in-flight"])
        final = reporter.stats()
        self.assertEqual(final.abandoned, 5)
        assert_invariant(self, final)

    def test_abort_wins_over_pending_dequeue_deterministically(self) -> None:
        # F3: hold the reporter's condition so the worker cannot dequeue, abort under that
        # same lock, then release. The worker must observe the abort and deliver nothing.
        sink = RecordingSink()
        reporter = BoundedQueueReporter(sink, max_queue_size=8)
        with reporter._cond:  # noqa: SLF001
            reporter._queue.extend(["a", "b"])  # noqa: SLF001
            reporter._submitted += 2  # noqa: SLF001
            reporter._abort_locked()  # noqa: SLF001
        reporter._worker.join(timeout=GENEROUS_SECONDS)  # noqa: SLF001
        self.assertFalse(reporter._worker.is_alive())  # noqa: SLF001
        self.assertEqual(sink.items, [])
        stats = reporter.stats()
        self.assertEqual(stats.abandoned, 2)
        assert_invariant(self, stats)

    def test_dequeue_and_in_flight_accounting_is_atomic(self) -> None:
        # F4: pending must never read 0 while an accepted item is neither queued nor running.
        sink = RecordingSink()
        reporter = BoundedQueueReporter(sink, max_queue_size=64)
        stop = threading.Event()
        violations: list[ReporterStats] = []

        def watcher() -> None:
            while not stop.is_set():
                snap = reporter.stats()
                if snap.submitted != snap.delivered + snap.failed + snap.abandoned + snap.pending:
                    violations.append(snap)

        thread = threading.Thread(target=watcher, daemon=True)
        thread.start()
        for i in range(2000):
            reporter.submit(i)
        reporter.close(GENEROUS_SECONDS)
        stop.set()
        thread.join(timeout=GENEROUS_SECONDS)
        self.assertEqual(violations, [])

    def test_zero_deadline_returns_with_hung_sink(self) -> None:
        sink = BlockingSink()
        reporter = BoundedQueueReporter(sink)
        try:
            reporter.submit("x")
            self.assertTrue(sink.entered.wait(GENEROUS_SECONDS))
            stats = reporter.close(0.0)
            self.assertEqual(stats.in_flight_at_deadline, 1)
        finally:
            sink.release.set()

    def test_close_flushes_when_sink_is_slow_but_finite(self) -> None:
        gate = threading.Event()

        class GatedSink:
            def __init__(self) -> None:
                self.items: list[object] = []

            def deliver(self, item: object) -> None:
                gate.wait(timeout=GENEROUS_SECONDS)
                self.items.append(item)

        sink = GatedSink()
        reporter = BoundedQueueReporter(sink)
        for i in range(5):
            reporter.submit(i)
        gate.set()
        stats = reporter.close(GENEROUS_SECONDS * 2)
        self.assertEqual(sink.items, [0, 1, 2, 3, 4])
        self.assertEqual((stats.abandoned, stats.in_flight_at_deadline), (0, 0))
        assert_invariant(self, stats)


class ConcurrentCloseTests(unittest.TestCase):
    def test_concurrent_closes_all_wait_and_agree(self) -> None:
        sink = RecordingSink()
        reporter = BoundedQueueReporter(sink, max_queue_size=64)
        for i in range(50):
            reporter.submit(i)
        barrier = threading.Barrier(4)
        results: list[ReporterStats] = []
        lock = threading.Lock()

        def closer() -> None:
            barrier.wait(timeout=GENEROUS_SECONDS)
            stats = reporter.close(GENEROUS_SECONDS * 2)
            with lock:
                results.append(stats)

        threads = [threading.Thread(target=closer) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=GENEROUS_SECONDS * 3)
        self.assertEqual(len(results), 4)
        for stats in results:
            self.assertEqual(stats.delivered, 50)
            self.assertEqual(stats.pending, 0)
            assert_invariant(self, stats)

    def test_second_close_waits_for_worker_termination(self) -> None:
        # F5: a later close() with a longer deadline waits for the worker, not just returns.
        sink = BlockingSink()
        reporter = BoundedQueueReporter(sink)
        reporter.submit("in-flight")
        self.assertTrue(sink.entered.wait(GENEROUS_SECONDS))
        first = reporter.close(0.0)  # short deadline: aborts, sink still hung
        self.assertEqual(first.in_flight_at_deadline, 1)

        started = threading.Event()
        finished = threading.Event()
        result: list[ReporterStats] = []

        def second_closer() -> None:
            started.set()
            result.append(reporter.close(GENEROUS_SECONDS * 2))
            finished.set()

        thread = threading.Thread(target=second_closer, daemon=True)
        thread.start()
        self.assertTrue(started.wait(GENEROUS_SECONDS))
        self.assertFalse(finished.wait(0.2))  # still waiting: worker is hung in the sink
        sink.release.set()
        self.assertTrue(finished.wait(GENEROUS_SECONDS))
        self.assertEqual(result[0].delivered, 1)
        self.assertEqual(result[0].pending, 0)

    def test_concurrent_close_deadlines_are_independent_and_bounded(self) -> None:
        sink = BlockingSink()
        reporter = BoundedQueueReporter(sink)
        reporter.submit("in-flight")
        self.assertTrue(sink.entered.wait(GENEROUS_SECONDS))
        long_done = threading.Event()

        def long_closer() -> None:
            reporter.close(GENEROUS_SECONDS * 4)
            long_done.set()

        thread = threading.Thread(target=long_closer, daemon=True)
        thread.start()
        short = reporter.close(0.05)  # returns on its own short deadline despite the long closer
        self.assertEqual(short.in_flight_at_deadline, 1)
        self.assertFalse(long_done.is_set())
        sink.release.set()
        self.assertTrue(long_done.wait(GENEROUS_SECONDS))


class ConcurrentSubmitTests(unittest.TestCase):
    def test_concurrent_submitters_account_for_every_item(self) -> None:
        sink = RecordingSink()
        reporter = BoundedQueueReporter(sink, max_queue_size=16)
        accepted: list[bool] = []
        lock = threading.Lock()
        barrier = threading.Barrier(4)

        def producer() -> None:
            barrier.wait(timeout=GENEROUS_SECONDS)
            for i in range(100):
                ok = reporter.submit(i)
                with lock:
                    accepted.append(ok)

        threads = [threading.Thread(target=producer) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=GENEROUS_SECONDS * 2)
        stats = reporter.close(GENEROUS_SECONDS * 2)
        self.assertEqual(len(accepted), 400)
        self.assertEqual(stats.submitted + stats.dropped_full, 400)
        self.assertEqual(stats.delivered, stats.submitted)
        self.assertEqual(len(sink.items), stats.delivered)
        assert_invariant(self, stats)


if __name__ == "__main__":
    unittest.main()
