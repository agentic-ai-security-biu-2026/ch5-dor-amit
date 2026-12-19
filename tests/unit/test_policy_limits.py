"""Unit: Layer 7 limits (watchtower/policy/limits.py) and their config and outcome mapping in server.py.

Uses a fake clock everywhere, so no test sleeps. No network, no real service.
"""
import secrets
import unittest

from watchtower.policy import limits
from watchtower.policy.limits import CircuitBreaker, TokenBucketLimiter, is_downstream_failure
from watchtower.policy.server import ConfigError, load_config, outcome_for


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class TokenBucketTests(unittest.TestCase):
    def test_burst_is_allowed_then_denied_with_retry_after(self) -> None:
        clock = FakeClock()
        bucket = TokenBucketLimiter(burst=3, refill_per_second=1.0, clock=clock)
        self.assertEqual([bucket.take("a")[0] for _ in range(3)], [True, True, True])
        allowed, retry_after = bucket.take("a")
        self.assertFalse(allowed)
        self.assertEqual(retry_after, 1)

    def test_refill_is_proportional_and_capped_at_burst(self) -> None:
        clock = FakeClock()
        bucket = TokenBucketLimiter(burst=2, refill_per_second=0.5, clock=clock)
        bucket.take("a")
        bucket.take("a")
        self.assertFalse(bucket.take("a")[0])
        clock.now += 2.0  # 0.5 tokens/s * 2 s = 1 token
        self.assertTrue(bucket.take("a")[0])
        self.assertFalse(bucket.take("a")[0])
        clock.now += 1000.0  # long idle time does not bank more than burst
        self.assertEqual([bucket.take("a")[0] for _ in range(3)], [True, True, False])

    def test_identities_are_independent(self) -> None:
        bucket = TokenBucketLimiter(burst=1, refill_per_second=0.001, clock=FakeClock())
        self.assertTrue(bucket.take("harness")[0])
        self.assertFalse(bucket.take("harness")[0])
        self.assertTrue(bucket.take("other")[0])

    def test_retry_after_is_at_least_one_second(self) -> None:
        clock = FakeClock()
        bucket = TokenBucketLimiter(burst=1, refill_per_second=10.0, clock=clock)
        bucket.take("a")
        allowed, retry_after = bucket.take("a")
        self.assertFalse(allowed)
        self.assertEqual(retry_after, 1)


class CircuitBreakerTests(unittest.TestCase):
    def make(self, threshold=3, cooldown=30.0):
        clock = FakeClock()
        return CircuitBreaker(threshold=threshold, cooldown_seconds=cooldown, clock=clock), clock

    def test_opens_after_threshold_consecutive_failures(self) -> None:
        breaker, _ = self.make(threshold=3)
        for _ in range(2):
            self.assertTrue(breaker.allow()[0])
            breaker.record(failure=True)
        self.assertEqual(breaker.state, CircuitBreaker.CLOSED)
        self.assertTrue(breaker.allow()[0])
        breaker.record(failure=True)
        self.assertEqual(breaker.state, CircuitBreaker.OPEN)
        allowed, retry_after = breaker.allow()
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)

    def test_success_resets_the_consecutive_count(self) -> None:
        breaker, _ = self.make(threshold=3)
        breaker.allow()
        breaker.record(failure=True)
        breaker.allow()
        breaker.record(failure=True)
        breaker.allow()
        breaker.record(failure=False)
        breaker.allow()
        breaker.record(failure=True)
        breaker.allow()
        breaker.record(failure=True)
        self.assertEqual(breaker.state, CircuitBreaker.CLOSED)

    def test_half_open_allows_exactly_one_trial_then_success_closes(self) -> None:
        breaker, clock = self.make(threshold=1, cooldown=30.0)
        breaker.allow()
        breaker.record(failure=True)
        self.assertFalse(breaker.allow()[0])
        clock.now += 30.0
        self.assertTrue(breaker.allow()[0])  # the single trial
        self.assertEqual(breaker.state, CircuitBreaker.HALF_OPEN)
        self.assertFalse(breaker.allow()[0])  # everyone else refused while the trial is in flight
        breaker.record(failure=False)
        self.assertEqual(breaker.state, CircuitBreaker.CLOSED)
        self.assertTrue(breaker.allow()[0])

    def test_half_open_failure_reopens_for_a_full_cooldown(self) -> None:
        breaker, clock = self.make(threshold=1, cooldown=30.0)
        breaker.allow()
        breaker.record(failure=True)
        clock.now += 30.0
        self.assertTrue(breaker.allow()[0])
        breaker.record(failure=True)
        self.assertEqual(breaker.state, CircuitBreaker.OPEN)
        clock.now += 29.0
        self.assertFalse(breaker.allow()[0])
        clock.now += 1.0
        self.assertTrue(breaker.allow()[0])

    def test_is_downstream_failure_counts_only_5xx(self) -> None:
        self.assertTrue(is_downstream_failure(500))
        self.assertTrue(is_downstream_failure(502))
        self.assertTrue(is_downstream_failure(503))
        self.assertFalse(is_downstream_failure(200))
        self.assertFalse(is_downstream_failure(403))  # Policy or downstream denial is not a failure
        self.assertFalse(is_downstream_failure(404))  # backend 4xx is not a failure


class OutcomeMappingTests(unittest.TestCase):
    def test_layer7_refusals_are_denied_not_unknown(self) -> None:
        self.assertEqual(outcome_for(429, {"ok": False, "error": {"code": "rate_limited"}}), "DENIED")
        self.assertEqual(outcome_for(503, {"ok": False, "error": {"code": "circuit_open"}}), "DENIED")

    def test_gateway_503_is_still_unknown(self) -> None:
        self.assertEqual(outcome_for(503, {"ok": False, "error": {"code": "gateway_unavailable"}}), "UNKNOWN")
        self.assertEqual(outcome_for(503, {"ok": False}), "UNKNOWN")

    def test_429_without_layer7_code_is_rejected(self) -> None:
        self.assertEqual(outcome_for(429, {"ok": False, "error": {"code": "other"}}), "REJECTED")


class ConfigTests(unittest.TestCase):
    def env(self, **extra):
        return {"WATCHTOWER_TOKEN_HARNESS": secrets.token_hex(32),
                "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": secrets.token_hex(32), **extra}

    def test_defaults(self) -> None:
        cfg = load_config(self.env())
        self.assertEqual(cfg["rate_limit"], {"burst": 20, "refill_per_second": 1.0})
        self.assertEqual(cfg["breaker"], {"threshold": 5, "cooldown_seconds": 30.0})

    def test_overrides_are_read(self) -> None:
        cfg = load_config(self.env(POLICY_RATE_LIMIT_BURST="7", POLICY_RATE_LIMIT_PER_SECOND="2.5",
                                   POLICY_BREAKER_THRESHOLD="4", POLICY_BREAKER_COOLDOWN_SECONDS="12"))
        self.assertEqual(cfg["rate_limit"], {"burst": 7, "refill_per_second": 2.5})
        self.assertEqual(cfg["breaker"], {"threshold": 4, "cooldown_seconds": 12.0})

    def test_bad_values_fail_at_startup(self) -> None:
        bad = [
            {"POLICY_RATE_LIMIT_BURST": "0"},
            {"POLICY_RATE_LIMIT_BURST": "many"},
            {"POLICY_RATE_LIMIT_BURST": "1.5"},
            {"POLICY_RATE_LIMIT_PER_SECOND": "0"},
            {"POLICY_RATE_LIMIT_PER_SECOND": "-1"},
            {"POLICY_RATE_LIMIT_PER_SECOND": "nan"},
            {"POLICY_RATE_LIMIT_PER_SECOND": "inf"},
            {"POLICY_BREAKER_THRESHOLD": "0"},
            {"POLICY_BREAKER_COOLDOWN_SECONDS": "-5"},
            {"POLICY_BREAKER_COOLDOWN_SECONDS": "soon"},
        ]
        for extra in bad:
            with self.subTest(extra=extra), self.assertRaises(ConfigError):
                load_config(self.env(**extra))

    def test_empty_value_means_default(self) -> None:
        cfg = load_config(self.env(POLICY_RATE_LIMIT_BURST="  "))
        self.assertEqual(cfg["rate_limit"]["burst"], 20)


if __name__ == "__main__":
    unittest.main()
