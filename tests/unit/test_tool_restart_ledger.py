"""Unit (Phase 5): the Tool Backend restart ledger records intent before the effect and result after.

A crash between intent and result is recorded as 'unknown' by recovery, never silently lost. The ledger
is separate from the simulation state, so a scenario reset does not erase it. restart_service is still
refused by the tool table, and the simulation state is unchanged by that refusal.
"""
import json
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from watchtower.simulation.service import STATUS_DOWN, SimulationState
from watchtower.tools import restart_effect
from watchtower.tools.backend import execute
from watchtower.tools.ledger import DEFAULT_LEDGER, RestartLedger
from watchtower.tools.restart_effect import perform_restart

NOW = "2026-12-18T12:00:00Z"
EXEC = secrets.token_hex(16)
APR = "apr-" + "a" * 32


class LedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state = SimulationState(self.root / "sim" / "state.json")
        self.state.break_service(NOW)  # service down, so a restart would have an effect
        self.ledger = RestartLedger(self.root / "ledger.sqlite3")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_intent_is_committed_before_the_effect_runs(self) -> None:
        seen = {}
        real_save = self.state.save

        def spy_save(data):
            seen["row"] = self.ledger.get(EXEC)  # the intent must already be on disk here
            return real_save(data)

        with mock.patch.object(self.state, "save", side_effect=spy_save):
            self.assertEqual(perform_restart(EXEC, APR, self.state, self.ledger), "executed")
        self.assertIsNotNone(seen["row"])
        self.assertIsNone(seen["row"]["result"])

    def test_successful_restart_records_executed_and_heals_state(self) -> None:
        self.assertEqual(perform_restart(EXEC, APR, self.state, self.ledger), "executed")
        self.assertEqual(self.ledger.get(EXEC)["result"], "executed")
        self.assertEqual(self.state.get()["status"], "healthy")

    def test_failed_effect_records_failed_and_does_not_raise(self) -> None:
        with mock.patch.object(self.state, "save", side_effect=OSError("disk gone")):
            self.assertEqual(perform_restart(EXEC, APR, self.state, self.ledger), "failed")
        self.assertEqual(self.ledger.get(EXEC)["result"], "failed")

    def test_crash_between_intent_and_result_is_recorded_as_unknown(self) -> None:
        # Simulate a crash: the intent is committed, then the process dies before any result.
        self.ledger.write_intent(EXEC, APR, "payment-worker", NOW)
        reopened = RestartLedger(self.root / "ledger.sqlite3")  # a new process
        self.assertEqual(reopened.recover("2026-12-18T12:05:00Z"), 1)
        row = reopened.get(EXEC)
        self.assertEqual((row["result"], row["recovered"]), ("unknown", 1))
        self.assertEqual(reopened.recover("2026-12-18T12:06:00Z"), 0)  # idempotent

    def test_unknown_is_never_written_as_a_normal_result(self) -> None:
        self.ledger.write_intent(EXEC, APR, "payment-worker", NOW)
        with self.assertRaises(ValueError):
            self.ledger.write_result(EXEC, "unknown", NOW)
        self.assertIsNone(self.ledger.get(EXEC)["result"])

    def test_result_without_an_open_intent_is_refused(self) -> None:
        with self.assertRaises(RuntimeError):
            self.ledger.write_result("never-started", "executed", NOW)

    def test_result_cannot_be_written_twice(self) -> None:
        perform_restart(EXEC, APR, self.state, self.ledger)
        with self.assertRaises(RuntimeError):
            self.ledger.write_result(EXEC, "failed", NOW)
        self.assertEqual(self.ledger.get(EXEC)["result"], "executed")

    def test_if_the_intent_cannot_be_written_the_effect_does_not_run(self) -> None:
        with mock.patch.object(self.ledger, "write_intent", side_effect=RuntimeError("db locked")), \
                mock.patch.object(self.state, "save") as save:
            with self.assertRaises(RuntimeError):
                perform_restart(EXEC, APR, self.state, self.ledger)
        save.assert_not_called()
        self.assertEqual(self.state.get()["status"], STATUS_DOWN)

    def test_scenario_reset_does_not_erase_the_ledger(self) -> None:
        perform_restart(EXEC, APR, self.state, self.ledger)
        self.state.reset(NOW)
        self.assertEqual(self.ledger.get(EXEC)["result"], "executed")

    def test_ledger_and_simulation_state_are_separate_files(self) -> None:
        self.assertNotEqual(self.ledger.path, self.state.state_file)
        self.assertNotIn("simulation", DEFAULT_LEDGER.parts)  # never inside the scenario-resettable state dir

    def test_restart_service_is_still_refused_by_the_tool_table(self) -> None:
        before = self.state.get()
        status, body = execute({"tool": "restart_service", "args": {
            "service": "payment-worker", "reason": "outage", "incident_id": "inc-1",
            "evidence_ref": "diag-1"}}, self.state)
        self.assertEqual((status, body["error"]["code"]), (403, "tool_disabled"))
        self.assertEqual(self.state.get(), before)  # no effect
        self.assertEqual(self.ledger.get(EXEC), None)  # no ledger write either


if __name__ == "__main__":
    unittest.main()
