import json
import tempfile
import unittest
from pathlib import Path

from watchtower.simulation.service import (
    SERVICE_NAME,
    STATUS_DOWN,
    STATUS_HEALTHY,
    SimulationState,
)


class SimulationStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_file = Path(self._tmp.name) / "state.json"
        self.state = SimulationState(self.state_file)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_missing_state_file_reads_as_healthy(self) -> None:
        data = self.state.get()
        self.assertEqual(data["service"], SERVICE_NAME)
        self.assertEqual(data["status"], STATUS_HEALTHY)

    def test_break_then_reset(self) -> None:
        self.assertEqual(self.state.break_service()["status"], STATUS_DOWN)
        self.assertEqual(self.state.get()["status"], STATUS_DOWN)
        self.assertEqual(self.state.reset()["status"], STATUS_HEALTHY)
        self.assertEqual(self.state.get()["status"], STATUS_HEALTHY)

    def test_unknown_status_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.state.set_status("degraded")
        self.assertFalse(self.state_file.exists())

    def test_corrupt_state_is_rejected_not_silently_healthy(self) -> None:
        self.state_file.write_text(json.dumps({"service": "other", "status": "down"}))
        with self.assertRaises(ValueError):
            self.state.get()

    def test_wrong_status_value_in_file_is_rejected(self) -> None:
        self.state_file.write_text(json.dumps({"service": SERVICE_NAME, "status": "maybe"}))
        with self.assertRaises(ValueError):
            self.state.get()


if __name__ == "__main__":
    unittest.main()


class SaveDurabilityTests(unittest.TestCase):
    """Phase 6: the snapshot is fsynced before the rename, so a crash leaves a complete old or new file."""

    def test_save_fsyncs_the_temp_file_before_the_rename(self) -> None:
        import os
        import tempfile
        from pathlib import Path
        from unittest import mock

        from watchtower.simulation.service import SimulationState

        calls: list[str] = []
        real_fsync, real_replace = os.fsync, os.replace

        def spy_fsync(fd):
            calls.append("fsync")
            return real_fsync(fd)

        def spy_replace(src, dst):
            calls.append("replace")
            return real_replace(src, dst)

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("watchtower.simulation.service.os.fsync", side_effect=spy_fsync), \
                mock.patch("watchtower.simulation.service.os.replace", side_effect=spy_replace):
            state = SimulationState(Path(tmp) / "state.json")
            state.reset(now="2026-12-18T12:00:00Z")
            self.assertTrue(calls and calls[0] == "fsync" and "replace" in calls)
            self.assertLess(calls.index("fsync"), calls.index("replace"))
            self.assertEqual(state.get()["status"], "healthy")

    def test_snapshot_round_trips_after_durable_write(self) -> None:
        import tempfile
        from pathlib import Path

        from watchtower.simulation.service import SimulationState

        with tempfile.TemporaryDirectory() as tmp:
            state = SimulationState(Path(tmp) / "state.json")
            state.set_status("down")
            self.assertEqual(SimulationState(Path(tmp) / "state.json").get()["status"], "down")
