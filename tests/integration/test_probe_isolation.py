"""Integration: the probe stack never touches the real simulation state, and cleans up after itself."""
import hashlib
import secrets
import unittest
from pathlib import Path

from tests.probes import run_probes as rp
from watchtower.simulation.service import SimulationState

REAL_STATE = SimulationState().state_file


def real_state_hash() -> str:
    if not REAL_STATE.exists():
        return "absent"
    return hashlib.sha256(REAL_STATE.read_bytes()).hexdigest()


class ProbeIsolationTests(unittest.TestCase):
    def test_stack_uses_an_isolated_state_and_removes_it_afterwards(self) -> None:
        before = real_state_hash()
        tokens = {"HARNESS": secrets.token_hex(32), "POLICY": secrets.token_hex(32)}
        with rp.stack(lambda t: {"WATCHTOWER_TOKEN_HARNESS": t["HARNESS"],
                                 "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": t["POLICY"]}) as s:
            state_file: Path = s["state_file"]
            self.assertNotEqual(state_file.resolve(), REAL_STATE.resolve())
            self.assertTrue(state_file.exists())
            tmp = state_file.parents[1]  # <tmp>/simulation/state.json
            status, body = rp.post(s["policy_url"], rp.QUERY, s["tokens"]["HARNESS"])
            self.assertEqual(status, 200)
            # The call read the isolated state (the backend has no reason to touch the real one).
            self.assertEqual(real_state_hash(), before)
        self.assertFalse(tmp.exists(), "probe temp directory must be removed after the run")
        self.assertEqual(real_state_hash(), before)

    def test_state_hash_refuses_a_missing_file(self) -> None:
        with self.assertRaises(RuntimeError):
            rp.state_hash(Path("definitely-missing-state-file.json"))


if __name__ == "__main__":
    unittest.main()
