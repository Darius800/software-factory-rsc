"""Regression coverage for state-gated Factory attempt waves."""

import unittest
from pathlib import Path

from factory_pipeline.orchestration import continue_waves, resolved

ROOT = Path(__file__).resolve().parents[1]


class AttemptWaveTests(unittest.TestCase):
    def test_auditor_pass_stops_after_first_wave_and_finalizes(self):
        # Auditor PASS advances to AUDITED; the wave's final stage advances it to GO.
        self.assertFalse(continue_waves("GO", 1))
        self.assertFalse(continue_waves("GO", 2))
        self.assertFalse(continue_waves("GO", 3))
        self.assertTrue(resolved("GO"))

    def test_rework_and_deferred_codex_are_the_only_bounded_followups(self):
        for state in ("REWORK_REQUIRED", "SECURITY_VERIFIED"):
            with self.subTest(state=state):
                self.assertTrue(continue_waves(state, 1))
                self.assertTrue(continue_waves(state, 2))
                self.assertFalse(continue_waves(state, 3))

    def test_fail_block_cancel_and_unknown_states_never_start_extra_waves(self):
        for state in ("FAIL", "BLOCKED", "CANCELLED", "REVIEWED", "AUDITED"):
            with self.subTest(state=state):
                self.assertFalse(continue_waves(state, 1))
        for state in ("BLOCKED", "CANCELLED"):
            self.assertTrue(resolved(state))
        self.assertFalse(resolved("SECURITY_VERIFIED"))

    def test_wave_bounds_are_strict(self):
        for wave in (0, 4, True, 1.0):
            with self.subTest(wave=wave), self.assertRaises(ValueError):
                continue_waves("REWORK_REQUIRED", wave)
