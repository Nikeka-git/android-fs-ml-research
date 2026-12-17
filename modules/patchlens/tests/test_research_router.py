"""Route the selected topic without changing the queue."""
import copy
import unittest
from datetime import date
from asb_audit.core import analyze
from fs_ml.fs_ml import ROOT
from fs_ml.router import route_cve, CLASSES
from research_trigger_engine.prompt_builder import build, build_messages


class RouterTests(unittest.TestCase):
    def setUp(self):
        self.rows = analyze((ROOT / "data/demo.json").read_bytes(), date(2026, 12, 17), enabled=False)["rows"]

    def test_order_and_matches(self):
        before = copy.deepcopy(self.rows)
        for row in self.rows:
            self.assertEqual(route_cve(row), route_cve(row["cve"], row))
        self.assertEqual(before, self.rows)

    def test_six_suites(self):
        for label, kind in CLASSES.items():
            row = dict(self.rows[-1], fs_relevance={"prediction": label, "probabilities": {label: .81}})
            route = route_cve(row)
            self.assertEqual(route["trigger_class"], kind)
            self.assertEqual(route["confidence"], None if label == "unknown" else .81)
            self.assertFalse(route["race_capable"])
            self.assertTrue(build(route)["baseline"]["cases"])

    def test_winner_only(self):
        row = dict(self.rows[0], fs_relevance={"prediction": "vold"})
        del row["filesystems"]
        self.assertEqual(route_cve(row)["fs_relevance"], "ext4")
        self.assertIsNone(route_cve(row)["confidence"])

    def test_no_ml(self):
        row = self.rows[-1]
        del row["fs_relevance"]
        self.assertEqual(route_cve(row)["fs_source"], "abstain")
        self.assertEqual(route_cve(row)["trigger_class"], "generic_log")

    def test_other_component(self):
        row = dict(self.rows[-1], component="System", fs_relevance={"prediction": "other"})
        self.assertEqual(route_cve(row)["trigger_class"], "generic_log")

    def test_prompt_redaction(self):
        row = self.rows[0]
        msg = build_messages(row, dict(route_cve(row), path_hints=["PRIVATE"]), ["PRIVATE", "UNKNOWN_CODE"])
        self.assertIn("UNKNOWN_CODE", str(msg))
        self.assertNotIn("PRIVATE", str(msg))
        self.assertNotIn(row["cve"], str(msg))
