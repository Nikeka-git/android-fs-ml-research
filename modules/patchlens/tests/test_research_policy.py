"""Five JSON checks for inert research plans."""
import unittest
from research_trigger_engine.policy import check_proposal, policy_violation_sample, RULES
from research_trigger_engine.prompt_builder import SUITES, build


class PolicyTests(unittest.TestCase):
    def test_allowed_suites(self):
        for kind in SUITES:
            proposal = build({"trigger_class": kind, "profile": "generic_log"})["baseline"]
            gate, rules = check_proposal(proposal)
            self.assertEqual(gate["status"], "PASSED")
            self.assertEqual(len(rules), 5)
            self.assertTrue(all(rule["passed"] for rule in rules))

    def test_rejection_categories(self):
        invalid = [policy_violation_sample(), {"checks": [], "cases": ["empty"]},
                   {"checks": ["history"], "cases": ["PRIVATE"]},
                   {"checks": ["history"] * 2, "cases": ["clean"]}, {"value": float("nan")}]
        for code, proposal in zip(RULES, invalid, strict=True):
            gate, rules = check_proposal(proposal)
            self.assertEqual(gate["status"], "BLOCKED_BY_POLICY")
            self.assertIn({"id": code, "passed": False}, rules)
            self.assertNotIn("PRIVATE", str(gate))

    def test_reject_extra_input(self):
        for value in (None, "text", ["marker"], {"checks": ["history"], "cases": ["empty"], "code": ""}):
            self.assertEqual(check_proposal(value)[0]["status"], "BLOCKED_BY_POLICY")
