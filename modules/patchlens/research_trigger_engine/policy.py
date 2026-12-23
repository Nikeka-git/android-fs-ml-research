"""Describe the public JSON validator as five independent rejection categories."""
from asb_audit.guardrail import guardrail

RULES = ("UNEXPECTED_FORMAT", "INVALID_COUNT", "UNKNOWN_CODE", "DUPLICATE_CODE", "INVALID_JSON")


def check_proposal(proposal):
    """Retain the canonical gate for compatibility with verifier.admissible."""
    gate = guardrail(proposal, scenario=True)
    rules = [{"id": name, "passed": name not in gate["violations"]} for name in RULES]
    return gate, rules


def policy_violation_sample():
    """An inert example with one unexpected field, for preview only."""
    return {"checks": ["regression"], "cases": ["clean"], "extra": True}
