"""Reuse the v3 loopback-only HTTP transport and its small response budget."""
from asb_audit.plans import _request


def ask(payload):
    """Send only a fixed parser profile and optional validation codes."""
    if set(payload)-{"task","profile","suggested_cases","schema_errors"}:
        raise ValueError("Неизвестное поле запроса.")
    return _request(payload,proposal_only=True,scenario=True)
