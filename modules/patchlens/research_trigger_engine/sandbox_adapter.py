"""Evaluate immutable fixtures or an already exported, redacted text excerpt."""
from asb_audit.verifier import verify


def evaluate(plan, row, mode, fixture="signal", log=""):
    """Use only the documented research modes. Never start processes."""
    if mode not in ("mock","log_import","cuttlefish_stub"):
        raise ValueError("Неизвестный источник.")
    return verify(plan,row,mode,fixture,log)
