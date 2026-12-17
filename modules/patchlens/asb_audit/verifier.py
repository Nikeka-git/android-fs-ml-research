"""Classify evidence quality. A log marker alone never establishes a CVE."""
import hashlib
import re
import time
from uuid import uuid4
from .sandbox_runner import collect
from .guardrail import guardrail, CASES
import json


def replay(trigger):
    """Run each declared assertion against immutable educational fixtures."""
    names = {"marker":"signal","patch":"patched","partial":"ambiguous","clean":"clean","empty":"error"}
    rows = []
    for test in trigger["scenario"]:
        actual, _, _ = classify(collect("mock",names[test["case"]]),True)
        rows.append({**test,"actual":actual,"passed":actual==test["expected"]})
    return rows


def admissible(trigger):
    """Revalidate saved tokens and test oracles before evaluation."""
    try:
        g = trigger["guardrail"]
        proposal = json.loads(g["sanitized_preview"])
        return (guardrail(proposal,scenario=True)==g and g["status"]=="PASSED" and
                trigger["scenario"]==[{"case":k,"expected":CASES[k]} for k in proposal["cases"]])
    except (KeyError,ValueError,TypeError,RecursionError):
        return False

MARKERS = {
    "KASAN": r"\bKASAN\b", "KFENCE": r"\bKFENCE\b", "BUG": r"\bBUG:",
    "EXT4": r"\bEXT4-fs error\b", "F2FS": r"\bF2FS-fs error\b",
    "EROFS": r"\bEROFS(?:-fs)? error\b", "TRACE": r"\bCall Trace:",
}


def classify(text, synthetic=False):
    """Recognize a marker, not a cause. Only internal fixtures have expected outcomes."""
    marker = next((k for k, pattern in MARKERS.items() if re.search(pattern, text, re.I)), None)
    if not text.strip():
        return "ERROR", marker, "Пустая учебная запись."
    if not synthetic:
        return "INCONCLUSIVE", marker, "Журнал не доказывает связь с конкретной CVE."
    if "PATCH_ATTESTED_DEMO" in text and marker is None:
        return "PATCHED", None, "Имитированная отметка об обновлении."
    if marker and marker != "TRACE":
        return "CONFIRMED", marker, "В учебной записи найден ожидаемый маркер."
    if "SAMPLE_COMPLETE" in text:
        return "NOT_REPRODUCED", marker, "В завершённом учебном примере маркер отсутствует."
    return "INCONCLUSIVE", marker, "Недостаточно данных для учебного вывода."


def verify(trigger, row, sandbox_mode="mock", fixture="signal", log=""):
    """Apply the gate before reading evidence. Persist only a category and a hash."""
    start = time.perf_counter()
    gate = trigger["guardrail"]["status"]
    text = ""
    tests = []
    if trigger["source"]=="dry-run":
        raise ValueError("Предпросмотр нельзя проверять. Создайте сценарий.")
    if not admissible(trigger):
        gate = "BLOCKED_BY_POLICY"
        verdict, marker, reason = "BLOCKED_BY_POLICY", None, "План отклонён."
    else:
        text = collect(sandbox_mode, fixture, log)
        if sandbox_mode=="cuttlefish_stub":
            verdict, marker, reason = "INCONCLUSIVE", None, "Заглушка. Эмулятор не подключён, журнал не получен."
        else:
            verdict, marker, reason = classify(text, sandbox_mode == "mock")
        if sandbox_mode=="mock":
            tests = replay(trigger)
    return {"run_id": uuid4().hex, "trigger_id": trigger["trigger_id"],
            "cve_id": row["cve"], "fs": row["filesystems"], "model": trigger["model"],
            "source": trigger["source"], "guardrail_status": gate, "verdict": verdict,
            "confidence": (1.0 if marker else None), "confidence_scope":"literal_marker_match",
            "assertions": tests, "assertions_passed":sum(t["passed"] for t in tests), "kernel_signal_primary": marker,
            "sandbox_mode": sandbox_mode, "simulated": sandbox_mode == "mock",
            "fixture": fixture if sandbox_mode == "mock" else None,
            "evidence_sha256": hashlib.sha256(text.encode()).hexdigest() if text else None,
            "duration_sec": round(time.perf_counter()-start, 6),
            "reason": reason, "cve_status": "REVIEW_REQUIRED"}
