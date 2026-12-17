"""Aggregate local scenarios separately from reference coverage and policy controls."""
import json
from collections import Counter
from datetime import date
from statistics import mean

from asb_audit.core import analyze
from experiments.eval_report import summarize
from fs_ml.fs_ml import ROOT, status

from .templates import TEMPLATES

VERDICTS = ("CONFIRMED", "NOT_REPRODUCED", "PATCHED", "INCONCLUSIVE", "BLOCKED_BY_POLICY", "ERROR")


def reference():
    """Report missing derived data without blocking the rest of the dashboard."""
    path = ROOT / "data/bundle.real.json"
    empty = {"size": 0, "predictions": 0, "coverage": None, "explicit": 0,
             "accuracy": None, "macro_f1": None}
    if not path.exists():
        return {**empty, "reason": "Для подвыборки ASB выполните python -m tools.prepare."}
    data = json.loads(path.read_bytes())
    result = analyze(json.dumps(data["asb"]).encode(), date(2026, 12, 17), hints=data["context"],
                     links_raw=json.dumps(data["fs_map"]).encode() if data.get("fs_map") else None)
    n = result["matched"]
    return {**empty, "size": n, "predictions": result["ml_covered"],
            "coverage": result["ml_covered"] / n if n else None,
            "explicit": len(data.get("fs_map", {})), "reason": "Нет независимой разметки для оценки точности."}


def _probe_metrics(events):
    """Count final artifacts once and each syntax check separately, including rechecks."""
    probes = [e for e in events if e["event"] == "c_probe"]
    active = [p for p in probes if p["requested_mode"] in ("rules", "llm", "hybrid")]
    sources = Counter(p["source"] for p in active)
    classes = Counter(p["trigger_class"] for p in active)
    passed = sum(p["guardrail_status"] == "PASSED" for p in active)
    calls = [p["iterations"] for p in active if p["requested_mode"] in ("llm", "hybrid")]
    syntax = Counter(e["syntax_check"] for e in events if e["event"] == "c_probe_verify")
    return {
        "processed_cves": len({p["cve_id"] for p in active if p["cve_id"]}),
        "generated": len(active),
        "guardrail_passed": passed,
        "guardrail_blocked": len(active) - passed,
        "pass_rate": passed / len(active) if active else None,
        "fallback_count": sources["fallback"],
        "policy_test_count": sum(p["requested_mode"] == "policy_test" for p in probes),
        "syntax_checked": syntax["passed"] + syntax["failed"],
        "syntax_passed": syntax["passed"],
        "syntax_failed": syntax["failed"],
        "syntax_skipped": syntax["skipped_no_compiler"],
        "mean_generation_sec": mean(p["generation_sec"] for p in active) if active else None,
        "iterations_mean": mean(calls) if calls else None,
        "total_llm_calls": sum(calls),
        "by_source": {s: sources[s] for s in ("rules", "local_llm", "hybrid", "fallback")},
        "by_trigger_class": {name: classes[name] for name in TEMPLATES},
    }


def metrics(events):
    """Do not credit previews, policy controls or fallback as model success."""
    plans = [e for e in events if e["event"] == "plan"]
    active = [p for p in plans if p["requested_mode"] not in ("dry-run", "policy_test")]
    agg = summarize(events)
    runs = [e for e in events if e["event"] == "verification"]
    cases = Counter(c["case"] for e in runs for c in e["assertions"])
    calls = [p.get("llm_calls", p["iterations"]) for p in active if p["requested_mode"] in ("llm", "hybrid")]
    passed = sum(p["guardrail_status"] == "PASSED" for p in active)
    return {**agg, "schema_version": "3.2", "contour": "research_diploma_core",
            "processed_cves": len({p["cve_id"] for p in active}),
            "generated_triggers": len(active), "guardrail_passed": passed,
            "guardrail_blocked": len(active) - passed,
            "pass_rate": passed / len(active) if active else None,
            "fallback_count": sum(p["source"] == "fallback" for p in active),
            "policy_test_count": sum(p["requested_mode"] == "policy_test" for p in plans),
            "iterations": {"mean": sum(calls) / len(calls) if calls else None,
                           "max_allowed": 3, "total_llm_calls": sum(calls)},
            "by_trigger_class": dict(Counter(p.get("trigger_class", "legacy") for p in active)),
            "verdicts": {v: agg["verdicts"].get(v, 0) for v in VERDICTS},
            "case_counts": dict(cases), "distinct_cases": len(cases),
            "model_enabled": status()["enabled"], "reference_asb": reference(),
            "c_probes": _probe_metrics(events)}
