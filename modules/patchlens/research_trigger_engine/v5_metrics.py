"""Offline v5 metrics. No inference, device discovery or execution."""
from collections import Counter
import json
from pathlib import Path

from jsonschema import Draft202012Validator


_SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
_DEVICE = Draft202012Validator(json.loads((_SCHEMAS / "device_run_result.schema.json").read_bytes()))
_REPORT = Draft202012Validator(json.loads((_SCHEMAS / "v5_metrics.schema.json").read_bytes()))
_TARGETS = frozenset(("ext4", "F2FS", "EROFS", "vold"))
_OUTCOMES = ("CONFIRMED", "INCONCLUSIVE", "NO_SIGNAL", "ERROR")


def _rate(numerator, denominator):
    return numerator / denominator if denominator else None


def _key(pair):
    if (not isinstance(pair, (tuple, list)) or len(pair) != 2
            or not all(isinstance(value, str) and value for value in pair)):
        raise ValueError("Expected a (commit_id, file) pair")
    return tuple(pair)


def evaluate_candidates(candidates, gold_relevant_keys):
    """Score distinct file changes. None means no labels, not an empty gold set."""
    if gold_relevant_keys is None:
        return dict(evaluated_count=0, tp=0, fp=0, fn=0,
                    candidate_precision=None, candidate_recall=None)

    gold = {_key(pair) for pair in gold_relevant_keys}
    seen, predicted = set(), set()
    for item in candidates:
        key = _key((item["commit_id"], item["file"]))
        seen.add(key)
        hint = item["subsystem_hint"]
        route = item["route"]
        if (hint in _TARGETS and route["fs_relevance"] == hint
                and route["route_source"] in ("explicit", "ml")):
            predicted.add(key)
    tp = len(predicted & gold)
    return dict(evaluated_count=len(seen), tp=tp, fp=len(predicted - gold),
                fn=len(gold - predicted), candidate_precision=_rate(tp, len(predicted)),
                candidate_recall=_rate(tp, len(gold)))


def _outcomes(counts, denominator_name):
    total = sum(counts.values())
    return {denominator_name: total,
            **{name.lower(): counts[name] for name in _OUTCOMES},
            "marker_confirmation_rate": _rate(counts["CONFIRMED"], total)}


def summarize_v5(*, candidates=(), gold_relevant_keys=None, guardrail_results=(), device_results=()):
    """Validate each runner result before counting it, then validate the summary.

    Explicit checks take precedence over runner preflight statuses. Supply each
    result once. The compile block includes simulated attempts, itemized in notes.
    """
    checks = Counter(row["status"] for row in guardrail_results)
    if checks.keys() - {"PASSED", "BLOCKED_BY_POLICY"}:
        raise ValueError("Unexpected guardrail status")
    explicit_checks = bool(checks)
    builds, device, mock = Counter(), Counter(), Counter()
    skipped_runs = simulated_attempts = 0
    for row in device_results:
        _DEVICE.validate(row)
        if not explicit_checks:
            checks[row["guardrail_status"]] += 1
        build = row["compile_status"]
        builds[build] += 1
        if row["mode"] == "mock" and row["simulated"]:
            if build in ("PASSED", "FAILED"):
                simulated_attempts += 1
            if row["verdict"] in _OUTCOMES:
                mock[row["verdict"]] += 1
        elif row["mode"] == "device" and not row["simulated"]:
            if row["status"] == "SKIPPED":
                skipped_runs += 1
            elif row["executed"]:
                device[row["verdict"]] += 1

    total = sum(checks.values())
    attempted = builds["PASSED"] + builds["FAILED"]
    source = "explicit checks" if explicit_checks else "runner preflights"
    report = {
        "schema_version": "v5",
        "candidates": evaluate_candidates(candidates, gold_relevant_keys),
        "guardrail": {
            "total": total, "passed": checks["PASSED"], "blocked": checks["BLOCKED_BY_POLICY"],
            "guardrail_pass_rate": _rate(checks["PASSED"], total),
        },
        "compile": {
            "attempted": attempted, "passed": builds["PASSED"], "failed": builds["FAILED"],
            "skipped": builds["not_run"] + builds["skipped_no_ndk"],
            "compile_success_rate": _rate(builds["PASSED"], attempted),
        },
        "device_runs": {
            "device": {**_outcomes(device, "executed_runs"), "skipped_runs": skipped_runs},
            "mock": _outcomes(mock, "simulated_runs"),
        },
        "notes": (
            "CI mock results are simulated and do not confirm execution on real Android. "
            "Classifier evaluation real-ml-05 is stored separately. "
            f"Compile attempts include simulated={simulated_attempts}, device={attempted - simulated_attempts}. "
            f"Guardrail uses {source}."
        ),
    }
    _REPORT.validate(report)
    return report
