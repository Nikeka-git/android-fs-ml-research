"""Offline v5 benchmark: patch metadata, frozen QA fixtures and simulated observations."""
import argparse
from hashlib import sha256
import http.client
import json
from pathlib import Path
import re
import shutil
import subprocess

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from fs_ml.fs_ml import ROOT
from research_trigger_engine import llm_client, patch_diff_collector as collector
from research_trigger_engine.c_guardrail import check_c_guardrail
from research_trigger_engine.device_runner import MockAdapter, run_device_probe
from research_trigger_engine.prompt_builder import build_patch_messages, patch_context
from research_trigger_engine.templates import TEMPLATES, VOLD_METADATA_ONLY
from research_trigger_engine.v5_metrics import summarize_v5

# Synthetic documentation-only changes. Gold is declared before routing.
# The last two positive examples exercise explicit routing via placeholder IDs.
_FIXTURES = (
    ("1000001", "fs/ext4/metadata.c", "journal metadata", True),
    ("1000002", "fs/f2fs/checkpoint.c", "checkpoint summary", True),
    ("1000003", "fs/erofs/inode.c", "read-only inode CVE-2099-90003", True),
    ("1000004", "system/vold/Volume.cpp", "volume metadata CVE-2099-90004", True),
    ("1000005", "drivers/net/example.c", "interface", False),
)
_SYNTAX = ["-std=c99", "-Wall", "-Wextra", "-fsyntax-only", "-x", "c", "-"]
_SCHEMAS = {
    name: Draft202012Validator(json.loads((ROOT / "schemas" / (name + ".schema.json")).read_bytes()),
                                format_checker=FormatChecker())
    for name in ("patch_candidate", "device_run_result", "v5_metrics")
}


def _builtin():
    patches = []
    gold = set()
    for commit, path, label, relevant in _FIXTURES:
        if relevant:
            gold.add((commit, path))
        patches.append(
            f"commit {commit}\nSubject: Clarify {label} label\n\n"
            f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            "@@ -10,2 +10,2 @@ show_label(void)\n"
            "-    /* label */\n+    /* label text */\n     return 0;\n"
        )
    return collector.collect("".join(patches), include_other=True), gold


def _external(directory):
    root = collector._local(str(directory))
    if not root.is_dir() or root.is_relative_to(ROOT.parents[1]):
        raise ValueError("Expected a local input directory outside the repository")
    candidates = []
    for entry in sorted(root.iterdir()):
        if entry.suffix.lower() not in {".patch", ".diff", ".json"}:
            continue
        path = collector._local(str(entry))
        if not path.is_file():
            raise ValueError("Expected a regular input file")
        with path.open("rb") as stream:
            data = stream.read(collector.MAX_INPUT + 1)
        if len(data) > collector.MAX_INPUT:
            raise ValueError("Oversized patch input")
        candidates.extend(collector.collect(data.decode("utf-8-sig"), include_other=True))
        if len(candidates) > 512:
            raise ValueError("Too many patch candidates")
    if not candidates:
        raise ValueError("No patch candidates found")
    return candidates, None  # No independent labels were provided.


def _messages(candidate):
    """Accept only the exact closed projection, including a constant system message."""
    _SCHEMAS["patch_candidate"].validate(candidate)
    context = patch_context(candidate)
    messages = build_patch_messages(candidate)
    allowed = {"source_kind", "subsystem_hint", "fs_relevance", "route_source", "has_cve",
               "has_fix_reference", "has_function", "template", "generation_eligible"}
    system = ("Review only the supplied classification metadata. Return one JSON object "
              "with a single boolean field needs_review. No code, commands or diagnostics.")
    if set(context) != allowed or context["generation_eligible"] is not False or messages != [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(context, separators=(",", ":"))},
    ]:
        raise ValueError("Unsafe patch metadata projection")
    return context, messages


def _review(messages):
    """Qwen can flag metadata for human review. It cannot select or produce code."""
    model = llm_client.model_name()
    if (llm_client.endpoint() != "http://127.0.0.1:1235" + llm_client.PATH
            or not model or not re.fullmatch(r"[\w.+:-]+(?:/[\w.+:-]+)*", model)):
        raise ValueError("Invalid loopback endpoint or model name")
    result = {"model": model, "llm_status": "offline", "fallback_reason": "unavailable"}
    try:
        reply = llm_client._completion(messages)
    except (OSError, http.client.HTTPException):
        return result
    except (ValueError, KeyError, IndexError, TypeError, RecursionError):
        reply = None
    if not isinstance(reply, dict) or set(reply) != {"needs_review"} or type(reply["needs_review"]) is not bool:
        return {**result, "llm_status": "invalid_response", "fallback_reason": "protocol"}
    return {"model": model, "llm_status": "online", "needs_review": reply["needs_review"]}


def _compiler(wsl):
    if wsl:
        program = shutil.which("wsl")
        command = [program, "--exec", "gcc"]
        label = "WSL GCC"
    else:
        program = shutil.which("clang") or shutil.which("gcc")
        command = [program]
        label = "Clang" if program and "clang" in Path(program).name.lower() else "GCC"
    if not program:
        return [], "skipped_no_compiler"
    try:
        probe = subprocess.run([*command, "--version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, timeout=10, shell=False, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return [], "skipped_no_compiler"
    if probe.returncode:
        return [], "skipped_no_compiler"
    version = re.search(rb"\b\d+\.\d+(?:\.\d+)?\b", probe.stdout)
    return command, label + (" " + version[0].decode() if version else "")


def _syntax(command, code):
    if command is None:
        return "not_requested"
    if not command:
        return "skipped_no_compiler"
    try:
        result = subprocess.run([*command, *_SYNTAX], input=code.encode("utf8"), timeout=10,
                                shell=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return "failed"
    return "passed" if result.returncode == 0 else "failed"


def _observations(fixture):
    """Exercise only the independent frozen fixture contract, never a patch or model reply."""
    flags = dict(allow_ndk=False, allow_adb=False)
    skipped = run_device_probe(fixture, mode="device", **flags)
    if (skipped["status"] != "SKIPPED" or skipped["skip_reason"] != "skipped_no_ndk"
            or skipped["executed"] or skipped["simulated"]):
        raise ValueError("Unexpected device preflight")
    yield skipped
    before = "EROFS: old fixture marker\n"
    for delta, truncated, expected in (
        ("EXT4-fs: synthetic marker\n", False, "CONFIRMED"),
        ("EXT4-fs: partial marker\n", True, "INCONCLUSIVE"),
        ("clean interval\n", False, "NO_SIGNAL"),
    ):
        adapter = MockAdapter(before, before + delta, truncated=truncated)
        row = run_device_probe(fixture, mode="mock", adapter=adapter, **flags)
        if row["verdict"] != expected or row["evidence_sha256"] != sha256(delta.encode()).hexdigest():
            raise ValueError("Unexpected mock observation")
        yield row


def _rate(value):
    return "null" if value is None else f"{value:.2%}"


def _markdown(metrics, reviews, compiler, builtin, mode):
    counts = metrics["candidates"]
    gate = metrics["guardrail"]
    builds = metrics["compile"]
    device = metrics["device_runs"]["device"]
    mock = metrics["device_runs"]["mock"]
    syntax_passed = sum(r["syntax_check"] == "passed" for r in reviews)
    syntax_total = sum(r["syntax_check"] in ("passed", "failed") for r in reviews)
    lines = [
        "# Глава 4. Сквозная проверка PatchLens v5",
        "",
        f"Режим {mode}. Defensive-Only · ALLOW_NDK=no · ALLOW_ADB=no · generation_eligible=false.",
        "Баллы очереди не меняются. Строки соответствуют порядку записей в candidates.json.",
        "",
        ("Синтетические изменения. Эталон задан до маршрутизации. "
         "Отрицательный пример вне ФС не направляется в runner. "
         "Контроль изменения шаблона — BLOCKED_BY_POLICY (PATCH_FIXTURE_ONLY). "
         "Этот контроль учитывается только в C-Guardrail."
         if builtin else "Локальные изменения без эталонной разметки. Precision и Recall не определены."),
        "",
        "| № | Подсистема | Маршрут | Класс | Шаблон | C-Guardrail | syntax_check | LLM |",
        "|---:|---|---|---|---|---|---|---|",
    ]
    for row in reviews:
        llm = row["llm_status"]
        if "model" in row:
            llm += " · " + row["model"]
        if "fallback_reason" in row:
            llm += " · fallback (" + row["fallback_reason"] + ")"
        if "needs_review" in row:
            llm += " · needs_review=" + json.dumps(row["needs_review"])
        lines.append(f"| {row['index']} | {row['hint']} | {row['algorithm']} / {row['source']} "
                     f"| {row['topic']} | {row['fixture']} | {row['guardrail']} | {row['syntax_check']} | {llm} |")
    lines.extend([
        "",
        "Qwen оценивает только метаданные. Все пробы взяты из фиксированных шаблонов. "
        "Маршруты с явной меткой не являются прогнозами softmax_v3.",
        "",
        "| Показатель | Результат |",
        "|---|---|",
        f"| Кандидаты | {len(reviews)} записей, оценено пар {counts['evaluated_count']} |",
        f"| Precision / Recall | {_rate(counts['candidate_precision'])} / {_rate(counts['candidate_recall'])} |",
        f"| TP / FP / FN | {counts['tp']} / {counts['fp']} / {counts['fn']} |",
        f"| C-Guardrail | Допущено {gate['passed']}, заблокировано {gate['blocked']} из {gate['total']} |",
        f"| Синтаксис C99 · {compiler} | Успешно {syntax_passed} из {syntax_total} проверок, executed=false |",
        f"| compile_success_rate · симуляция mock | {_rate(builds['compile_success_rate'])} "
        f"({builds['passed']} из {builds['attempted']}) |",
        f"| device | executed_runs={device['executed_runs']}, skipped_no_ndk={device['skipped_runs']}, "
        f"device.marker_confirmation_rate={_rate(device['marker_confirmation_rate'])} |",
        f"| mock | simulated_runs={mock['simulated_runs']}, "
        f"marker_confirmation_rate={_rate(mock['marker_confirmation_rate'])} |",
        f"| mock · исходы | CONFIRMED={mock['confirmed']}, INCONCLUSIVE={mock['inconclusive']}, "
        f"NO_SIGNAL={mock['no_signal']}, ERROR={mock['error']} |",
        "",
        "Синтаксис проверяется отдельно через stdin без линковки и исполнения. "
        "В compile_success_rate входят только имитированные попытки сборки. "
        "На Android ничего не выполнялось. null означает отсутствие наблюдений.",
        "Для каждого допущенного шаблона проведены три симуляции. "
        "Показатели отбора относятся к парам (commit_id, file), а не к точности модели на CVE.",
        "В mock проверяется распознавание приращения синтетического журнала. "
        "Наличие маркера не подтверждает уязвимость устройства.",
    ])
    return "\n".join(lines) + "\n"


def _destination(out):
    path = collector._local(str(out))
    if path.is_relative_to(ROOT.parents[1]):
        # Reuse the collector's restrictions on reserved paths and historical results.
        collector._destination(str(path / "candidates.json"))
        if not path.is_relative_to(ROOT / "results") or path == ROOT / "results":
            raise ValueError("Use a dedicated results subdirectory")
    if path.exists() and (not path.is_dir() or any(path.iterdir())):
        raise ValueError("Use a new or empty output directory")
    return path


def run(out, *, builtin_fixtures=False, patches_dir=None, mode="rules", local_llm=False,
        check_syntax=False, wsl_gcc=False):
    if builtin_fixtures == (patches_dir is not None):
        raise ValueError("Choose exactly one input source")
    if mode not in ("rules", "hybrid") or (mode == "hybrid") != local_llm:
        raise ValueError("Hybrid requires explicit --mode hybrid --local-llm")
    if wsl_gcc and not check_syntax:
        raise ValueError("--wsl-gcc requires --check-syntax")
    dest = _destination(out)
    candidates, gold = _builtin() if builtin_fixtures else _external(patches_dir)
    contexts = [_messages(candidate) for candidate in candidates]
    command, compiler = _compiler(wsl_gcc) if check_syntax else (None, "not_requested")
    reviews, gates, runs, events = [], [], [], []
    for index, (candidate, (context, messages)) in enumerate(zip(candidates, contexts, strict=True), 1):
        entry = dict(event="review", index=index, hint=context["subsystem_hint"],
                     algorithm=candidate["route"]["algorithm"], source=context["route_source"],
                     topic=context["fs_relevance"], fixture="—", llm_status="not_requested",
                     guardrail="not_applicable", syntax_check="not_applicable", executed=False)
        reviews.append(entry)
        events.append(entry)
        if entry["hint"] == "other":
            continue
        if local_llm:
            entry.update(_review(messages))
        template = context["template"]
        is_vold = template == "vold_mount_policy_probe"
        fixture = VOLD_METADATA_ONLY if is_vold else TEMPLATES[template]
        entry["fixture"] = "VOLD_METADATA_ONLY" if is_vold else template
        gate = check_c_guardrail(fixture, template_name=template, allow_process_example=False,
                                 patch_candidate=candidate)
        gates.append(gate)
        entry.update(guardrail=gate["status"], fixture_sha256=gate["sha256"], violations=gate["violations"])
        if gate["status"] != "PASSED":
            continue
        entry["syntax_check"] = _syntax(command, fixture)
        for row in _observations(fixture):
            _SCHEMAS["device_run_result"].validate(row)
            runs.append(row)
            events.append(dict(event="observation", index=index, run_id=row["run_id"],
                               mode=row["mode"], verdict=row["verdict"], simulated=row["simulated"],
                               executed=row["executed"], evidence_sha256=row["evidence_sha256"]))

    if builtin_fixtures:
        # A harmless extra newline must fail the exact-fixture rule. Never submit it downstream.
        name = contexts[0][0]["template"]
        control = check_c_guardrail(TEMPLATES[name] + "\n", template_name=name,
                                    allow_process_example=False, patch_candidate=candidates[0])
        if control["status"] != "BLOCKED_BY_POLICY" or "PATCH_FIXTURE_ONLY" not in control["violations"]:
            raise ValueError("Policy control did not block the changed fixture")
        gates.append(control)
        events.append(dict(event="policy_test", guardrail=control["status"], index=1,
                           violations=control["violations"], executed=False))

    metrics = summarize_v5(candidates=candidates, gold_relevant_keys=gold,
                           guardrail_results=gates, device_results=runs)
    _SCHEMAS["v5_metrics"].validate(metrics)
    device = metrics["device_runs"]["device"]
    if device["executed_runs"] != 0 or device["marker_confirmation_rate"] is not None:
        raise ValueError("Unexpected device observations")

    report = _markdown(metrics, reviews, compiler, builtin_fixtures, mode)
    dest.mkdir(parents=True, exist_ok=True)
    for filename, payload in (("candidates.json", candidates), ("device_runs.json", runs),
                              ("v5_metrics.json", metrics)):
        with (dest / filename).open("x", encoding="utf8", newline="\n") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
    with (dest / "v5_benchmark_report.md").open("x", encoding="utf8", newline="\n") as stream:
        stream.write(report)
    with (dest / "audit_trail.jsonl").open("x", encoding="utf8", newline="\n") as stream:
        for event in events:
            stream.write(json.dumps(event, ensure_ascii=False) + "\n")
    return metrics


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--builtin-fixtures", action="store_true")
    inputs.add_argument("--patches-dir", help="Local directory outside the repository")
    parser.add_argument("--mode", choices=("rules", "hybrid"), default="rules")
    parser.add_argument("--local-llm", action="store_true", help="Allow local metadata review in hybrid mode")
    parser.add_argument("--check-syntax", action="store_true")
    parser.add_argument("--wsl-gcc", action="store_true", help="Use WSL GCC with --check-syntax")
    parser.add_argument("--out", required=True, help="New or empty results directory")
    try:
        metrics = run(**vars(parser.parse_args(argv)))
    except ValidationError:
        parser.error("JSON schema validation failed")
    except (OSError, ValueError, RecursionError) as exc:
        parser.error(str(exc))
    print(json.dumps(metrics, ensure_ascii=False))


if __name__ == "__main__":
    main()
