"""Aggregate one experiment directory. Separate plans from verification attempts."""
import argparse
import json
from pathlib import Path
from collections import Counter
from statistics import mean


def summarize(events):
    """All denominators are explicit. Fallback is never counted as LLM success."""
    audits = [e for e in events if e["event"] == "audit"]
    plans = [e for e in events if e["event"] == "plan"]
    runs = [e for e in events if e["event"] == "verification"]
    def stats(p, r):
        passed = sum(e["guardrail_status"] == "PASSED" for e in p)
        return {"plans": len(p), "passed": passed, "pass_rate": passed/len(p) if p else None,
                "runs": len(r), "verdicts": dict(Counter(e["verdict"] for e in r)),
                "mean_generation_sec": mean(e["generation_sec"] for e in p) if p else None,
                "mean_verification_sec": mean(e["duration_sec"] for e in r) if r else None}
    from fs_ml.fs_ml import status
    metrics = status()["metrics"]
    return {"ml":{k:metrics[k] for k in ("macro_f1","coverage","accuracy","dataset")} if metrics else None,
            "ml_covered":sum(e.get("ml_covered",0) for e in audits),
            "assertions":sum(len(e.get("assertions",[])) for e in runs),
            "assertions_passed":sum(e.get("assertions_passed",0) for e in runs),
            "audits": len(audits), "queue_entries": sum(e["matched"] for e in audits),
            "unique_planned_cve": len({e["cve_id"] for e in plans}),
            "executable_triggers": 0, **stats(plans, runs),
            "by_source": {s: stats([e for e in plans if e["source"] == s],
                                   [e for e in runs if e["source"] == s])
                          for s in ("rules", "local_llm", "hybrid", "fallback", "dry-run")},
            "by_mode": {m: dict(Counter(e["verdict"] for e in runs if e["sandbox_mode"] == m))
                        for m in ("mock", "cuttlefish_stub", "log_import","cuttlefish")}}


def write_summary(root):
    """Write a machine-readable summary and a short Russian report."""
    path = root/"audit_trail.jsonl"
    events = [json.loads(line) for line in path.read_text(encoding="utf8").splitlines() if line]
    result = summarize(events)
    (root/"eval_report.json").write_text(json.dumps(result, indent=2), encoding="utf8")
    def fmt(x):
        return "—" if x is None else f"{x:.6f}"
    lines = ["# PatchLens · Эксперимент", "",
             f"Аудитов {result['audits']}, записей в очередях {result['queue_entries']}, "
             f"уникальных CVE с планами {result['unique_planned_cve']}.",
             f"Создано планов {result['plans']}, проверок {result['runs']}. Исполняемых триггеров 0.",
             "", "| Источник | Планы | Доля PASSED | Создание, с | Проверки | Разбор, с |",
             "|---|---:|---:|---:|---:|---:|"]
    for name, r in result["by_source"].items():
        lines.append(f"| {name} | {r['plans']} | {fmt(r['pass_rate'])} | "
                     f"{fmt(r['mean_generation_sec'])} | {r['runs']} | {fmt(r['mean_verification_sec'])} |")
    lines += ["", "## Результаты по режимам", "",
              "Учебные исходы относятся только к фикстурам. Импорт журнала не устанавливает статус CVE.",
              "", "~~~json", json.dumps(result["by_mode"], indent=2), "~~~", "",
              "Время измеряет подготовку плана и разбор текста. Прочерк означает отсутствие наблюдений."]
    lines += ["", "## Проверки парсера", "",
              f"Успешных проверок {result['assertions_passed']} из {result['assertions']}.",
              f"Тематический прогноз получен для {result['ml_covered']} из {result['queue_entries']} строк.",
              "", "## Контрольная выборка установленной модели", "", "~~~json",
              json.dumps(result["ml"],ensure_ascii=False,indent=2),"~~~"]
    (root/"eval_report.md").write_text("\n".join(lines)+"\n", encoding="utf8")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    if not (args.root/"audit_trail.jsonl").exists():
        parser.error("Не найден audit_trail.jsonl")
    print(write_summary(args.root))
