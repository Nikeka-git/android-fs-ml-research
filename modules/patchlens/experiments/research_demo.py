"""Compare parser scenarios and optional static C99 checks on five synthetic records."""
import argparse
import json
import re
from collections import Counter
from datetime import date
from pathlib import Path

from asb_audit.core import analyze
from asb_audit.workflow import Store, save
from fs_ml.fs_ml import ROOT
from research_trigger_engine.store import ResearchStore


def ablation():
    """Remove literal topic names from context without changing the factual map."""
    data=json.loads((ROOT/"data/bundle.real.json").read_bytes())
    pack=lambda o: json.dumps(o).encode()
    pattern=re.compile(r"\b(ext4|f2fs|erofs|vold)\b",re.IGNORECASE)
    stats={}
    for label in ("original","names_removed"):
        if label=="names_removed":
            for meta in data["context"].values():
                meta["description"]=pattern.sub("",meta["description"])
                meta["path_hints"]=[pattern.sub("",p).strip() for p in meta["path_hints"]
                                    if pattern.sub("",p).strip()]
        res=analyze(pack(data["asb"]),date(2026,12,17),hints=data["context"],
                    links_raw=pack(data["fs_map"]) if data.get("fs_map") else None)
        stats[label]={"rows":res["matched"],"ml_predictions":res["ml_covered"],
                      "scores":dict(Counter(x["score"] for x in res["rows"])),
                      "explicit":sum(bool(x["filesystems"]) for x in res["rows"])}
    return stats


def _compare_probes(store, aid, rows, modes):
    """Use the same synthetic rows in every mode and export only journal metadata."""
    for row in rows:
        for mode in modes:
            plan = store.create_probe(mode, aid=aid, cve=row["cve"])
            if plan["status"] == "PASSED":
                store.check_probe(plan["trigger_id"])

    events = store.events()
    checks = {e["trigger_id"]: e["syntax_check"] for e in events if e["event"] == "c_probe_verify"}
    comparison = []
    for event in events:
        if event["event"] != "c_probe":
            continue
        item = {key: value for key, value in event.items() if key != "event"}
        item["mode"] = item.pop("requested_mode")
        item["status"] = item.pop("guardrail_status")
        item["syntax_check"] = checks.get(item["trigger_id"])
        item["executed"] = False
        comparison.append(item)
    save(store.root / "c_probe_comparison.json", comparison)


def run(out, local_llm=False, c_probe=False):
    """Create a fresh journal. Run LLM modes only on five synthetic examples."""
    if out.exists():
        raise ValueError("Для нового эксперимента укажите несуществующий каталог.")
    raw=(ROOT/"data/bundle.demo.json").read_bytes()
    data=json.loads(raw)
    report=analyze(json.dumps(data["asb"]).encode(),date(2026,12,17),hints=data["context"])
    aid=Store(out/"public").register(report,raw)
    store=ResearchStore(out/"research")
    store.bind(report)
    modes=["rules","llm","hybrid"] if local_llm else ["rules"]
    pairs = []
    for row,fixture in zip(report["rows"],("signal","clean","ambiguous","patched","error"), strict=True):
        for mode in modes:
            plan=store.create(aid,row["cve"],mode)
            result = {}
            if plan["status"] == "PASSED":
                result = store.check(row["cve"], plan["trigger_id"], "mock", fixture)
            pairs.append({"cve_id": row["cve"], "fixture": fixture, "mode": mode,
                          "source": plan["source"], "status": plan["status"],
                          "trigger_id": plan["trigger_id"], "run_id": result.get("run_id"),
                          "verdict": result.get("verdict"), "reason": plan["reason"]})
    if c_probe:
        _compare_probes(store, aid, report["rows"], modes)
    summary = store.metrics()
    save(out / "research" / "comparison.json", pairs)
    print(f"Plans {len(pairs)}, runs {summary['runs']}, fallback {summary['fallback_count']}, "
          f"blocked {summary['guardrail_blocked']}")
    if c_probe:
        stats = summary["c_probes"]
        print(f"C99 {stats['generated']}, sources {stats['by_source']}, "
              f"blocked {stats['guardrail_blocked']}, calls {stats['total_llm_calls']}, "
              f"syntax passed {stats['syntax_passed']}, failed {stats['syntax_failed']}, "
              f"skipped {stats['syntax_skipped']}")
    if (ROOT / "data/bundle.real.json").is_file():
        save(out / "ablation.json", ablation())
    else:
        print("ASB ablation skipped: run python -m tools.prepare to build data/bundle.real.json.")


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--out",type=Path,required=True)
    ap.add_argument("--local-llm",action="store_true")
    ap.add_argument("--c-probe", action="store_true",
                    help="Дополнительно проверить синтаксис C99 на пяти учебных CVE без выполнения.")
    args=ap.parse_args()
    try:
        run(args.out, local_llm=args.local_llm, c_probe=args.c_probe)
    except (ValueError,OSError) as exc:
        ap.error(str(exc))
