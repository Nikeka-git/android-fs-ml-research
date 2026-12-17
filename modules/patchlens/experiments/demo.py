"""Compare checklist sources on identical synthetic inputs. Explicit opt-in to localhost."""
import argparse
from datetime import date
from pathlib import Path

from asb_audit.core import analyze, read_file, parse_json
from asb_audit.ml import ROOT
from asb_audit.reports import export
from asb_audit.workflow import Store
from .eval_report import write_summary


def run(out: Path, local_llm=False):
    """Run five fixture pairs. Never pool earlier sessions into the comparison."""
    if (out/"audit_trail.jsonl").exists():
        raise ValueError("Укажите новый каталог --out для независимого эксперимента.")
    store = Store(out)
    raw = read_file(ROOT/"data/demo.json")
    hints = parse_json(read_file(ROOT/"data/context.demo.json"))
    report = analyze(raw, date(2026,12,17), hints=hints)
    aid = store.prepare(report, raw)
    export(report, out)
    for row, fixture in zip(report["rows"], ["signal","clean","ambiguous","patched","error"]):
        for mode in (["rules","llm","hybrid"] if local_llm else ["rules"]):
            plan = store.create(aid, row["cve"], mode)
            store.check(row["cve"], plan["trigger_id"], "mock", fixture)
    return write_summary(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--local-llm", action="store_true")
    opts = parser.parse_args()
    try:
        print(run(opts.out, opts.local_llm))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
