"""Keep the reference ASB subset separate from experiment counts."""
import json
from datetime import date
from collections import Counter
from asb_audit.core import analyze
from fs_ml.fs_ml import ROOT, status
from experiments.eval_report import summarize


def reference():
    """No independent gold labels are available for this ASB subset."""
    raw=(ROOT/"data/bundle.real.json").read_bytes()
    data=json.loads(raw)
    pack=lambda x:json.dumps(x).encode()
    r=analyze(pack(data["asb"]),date(2026,12,17),hints=data["context"],
              links_raw=pack(data["fs_map"]) if data.get("fs_map") else None)
    return dict(size=r["matched"],predictions=r["ml_covered"],
                coverage=r["ml_covered"]/r["matched"] if r["matched"] else None,
                explicit=len(data.get("fs_map",{})),accuracy=None,macro_f1=None,
                reason="Нет независимой разметки для оценки точности.")


def metrics(events):
    """Report separate denominators for the installed model and the local journal."""
    agg=summarize(events)
    cases=Counter(c["case"] for e in events if e["event"]=="verification" for c in e["assertions"])
    return {**agg,"case_counts":dict(cases),"distinct_cases":len(cases),
            "model_enabled":status()["enabled"],"reference_asb":reference()}
