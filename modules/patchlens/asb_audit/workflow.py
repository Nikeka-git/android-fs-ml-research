"""Single-process local journal and artifact store for PatchLens."""
import csv
import hashlib
import io
import json
import os
import re
import threading
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .trigger_generator import generate
from .verifier import verify
from experiments.eval_report import summarize


def save(path, value):
    """Replace one file atomically; include only validated, derived data."""
    tmp = path.with_name(path.name + "." + uuid4().hex + ".tmp")
    tmp.write_text(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2),
                   encoding="utf8")
    tmp.replace(path)


def safe_id(value):
    """IDs are opaque random 32-digit hexadecimal names."""
    if not isinstance(value, str) or not re.fullmatch("[a-f0-9]{32}", value):
        raise ValueError("Недопустимый идентификатор.")
    return value


class Store:
    """One local worker. Cache the last four audit results, persist plans and runs."""

    def __init__(self, root=None):
        self.root = Path(root or os.getenv("PATCHLENS_HOME", "runtime"))
        self.lock = threading.RLock()
        self.cache = OrderedDict()
        self.actor = os.getenv("PATCHLENS_ACTOR") or "local"
        self.trail = self.root/"audit_trail.jsonl"

    def record(self, event, context, **values):
        """Write one sanitized event per line; never write raw model or log input."""
        e = {"event": event, "timestamp": datetime.now(timezone.utc).isoformat(),
             "actor": self.actor, **context, **values}
        with self.lock:
            self.root.mkdir(parents=True, exist_ok=True)
            with self.trail.open("a", encoding="utf8") as f:
                f.write(json.dumps(e, ensure_ascii=False)+"\n")

    def register(self, report, raw, llm_top=0):
        """Bind later requests to a server-owned result instead of user-provided metadata."""
        aid = uuid4().hex
        ctx = {"audit_id": aid, "sha256": hashlib.sha256(raw).hexdigest(),
               "as_of": report["as_of"], "filters": report["components"]}
        with self.lock:
            self.record("audit", ctx, matched=report["matched"], total=report["total"],
                        ml_mode=report["ml_mode"], ml_covered=report["ml_covered"], llm_top=llm_top)
            self.cache[aid] = (ctx, {r["cve"]: r for r in report["rows"]})
            if len(self.cache) > 4:
                self.cache.popitem(last=False)
        report.update(audit_id=aid, sha256=ctx["sha256"])
        return aid

    def prepare(self, report, raw, llm_top=0, prompt=""):
        """Apply base rules and journal each model-assisted checklist."""
        from .plans import checklist
        aid = self.register(report, raw, llm_top)
        live = True
        for idx, row in enumerate(report["rows"]):
            row["plan"] = checklist(row)
            if idx < llm_top and live:
                item = self.create(aid, row["cve"], "llm", prompt)
                row["plan"] = item["plan"]
                row["base_plan_id"] = item["trigger_id"]
                row["base_scenario"] = item
                live = item["source"] != "fallback"
        return aid

    generate_plan = staticmethod(generate)
    evaluate_plan = staticmethod(verify)

    def plan_event_fields(self, plan):
        """Additional journal fields for specialized stores only."""
        return {}

    def create(self, aid, cve, mode, prompt="", max_iterations=2):
        """Generate a checklist and retain the decision, never unsolicited code."""
        with self.lock:
            ctx, rows = self.cache[safe_id(aid)]
            row = rows[cve]
        plan = self.generate_plan(row, mode, prompt, max_iterations)
        gate = plan["guardrail"]
        folder = self.root/"plans"/plan["trigger_id"]
        folder.mkdir(parents=True)
        save(folder/"trigger_result.json", plan)
        save(folder/"context.json", {"context": ctx, "row": {"cve": cve, "filesystems": row["filesystems"]}})
        if gate["status"] != "PASSED":
            save(folder/"proposal.blocked.txt", "\n".join(gate["violations"]))
        self.record("plan", ctx, **self.plan_event_fields(plan), cve_id=cve, guardrail_status=gate["status"],
                    violations=gate["violations"], scenario_sha256=gate["sha256"], iterations=plan["iterations"], attempts=plan["attempts"], **{k: plan[k] for k in (
                        "model","trigger_id","generation_sec","source","requested_mode","seed","temperature")})
        return plan

    def check(self, cve, tid, mode, fixture="signal", log=""):
        """Run a read-only evidence review and rebuild the two result exports."""
        folder = self.root/"plans"/safe_id(tid)
        plan = json.loads((folder/"trigger_result.json").read_text(encoding="utf8"))
        meta = json.loads((folder/"context.json").read_text(encoding="utf8"))
        if cve != plan["cve_id"] or cve != meta["row"]["cve"] or tid != plan["trigger_id"]:
            raise ValueError("План не соответствует записи.")
        run = self.evaluate_plan(plan, meta["row"], mode, fixture, log)
        target = self.root/"artifacts"/run["run_id"]
        with self.lock:
            target.mkdir(parents=True)
            save(target/"verification_result.json", run)
            save(target/"trigger_result.json", plan)
            save(target/"audit_context.json", meta["context"])
            self.record("verification", meta["context"], **run)
            self.export()
        return run

    def run_detail(self, rid):
        """Return only the three known public artifacts."""
        folder = self.root/"artifacts"/safe_id(rid)
        return {k: json.loads((folder/(k+".json")).read_text(encoding="utf8"))
                for k in ("verification_result", "trigger_result", "audit_context")}

    def events(self):
        """Return complete events for a local offline experiment."""
        with self.lock:
            if not self.trail.exists():
                return []
            return [json.loads(s) for s in self.trail.read_text(encoding="utf8").splitlines() if s]

    def metrics(self):
        """Summarize the same data used by the CLI experiment report."""
        return summarize(self.events())

    def export(self):
        """Export only verification rows. Prevent spreadsheet formula interpretation."""
        rows = [{k:v for k,v in r.items() if k not in ("event","actor","filters")}
                for r in self.events() if r["event"] == "verification"]
        if not rows:
            return
        save(self.root/"verification_results.json", rows)
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            data = {**row, "fs": ",".join(row["fs"]), "assertions":json.dumps(row["assertions"])}
            for key, val in data.items():
                if isinstance(val, str) and val.lstrip().startswith(("=", "+", "-", "@")):
                    data[key] = "'" + val
            writer.writerow(data)
        save(self.root/"verification_results.csv", stream.getvalue())
