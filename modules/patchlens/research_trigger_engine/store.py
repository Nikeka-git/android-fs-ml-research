"""Research journal, separate from public artifacts and the API layer."""
from asb_audit.workflow import Store, safe_id, save
from fs_ml.router import route_cve
from . import llm_client, sandbox_adapter, research_metrics


class ResearchStore(Store):
    """Bind only server-produced audit rows. One instance per local worker."""
    evaluate_plan = staticmethod(sandbox_adapter.evaluate)

    def _guard(self, *parts):
        """Reject redirected paths, including links into the public store."""
        path = self.root.joinpath(*parts)
        expected = self.root.parent.resolve().joinpath(self.root.name, *parts)
        if path.resolve() != expected:
            raise ValueError("Недопустимое перенаправление каталога исследования.")
        return path

    def bind(self, report):
        """Share the audit reference but never copy public plans or run IDs."""
        aid = safe_id(report["audit_id"])
        rows = {}
        for row in report["rows"]:
            route = route_cve(row)
            route.pop("path_hints", None)
            row["research_route"] = route
            rows[row["cve"]] = {k: row[k] for k in ("cve", "filesystems", "research_route")}
        ctx = {"audit_id": aid, "sha256": report["sha256"], "filters": report["components"],
               "as_of": report["as_of"]}
        with self.lock:
            self._guard("audit_trail.jsonl")
            self.cache[aid] = (ctx, rows)
            if len(self.cache) > 4:
                self.cache.popitem(last=False)
            self.record("audit", ctx, matched=len(rows), total=report["total"], ml_mode=report["ml_mode"],
                        ml_covered=report["ml_covered"], llm_top=0)
            self.metrics()

    @staticmethod
    def generate_plan(row, mode, prompt, max_iterations):
        return llm_client.synthesize_scenario(row, row["research_route"], mode, max_iterations)

    def plan_event_fields(self, plan):
        return {"trigger_class": plan["route"]["trigger_class"], "llm_calls": plan["llm_calls"]}

    def create(self, aid, cve, mode, prompt="", max_iterations=2):
        self._guard("plans")
        self._guard("audit_trail.jsonl")
        plan = super().create(aid, cve, mode, prompt, max_iterations)
        with self.lock:
            if plan["status"] == "PASSED" and mode != "dry-run":
                save(self._guard("plans", plan["trigger_id"], "scenario.json"),
                     plan["guardrail"]["sanitized_preview"])
            self.metrics()
        return plan

    def check(self, cve, tid, mode, fixture="signal", log=""):
        for name in ("trigger_result.json", "context.json"):
            self._guard("plans", safe_id(tid), name)
        self._guard("artifacts")
        self._guard("audit_trail.jsonl")
        with self.lock:
            run = super().check(cve, tid, mode, fixture, log)
            self.metrics()
            return run

    def run_detail(self, rid):
        for name in ("trigger_result.json", "verification_result.json", "audit_context.json"):
            self._guard("artifacts", safe_id(rid), name)
        with self.lock:
            return super().run_detail(rid)

    def metrics(self):
        with self.lock:
            self._guard("audit_trail.jsonl")
            summary = research_metrics.metrics(self.events())
            self.root.mkdir(parents=True, exist_ok=True)
            save(self._guard("research_metrics.json"), summary)
            return summary

    def create_probe(self, mode="rules", template="size"):
        """Keep standalone C examples separate from both CVE plans and parser metrics."""
        plan = llm_client.synthesize_scenario(None, None, mode, artifact_kind="c_probe", template=template)
        if mode in ("policy_test", "dry-run") or plan["status"] != "PASSED":
            return plan
        with self.lock:
            folder = self._guard("plans", safe_id(plan["trigger_id"]))
            folder.mkdir(parents=True)
            # Write exact LF bytes even on Windows. The manifest is the commit marker.
            (folder / "diag_trigger.c").write_bytes(plan["c_code"].encode("utf8"))
            save(folder / "probe.json", {k: v for k, v in plan.items() if k != "c_code"})
        return plan

    def check_probe(self, tid):
        """Accept only an on-disk eligible template with matching manifest and digest."""
        import json
        from .templates import TEMPLATES
        from .code_extractor import LIMIT
        from .c_guardrail import check_c_guardrail

        with self.lock:
            manifest = self._guard("plans", safe_id(tid), "probe.json")
            if not manifest.is_file():
                raise ValueError("Для проверки нужен сохранённый пример C99.")
            with manifest.open("rb") as stream:
                info = json.loads(stream.read(LIMIT + 1))
            path = self._guard("plans", tid, "diag_trigger.c")
            with path.open("rb") as stream:
                code = stream.read(LIMIT + 1).decode("utf8")
            if (not isinstance(info, dict) or info.get("trigger_id") != tid
                    or info.get("artifact_kind") != "c_probe" or info.get("status") != "PASSED"
                    or info.get("requested_mode") not in ("rules", "llm", "hybrid")
                    or not isinstance(info.get("template"), str) or TEMPLATES.get(info["template"]) != code
                    or info.get("guardrail") != check_c_guardrail(code)):
                raise ValueError("Нарушена целостность примера C99.")
        return {"artifact_kind": "c_probe", "trigger_id": tid, **sandbox_adapter.check_probe_syntax(code)}
