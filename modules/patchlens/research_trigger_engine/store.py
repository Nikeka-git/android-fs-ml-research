"""Research journal, separate from public artifacts and the API layer."""
import json

from asb_audit.workflow import Store, safe_id, save
from fs_ml.router import route_cve

from . import llm_client, research_metrics, sandbox_adapter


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
            bound = {k: row[k] for k in ("cve", "filesystems", "research_route")}
            # Retain permission flags through projection, without persisting raw card metadata.
            for key in ("verified", "generation_eligible"):
                if key in row:
                    bound[key] = row[key] is True
            for field in ("metadata", "meta"):
                if isinstance(row.get(field), dict):
                    bound[field] = {k: row[field][k] is True for k in ("verified", "generation_eligible")
                                    if k in row[field]}
            rows[row["cve"]] = bound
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

    def create_probe(self, mode="rules", template="ext4_journal_metadata_probe", *,
                     aid=None, cve=None, max_iterations=2):
        """Synthesize and persist a C-Guardrail-validated C99 diagnostic probe."""
        row, route = None, None
        if aid is not None or cve is not None:
            if not aid or not cve:
                raise ValueError("Укажите одновременно audit_id и cve_id.")
            with self.lock:
                _, rows = self.cache[safe_id(aid)]
                row = rows[cve]
                route = row["research_route"]

        plan = llm_client.synthesize_scenario(
            row, route, mode, max_iterations,
            artifact_kind="c_probe",
            template=template if route is None else None,
        )
        with self.lock:
            self._guard("audit_trail.jsonl")
            gate = plan["guardrail"]
            if mode not in ("policy_test", "dry-run"):
                folder = self._guard("plans", safe_id(plan["trigger_id"]))
                folder.mkdir(parents=True)
                if plan["status"] == "PASSED" and plan.get("c_code"):
                    (folder / "diag_trigger.c").write_bytes(plan["c_code"].encode("utf8"))
                else:
                    save(folder / "proposal.blocked.txt", "\n".join(gate["violations"]))
                save(folder / "probe.json", {k: v for k, v in plan.items() if k != "c_code"})
            fields = ("trigger_id", "cve_id", "trigger_class", "template", "requested_mode",
                      "source", "model", "iterations", "generation_sec", "reason")
            self._record_probe(
                "c_probe", **{key: plan[key] for key in fields},
                guardrail_status=gate["status"], violations=gate["violations"],
                code_sha256=gate["sha256"],
            )
        return plan

    def _record_probe(self, event, **fields):
        """Append only probe metadata under the store lock, without actor or audit context."""
        self.root.mkdir(parents=True, exist_ok=True)
        with self._guard("audit_trail.jsonl").open("a", encoding="utf8") as stream:
            stream.write(json.dumps({"event": event, **fields}, ensure_ascii=False) + "\n")
        self.metrics()

    def check_probe(self, tid):
        """Revalidate on-disk C99 probe with C-Guardrail + SHA-256 and check syntax."""
        from .c_guardrail import check_c_guardrail
        from .code_extractor import LIMIT

        with self.lock:
            manifest = self._guard("plans", safe_id(tid), "probe.json")
            if not manifest.is_file():
                raise ValueError("Для проверки нужен сохранённый пример C99.")
            with manifest.open("rb") as stream:
                info = json.loads(stream.read(LIMIT + 1))
            path = self._guard("plans", tid, "diag_trigger.c")
            if not path.is_file():
                raise ValueError("Код C99 отклонён политикой и не сохранён.")
            with path.open("rb") as stream:
                code = stream.read(LIMIT + 1).decode("utf8")
            if (not isinstance(info, dict) or info.get("trigger_id") != tid
                    or info.get("artifact_kind") != "c_probe" or info.get("status") != "PASSED"
                    or info.get("requested_mode") not in ("rules", "llm", "hybrid")
                    or not isinstance(info.get("trigger_class"), str)
                    or info.get("guardrail") != check_c_guardrail(code, template_name=info["trigger_class"])):
                raise ValueError("Нарушена целостность примера C99.")

        result = sandbox_adapter.check_probe_syntax(code)
        with self.lock:
            self._record_probe(
                "c_probe_verify", trigger_id=tid, guardrail_status=result["guardrail"]["status"],
                syntax_check=result["syntax_check"], executed=result["executed"],
            )
        return {"artifact_kind": "c_probe", "trigger_id": tid, **result}
