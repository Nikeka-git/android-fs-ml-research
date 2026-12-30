"""Research-only endpoints share the validation middleware of the public API."""
from functools import partial
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from asb_audit.routes import Evidence, HTTPException, Plan, call, read_metrics

from .store import ResearchStore


class ResearchPlan(Plan):
    mode: Literal["rules", "llm", "hybrid", "dry-run", "policy_test"] = "dry-run"


class ProbeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    artifact_kind: Literal["c_probe"]
    mode: Literal["rules", "llm", "hybrid", "dry-run", "policy_test"] = "rules"
    template: str | None = Field(default=None, max_length=64)
    audit_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{32}$")
    cve_id: str | None = Field(default=None, pattern=r"^CVE-[0-9]{4}-[0-9]{4,12}$")
    max_iterations: int = Field(default=2, ge=1, le=3, strict=True)


class SyntaxRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    artifact_kind: Literal["c_probe"]
    trigger_id: str = Field(pattern=r"^[a-f0-9]{32}$")


def mount_research(app, root):
    """Only called at process startup when PATCHLENS_RESEARCH=1."""
    store = ResearchStore(root)

    @app.post("/research/trigger")
    def scenario(p: ResearchPlan | ProbeRequest):
        if isinstance(p, ProbeRequest):
            has_cve = bool(p.audit_id or p.cve_id)
            if has_cve and (not (p.audit_id and p.cve_id) or p.template is not None):
                raise HTTPException(422, "Для CVE-маршрутизации укажите audit_id и cve_id без template.")
            create = partial(store.create_probe, aid=p.audit_id, cve=p.cve_id,
                             max_iterations=p.max_iterations)
            template = None if has_cve else p.template or "ext4_journal_metadata_probe"
            return call(create, p.mode, template)
        if not p.audit_id or p.meta:
            raise HTTPException(422, "Укажите audit_id верхнего уровня.")
        return call(store.create, p.audit_id, p.cve_id, p.mode, "", p.max_iterations)

    @app.post("/research/verify")
    def verify(p: Evidence | SyntaxRequest):
        if isinstance(p, SyntaxRequest):
            return call(store.check_probe, p.trigger_id)
        return call(store.check, p.cve_id, p.trigger_id, p.sandbox_mode, p.fixture, p.log)

    @app.get("/research/metrics")
    def summary():
        return read_metrics(store)

    @app.get("/research/runs/{run_id}")
    def artifacts(run_id: str):
        return call(store.run_detail, run_id)

    return store
