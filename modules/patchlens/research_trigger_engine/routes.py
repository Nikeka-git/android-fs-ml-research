"""Research-only endpoints share the validation middleware of the public API."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from asb_audit.routes import call, Plan, Evidence, HTTPException
from .store import ResearchStore


class ResearchPlan(Plan):
    mode: Literal["rules", "llm", "hybrid", "dry-run", "policy_test"] = "dry-run"


class ProbeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    artifact_kind: Literal["c_probe"]
    mode: Literal["rules", "llm", "hybrid", "dry-run", "policy_test"] = "rules"
    template: str = Field(default="size", max_length=32)


class SyntaxRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    artifact_kind: Literal["c_probe"]
    trigger_id: str = Field(pattern=r"^[a-f0-9]{32}$")


def mount_research(app,root):
    """Only called at process startup when PATCHLENS_RESEARCH=1."""
    store=ResearchStore(root)

    @app.post("/research/trigger")
    def scenario(p: ResearchPlan | ProbeRequest):
        if isinstance(p, ProbeRequest):
            return call(store.create_probe, p.mode, p.template)
        if not p.audit_id or p.meta:
            raise HTTPException(422,"Укажите audit_id верхнего уровня.")
        return call(store.create,p.audit_id,p.cve_id,p.mode,"",p.max_iterations)

    @app.post("/research/verify")
    def verify(p: Evidence | SyntaxRequest):
        if isinstance(p, SyntaxRequest):
            return call(store.check_probe, p.trigger_id)
        return call(store.check,p.cve_id,p.trigger_id,p.sandbox_mode,p.fixture,p.log)

    @app.get("/research/metrics")
    def summary():
        return call(store.metrics)

    @app.get("/research/runs/{run_id}")
    def artifacts(run_id:str):
        return call(store.run_detail,run_id)

    return store
