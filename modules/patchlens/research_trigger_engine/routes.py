"""A separate opt-in API. Public plans and research scenarios occupy separate stores."""
from asb_audit.routes import call, Plan, Evidence, HTTPException
from asb_audit.workflow import Store
from asb_audit.trigger_generator import generate
from fs_ml.router import route_cve
from . import llm_client, sandbox_adapter, research_metrics
from .prompt_builder import build


class ResearchStore(Store):
    """Use public audit identifiers, independent scenario IDs and a private journal."""
    evaluate_plan=staticmethod(sandbox_adapter.evaluate)

    def bind(self, report):
        """Attach derived routing decisions to the last four live audits."""
        aid=report["audit_id"]
        rows={r["cve"]:r for r in report["rows"]}
        for cid,row in rows.items():
            row["research_route"]=route_cve(cid,row)
        ctx={"audit_id":aid,"sha256":report["sha256"],"filters":report["components"],
             "as_of":report["as_of"]}
        with self.lock:
            self.cache[aid]=(ctx,rows)
            if len(self.cache)>4:
                self.cache.popitem(last=False)
            self.record("audit",ctx,matched=len(rows),total=report["total"],ml_mode=report["ml_mode"],
                        ml_covered=report["ml_covered"],llm_top=0)

    @staticmethod
    def generate_plan(row,mode,prompt,max_iterations):
        """Restrict model input to one parser profile and schema feedback."""
        route=row["research_route"]
        result=generate(row,mode,max_iterations=max_iterations,
                        profile=build(route),client=llm_client.ask)
        result["route"]={k:v for k,v in route.items() if k!="path_hints"}
        return result

    def metrics(self):
        return research_metrics.metrics(self.events())


def mount_research(app,root):
    """Only called at process startup when PATCHLENS_RESEARCH=1."""
    store=ResearchStore(root)

    @app.post("/research/trigger")
    def scenario(p:Plan):
        if not p.audit_id or p.meta:
            raise HTTPException(422,"Укажите audit_id верхнего уровня.")
        return call(store.create,p.audit_id,p.cve_id,p.mode,"",p.max_iterations)

    @app.post("/research/verify")
    def verify(p:Evidence):
        return call(store.check,p.cve_id,p.trigger_id,p.sandbox_mode,p.fixture,p.log)

    @app.get("/research/metrics")
    def summary():
        return call(store.metrics)

    @app.get("/research/runs/{run_id}")
    def artifacts(run_id:str):
        return call(store.run_detail,run_id)

    return store
