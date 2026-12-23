"""Acceptance checks for offline ASB metadata and opt-in research mode."""
import json
import unittest
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from asb_audit.core import analyze
from asb_audit.guardrail import guardrail
from asb_audit.workflow import Store
from fs_ml.fs_ml import ROOT
from fs_ml.router import route_cve
from experiments.enrich_real import build,validate

DEMO=(ROOT/"data/demo.json").read_bytes()
HINTS=json.loads((ROOT/"data/context.demo.json").read_bytes())
DAY=date(2026,12,17)


class Metadata(unittest.TestCase):
    def test_join_and_example(self):
        with TemporaryDirectory() as tmp:
            d=ROOT/"data"
            b=build(ROOT/"build/public-index.json",d/"asb-fields.json",Path(tmp),annotations=d/"annotations.example.json")
            self.assertEqual(len(b["context"]),60)
            self.assertEqual(b["fs_map"],json.loads((d/"fs-map.real.json").read_bytes()))

    def test_invalid_source_and_label(self):
        for n in ({"source":"unknown"},{"source":"https://nvd.nist.gov/x","filesystems":["vold"]}):
            with self.assertRaises(ValueError):
                validate({"x":n},["x"])

    def test_route_without_score_change(self):
        rows=analyze(DEMO,DAY,hints=HINTS)["rows"]
        scores=[r["score"] for r in rows]
        routes=[route_cve(r["cve"],r) for r in rows]
        self.assertEqual([r["profile"] for r in routes],
                         ["filesystem_log"]*3+["generic_log","volume_records"])
        self.assertEqual([r["score"] for r in rows],scores)
        self.assertEqual(routes[-1]["source"],"ml")
        self.assertIsNone(routes[0]["confidence"])

    def test_abstain(self):
        r=analyze(DEMO,DAY,enabled=False)["rows"][-1]
        self.assertEqual(route_cve(r["cve"],r)["profile"],"missing_context")

    def test_gate_closed(self):
        for proposal in [{"checks":["history"],"cases":["clean"],"code":"text"},
                         {"checks":["history"],"cases":["anything"]},"untrusted source",None]:
            self.assertEqual(guardrail(proposal,scenario=True)["status"],"BLOCKED_BY_POLICY")


try:
    import fastapi
    from research_trigger_engine.routes import ResearchStore
except ImportError:
    fastapi=None


@unittest.skipIf(fastapi is None,"Web requirements unavailable")
class Research(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.public=Store(tmp.name)
        self.lab=ResearchStore(Path(tmp.name)/"research")
        r=analyze(DEMO,DAY,hints=HINTS)
        self.aid=self.public.register(r,DEMO)
        self.lab.bind(r)
        self.cid=r["rows"][-1]["cve"]

    def test_no_public_lookup(self):
        plan=self.public.create(self.aid,self.cid,"rules")
        with self.assertRaises(FileNotFoundError):
            self.lab.check(self.cid,plan["trigger_id"],"mock")

    def test_fallback(self):
        with patch("research_trigger_engine.llm_client.ask",side_effect=TimeoutError):
            t=self.lab.create(self.aid,self.cid,"llm")
        self.assertEqual(t["source"],"fallback")
        self.assertEqual(t["scenario"][0]["case"],"patch")

    def test_bad_reply_then_accepted(self):
        with patch("research_trigger_engine.llm_client.ask",
                   side_effect=[{"text":"ignored"},{"checks":["history"],"cases":["clean"]}]) as m:
            t=self.lab.create(self.aid,self.cid,"hybrid")
            self.assertNotIn(self.cid,repr(m.call_args))
            self.assertNotIn("ignored",repr(t))
            self.assertEqual(t["iterations"],2)
        self.assertEqual(t["route"]["profile"],"volume_records")

    def test_fixture_and_import(self):
        t=self.lab.create(self.aid,self.cid,"rules")
        run=self.lab.check(self.cid,t["trigger_id"],"mock","patched")
        self.assertEqual(run["assertions_passed"],3)
        v=self.lab.check(self.cid,t["trigger_id"],"log_import",log="KFENCE: confidential")
        self.assertEqual(v["verdict"],"INCONCLUSIVE")
        self.assertNotIn("confidential",str(self.lab.run_detail(v["run_id"])))
        s=self.lab.metrics()
        self.assertEqual(s["runs"],2)
        self.assertIsNone(s["reference_asb"]["accuracy"])

    def test_dry_run(self):
        with patch("research_trigger_engine.llm_client.ask") as client:
            t=self.lab.create(self.aid,self.cid,"dry-run")
            client.assert_not_called()
        with self.assertRaises(ValueError):
            self.lab.check(self.cid,t["trigger_id"],"mock")
