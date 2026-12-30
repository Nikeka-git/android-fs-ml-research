"""v3 acceptance tests for bounded scenarios and separate topic/priority models."""
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch
from asb_audit.core import analyze
from asb_audit.guardrail import guardrail
from asb_audit.workflow import Store
from fs_ml.fs_ml import ROOT, LABELS, status
from experiments.train import train

GOOD = {"checks":["regression"],"cases":["empty","partial"]}
DAY = date(2026,12,17)
DEMO = (ROOT/"data/demo.json").read_bytes()
HINTS = json.loads((ROOT/"data/context.demo.json").read_bytes())


class ModelTests(unittest.TestCase):
    def test_probabilities_and_abstention(self):
        r = analyze(DEMO,DAY,hints=HINTS)
        self.assertEqual(r["ml_covered"],5)
        for row in r["rows"]:
            p = row["fs_relevance"]["probabilities"]
            self.assertEqual(set(p),set(LABELS))
            self.assertAlmostEqual(sum(p.values()),1,places=5)
            self.assertIn(row["priority_ml"]["label"],["P1","P2","P3"])
        self.assertEqual(analyze((ROOT/"data/asb.real.json").read_bytes(),DAY)["ml_covered"],0)

    def test_meta_validation(self):
        for v in [{"path_hints":"abc"},{"kernel_branch":[]},{"description":42},
                  {"cwe_class_guess":"abc"},{"description":"z"*2049},{"extra":True}]:
            with self.assertRaises(ValueError):
                analyze(DEMO,DAY,hints={"CVE-2099-90005":v})

    def test_conflict_preserves_facts(self):
        a = analyze(DEMO,DAY,hints={"CVE-2099-90001":{"description":"f2fs segment flash"}})["rows"][0]
        self.assertEqual(a["fs_relevance"]["prediction"],"F2FS")
        self.assertEqual(a["fs_relevance"]["label"],"ext4")
        self.assertEqual(a["score"],100)

    def test_model_switch_and_missing_weights(self):
        for ctx in (patch.dict("os.environ",PATCHLENS_ML="off"),
                    patch("fs_ml.fs_ml.MODEL",ROOT/"no-such-file")):
            with ctx:
                r = analyze(DEMO,DAY,hints=HINTS)
                self.assertEqual(r["ml_covered"],0)
                self.assertEqual(r["rows"][-1]["priority_ml"]["probabilities"],{})
                self.assertFalse(status()["enabled"])

    def test_no_text_leakage(self):
        with tempfile.TemporaryDirectory() as temp:
            f = Path(temp)/"train.json"
            rows = json.loads((ROOT/"data/training.json").read_bytes())
            rows["test"][0] = rows["train"][0]
            f.write_text(json.dumps(rows))
            with self.assertRaisesRegex(ValueError,"train"):
                train(f,Path(temp)/"model",Path(temp)/"metrics")


class ScenarioTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(tmp.name)
        self.aid = self.store.prepare(analyze(DEMO,DAY,hints=HINTS),DEMO)
        self.cid = "CVE-2099-90001"

    def make(self,mode="rules",n=2):
        return self.store.create(self.aid,self.cid,mode,max_iterations=n)

    def test_gate(self):
        self.assertEqual(guardrail(GOOD,scenario=True)["status"],"PASSED")
        for obj in [dict(GOOD,cases=["empty","empty"]),dict(GOOD,extra=True),
                    dict(GOOD,cases=[]),dict(GOOD,cases=["arbitrary command"]),
                    dict(GOOD,cases=[{}]),"anything",None]:
            g = guardrail(obj,scenario=True)
            self.assertEqual(g["status"],"BLOCKED_BY_POLICY")
            self.assertEqual(len(g["sha256"]),64)
            self.assertNotIn("arbitrary",g["sanitized_preview"])

    def test_retry_sanitized(self):
        with patch("asb_audit.trigger_generator._request",side_effect=[{"unsafe":"PRIVATE"},GOOD]) as client:
            t = self.make("llm")
            self.assertEqual(t["iterations"],2)
            self.assertNotIn("PRIVATE",str(client.call_args))
            self.assertNotIn("PRIVATE",str(t))
            self.assertNotIn(self.cid,str(client.call_args))
        v = self.store.check(self.cid,t["trigger_id"],"mock","erofs")
        self.assertEqual(v["assertions_passed"],2)
        self.assertEqual(v["kernel_signal_primary"],"EROFS")

    def test_hybrid_union(self):
        with patch("asb_audit.trigger_generator._request",return_value=GOOD):
            t = self.make("hybrid")
        self.assertEqual([r["case"] for r in t["scenario"]],["marker","clean","partial","empty"])
        self.assertEqual(t["source"],"hybrid")

    def test_iteration_limit(self):
        with patch("asb_audit.trigger_generator._request",return_value=None) as client:
            t = self.make("llm",3)
            self.assertEqual(client.call_count,3)
            self.assertEqual(t["status"],"BLOCKED_BY_POLICY")
            self.assertFalse(t["scenario"])

    def test_no_device_stub(self):
        t = self.make()
        v = self.store.check(self.cid,t["trigger_id"],"cuttlefish_stub")
        self.assertEqual(v["verdict"],"INCONCLUSIVE")
        self.assertEqual(v["assertions"],[])
        self.assertIsNone(v["confidence"])

    def test_revalidate_saved_scenario(self):
        t = self.make()
        t["scenario"][0]["expected"]="ERROR"
        path = self.store.root/"plans"/t["trigger_id"]/"trigger_result.json"
        path.write_text(json.dumps(t))
        v = self.store.check(self.cid,t["trigger_id"],"mock")
        self.assertEqual(v["verdict"],"BLOCKED_BY_POLICY")

    def test_no_dry_execution(self):
        with self.assertRaises(ValueError):
            self.store.check(self.cid,self.make("dry-run")["trigger_id"],"mock")

    def test_import_privacy(self):
        t = self.make()
        v = self.store.check(self.cid,t["trigger_id"],"log_import",log="BUG: KFENCE MY_PRIVATE_LINE")
        self.assertEqual(v["kernel_signal_primary"],"KFENCE")
        self.assertEqual(v["verdict"],"INCONCLUSIVE")
        for path in self.store.root.rglob("*"):
            if path.is_file():
                self.assertNotIn("MY_PRIVATE_LINE",path.read_text(encoding="utf8"))
