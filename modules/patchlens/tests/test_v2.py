"""Offline regression suite for the second iteration."""
import csv
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch

from asb_audit.core import analyze
from asb_audit.guardrail import guardrail
from asb_audit.ml import ROOT, fit, predict
from asb_audit.verifier import classify
from asb_audit.workflow import Store
from experiments.train import train
from experiments.eval_report import write_summary

RAW = (ROOT/"data/demo.json").read_bytes()
REF = date(2026,12,17)


class MLTests(unittest.TestCase):
    def test_insufficient(self):
        self.assertIsNone(fit([{"hint":"demo", "label":"none"}]))
        self.assertEqual(predict(None, "demo"), {})
        report = analyze(RAW, REF, enabled=False)
        self.assertEqual(report["ml_mode"], "heuristics_only")
        self.assertEqual(report["rows"][0]["fs_relevance"]["source"], "explicit")

    def test_reproducible(self):
        with tempfile.TemporaryDirectory() as tmp:
            model, metrics = Path(tmp)/"m", Path(tmp)/"r"
            a = train(out=model,metrics=metrics)
            b = train(out=model,metrics=metrics)
            self.assertEqual(a,b)
            self.assertEqual(len(a["predictions"]), 20)
            self.assertEqual(sum(map(sum,a["confusion_matrix"])),20)

    def test_uncertainty(self):
        r = analyze(RAW, REF)
        x = r["rows"][-1]
        self.assertEqual(x["tier"],"P2")
        self.assertEqual(x["fs_relevance"]["label"], "unknown")
        self.assertEqual(x["features"]["age_days"],711)
        self.assertEqual(x["features"]["cwe_class_guess"],"unknown")

    def test_separate(self):
        r = analyze(RAW, REF, hints={"CVE-2099-90005":{"path_hints":["volume manager"]}})
        self.assertEqual(r["rows"][-1]["score"],55)
        self.assertEqual(r["rows"][-1]["filesystems"],[])


class ReviewTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.s = Store(root.name)
        self.r = analyze(RAW, REF)
        self.a = self.s.prepare(self.r,RAW)
        self.id = self.r["rows"][0]["cve"]

    def test_strict_gate(self):
        self.assertEqual(guardrail({"checks":["history","regression"]})["status"],"PASSED")
        for value in ["socket","connect","setenforce","system","execve","wget","/dev/block",
                      "commit_creds","bind","curl","nc","ssh","chmod 777","modprobe_path",
                      "prepare_kernel_cred","http","network header","any C code"]:
            result = guardrail({"checks":[value]})
            self.assertEqual(result["status"],"BLOCKED_BY_POLICY")
        for val in [None,[],{"checks":[]},{"checks":["history"],"code":"x"},
                    {"checks":["history","history"]},{"checks":[{"checks":None}]}]:
            self.assertEqual(guardrail(val)["status"],"BLOCKED_BY_POLICY")

    def test_block_without_retention(self):
        with patch("asb_audit.trigger_generator._request",return_value={"code":"DO_NOT_RETAIN"}):
            t=self.s.create(self.a,self.id,"llm")
        run=self.s.check(self.id,t["trigger_id"],"mock")
        self.assertEqual(run["verdict"],"BLOCKED_BY_POLICY")
        self.assertEqual(len(list(self.s.root.rglob("*.blocked.txt"))),1)
        for f in self.s.root.rglob("*"):
            if f.is_file():
                self.assertNotIn("DO_NOT_RETAIN",f.read_text(encoding="utf8"))

    def test_fallback(self):
        with patch("asb_audit.trigger_generator._request",side_effect=TimeoutError):
            self.assertEqual(self.s.create(self.a,self.id,"llm")["source"],"fallback")

    def test_dry_run(self):
        with patch("asb_audit.trigger_generator._request") as client:
            t=self.s.create(self.a,self.id,"dry-run")
            client.assert_not_called()
        self.assertEqual(t["source"],"dry-run")

    def test_fixture_outcomes(self):
        t=self.s.create(self.a,self.id,"rules")
        for name,expected in zip(["signal","clean","patched","ambiguous","error"],
                                  ["CONFIRMED","NOT_REPRODUCED","PATCHED","INCONCLUSIVE","ERROR"]):
            run=self.s.check(self.id,t["trigger_id"],"mock",name)
            self.assertTrue(run["simulated"])
            self.assertEqual(run["verdict"],expected)
            self.assertEqual(run["cve_status"],"REVIEW_REQUIRED")
        self.assertEqual(len((self.s.root/"verification_results.csv").read_bytes().splitlines()),6)
        with (self.s.root/"verification_results.csv").open(encoding="utf8", newline="") as f:
            self.assertEqual(len(list(csv.DictReader(f))),5)
        self.assertEqual(write_summary(self.s.root)["runs"],5)
        self.assertEqual(self.s.metrics()["plans"],1)

    def test_import_is_inconclusive(self):
        for sig in ["KASAN","KFENCE","BUG:","Call Trace:","EXT4-fs error","F2FS-fs error","EROFS error"]:
            v,m,_ = classify(sig)
            self.assertIsNotNone(m)
            self.assertEqual(v,"INCONCLUSIVE")
        self.assertEqual(classify("PATCH_ATTESTED_DEMO")[0],"INCONCLUSIVE")
        t=self.s.create(self.a,self.id,"rules")
        run=self.s.check(self.id,t["trigger_id"],"cuttlefish",log="KFENCE: PRIVATE_TEXT")
        self.assertFalse(run["simulated"])
        self.assertNotIn("PRIVATE_TEXT",json.dumps(self.s.run_detail(run["run_id"])))
        with self.assertRaises(ValueError):
            self.s.check(self.id,t["trigger_id"],"cuttlefish",log="x"*65537)

    def test_binding(self):
        t=self.s.create(self.a,self.id,"rules")
        with self.assertRaises(ValueError):
            self.s.check("CVE-2099-90002",t["trigger_id"],"mock")
        with self.assertRaises(ValueError):
            self.s.run_detail("../other")
