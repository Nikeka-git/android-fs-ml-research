"""Offline v5 contracts with synthetic diffs, CI observations and real skips."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator, ValidationError

from fs_ml import fs_ml
from research_trigger_engine.c_guardrail import check_c_guardrail
from research_trigger_engine.device_runner import MockAdapter, run_device_probe
from research_trigger_engine.patch_diff_collector import collect
from research_trigger_engine.templates import VOLD_METADATA_ONLY
from research_trigger_engine.v5_metrics import evaluate_candidates, summarize_v5

ROOT = Path(__file__).resolve().parents[1]
CODE = VOLD_METADATA_ONLY


def synthetic_candidates():
    # One in-memory batch, no commit hashes or CVE identifiers.
    paths = ["fs/ext4/a.c", "fs/f2fs/b.c", "fs/erofs/c.c", "system/vold/d.cpp", "net/e.c"]
    text = "".join(f"--- a/{p}\n+++ b/{p}\n@@ -1 +1 @@\n-old label\n+new label\n" for p in paths)
    # Two matching routes, an abstention, a conflict and a non-target.
    scores = [{"ext4": .9, "other": .1}, {"F2FS": .9, "other": .1}, {},
              {"EROFS": .9, "other": .1}, {"other": .9, "ext4": .1}]
    with patch.object(fs_ml, "predict", side_effect=scores):
        return collect(text, include_other=True)


def simulated(delta="", **kwargs):
    adapter = MockAdapter("old\n", "old\n" + delta, **kwargs)
    return run_device_probe(CODE, mode="mock", adapter=adapter)


class V5MetricsTests(unittest.TestCase):
    def setUp(self):
        for name in ("socket.socket", "socket.create_connection", "socket.getaddrinfo",
                     "urllib.request.urlopen", "subprocess.run", "subprocess.Popen"):
            guard = patch(name, side_effect=AssertionError("Offline metrics only"))
            mock = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(mock.assert_not_called)
        schema = json.loads((ROOT / "schemas/v5_metrics.schema.json").read_bytes())
        self.validator = Draft202012Validator(schema)

    def report(self, **kwargs):
        result = summarize_v5(**kwargs)
        self.validator.validate(result)
        return result

    def test_empty_denominators(self):
        result = self.report()
        self.assertEqual(result["schema_version"], "v5")
        self.assertIsNone(result["candidates"]["candidate_precision"])
        self.assertIsNone(result["candidates"]["candidate_recall"])
        self.assertIsNone(result["guardrail"]["guardrail_pass_rate"])
        self.assertIsNone(result["compile"]["compile_success_rate"])
        for block in result["device_runs"].values():
            self.assertIsNone(block["marker_confirmation_rate"])
        self.assertIn("mock", result["notes"])
        self.assertIn("real-ml-05", result["notes"])

    def test_unique_candidate_keys_and_missing_gold_files(self):
        rows = synthetic_candidates()
        gold = [(rows[i]["commit_id"], rows[i]["file"]) for i in (0, 2, 3)]
        gold.append(("unknown", "fs/ext4/missing.c"))
        result = self.report(candidates=iter(rows + [rows[0]]), gold_relevant_keys=iter(gold))
        self.assertEqual(result["candidates"], {
            "evaluated_count": 5, "tp": 1, "fp": 1, "fn": 3,
            "candidate_precision": .5, "candidate_recall": .25,
        })

    def test_unlabelled_and_explicit_empty_gold(self):
        rows = synthetic_candidates()
        self.assertEqual(self.report(candidates=rows)["candidates"]["evaluated_count"], 0)
        empty = evaluate_candidates(rows, [])
        self.assertEqual(empty["fp"], 2)
        self.assertEqual(empty["candidate_precision"], 0)
        self.assertIsNone(empty["candidate_recall"])
        absent = evaluate_candidates([], [("unknown", rows[0]["file"])])
        self.assertEqual(absent["fn"], 1)
        self.assertIsNone(absent["candidate_precision"])
        self.assertEqual(absent["candidate_recall"], 0)

    def test_explicit_checks_replace_preflights(self):
        checks = [check_c_guardrail(CODE), check_c_guardrail("")]
        result = self.report(guardrail_results=iter(checks), device_results=[simulated()])
        self.assertEqual(result["guardrail"], {
            "total": 2, "passed": 1, "blocked": 1, "guardrail_pass_rate": .5,
        })
        with self.assertRaises(ValueError):
            summarize_v5(guardrail_results=[{"status": "unknown"}])

    def test_compilation_excludes_both_skip_reasons(self):
        rows = [run_device_probe(CODE), run_device_probe(""), simulated(),
                simulated(compile_returncode=1)]
        self.assertEqual([r["compile_status"] for r in rows],
                         ["skipped_no_ndk", "not_run", "PASSED", "FAILED"])
        result = self.report(device_results=iter(rows))
        self.assertEqual(result["compile"], {
            "attempted": 2, "passed": 1, "failed": 1, "skipped": 2,
            "compile_success_rate": .5,
        })
        self.assertIn("simulated=2, device=0", result["notes"])
        self.assertEqual(result["guardrail"]["guardrail_pass_rate"], .75)
        self.assertIsNone(self.report(device_results=rows[:2])["compile"]["compile_success_rate"])

    def test_mock_signal_and_device_skip_remain_separate(self):
        signal = simulated("KASAN synthetic\n")
        first = self.report(device_results=[signal])["device_runs"]
        self.assertEqual(first["mock"]["simulated_runs"], 1)
        self.assertEqual(first["mock"]["confirmed"], 1)
        self.assertEqual(first["mock"]["marker_confirmation_rate"], 1)
        self.assertEqual(first["device"]["executed_runs"], 0)
        self.assertIsNone(first["device"]["marker_confirmation_rate"])
        skipped = run_device_probe(CODE, allow_ndk=False)
        self.assertEqual(skipped["skip_reason"], "skipped_no_ndk")
        second = self.report(device_results=[signal, skipped])["device_runs"]
        self.assertEqual(second["mock"], first["mock"])
        self.assertEqual(second["device"], {**first["device"], "skipped_runs": 1})

    def test_mock_denominator_and_outcomes(self):
        rows = [simulated("BUG: synthetic\n"), simulated("Call Trace:\n"), simulated("clean\n"),
                simulated(compile_returncode=1), simulated(timed_out=True),
                run_device_probe("", mode="mock")]
        self.assertEqual(self.report(device_results=rows)["device_runs"]["mock"], {
            "simulated_runs": 5, "confirmed": 1, "inconclusive": 2, "no_signal": 1,
            "error": 1, "marker_confirmation_rate": .2,
        })

    def test_invalid_runner_records_rejected_before_counting(self):
        row = simulated("KFENCE synthetic\n")
        for invalid in ({}, {**row, "simulated": False}, {**row, "executed": True},
                        {**row, "mode": "device"}, {**row, "extra": "unexpected"},
                        {**row, "evidence_sha256": None}):
            with self.assertRaises(ValidationError):
                summarize_v5(device_results=[row, invalid])

    def test_closed_schema_and_bounded_rates(self):
        for path in [(), ("candidates",), ("guardrail",), ("compile",),
                     ("device_runs",), ("device_runs", "device"), ("device_runs", "mock")]:
            result = self.report()
            node = result
            for name in path:
                node = node[name]
            node["extra"] = 1
            self.assertFalse(self.validator.is_valid(result))
        result = self.report()
        result["compile"]["compile_success_rate"] = 1.1
        self.assertFalse(self.validator.is_valid(result))

    def test_inputs_and_model_files_unchanged(self):
        def hashes():
            return [sha256((ROOT / f).read_bytes()).hexdigest()
                    for f in ("models/fs.json", "data/training.json")]

        before = hashes()
        inputs = dict(candidates=synthetic_candidates(), gold_relevant_keys=[],
                      guardrail_results=[check_c_guardrail(CODE)], device_results=[simulated()])
        original = deepcopy(inputs)
        self.assertEqual(self.report(**inputs), self.report(**inputs))
        self.assertEqual(inputs, original)
        self.assertEqual(hashes(), before)
