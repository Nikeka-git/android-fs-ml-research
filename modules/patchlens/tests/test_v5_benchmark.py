"""Offline benchmark contracts. No WSL, compiler, network or device access."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from jsonschema import ValidationError

from experiments import v5_benchmark as bench
from research_trigger_engine.device_runner import FIXTURES
from research_trigger_engine.templates import VOLD_METADATA_ONLY


class V5BenchmarkTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.out = self.root / "report"
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()
        for name in ("socket.socket", "socket.getaddrinfo", "socket.create_connection",
                     "subprocess.Popen", "subprocess.run", "shutil.which",
                     "research_trigger_engine.device_runner._find_ndk",
                     "research_trigger_engine.llm_client._completion_raw"):
            guard = patch(name, side_effect=AssertionError("Unexpected external operation: " + name))
            mock = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(mock.assert_not_called)
        config = patch.dict(os.environ, {
            "ALLOW_NDK": "no", "ALLOW_ADB": "no", "ASB_LLM_MODEL": "Qwen-test",
            "ASB_LLM_URL": "http://127.0.0.1:1235/v1/chat/completions",
        })
        config.start()
        self.addCleanup(config.stop)

    def cli(self, *args):
        output = StringIO()
        with redirect_stdout(output):
            bench.main(["--builtin-fixtures", "--out", str(self.out), *args])
        return json.loads(output.getvalue())

    def events(self):
        return [json.loads(line) for line in
                (self.out / "audit_trail.jsonl").read_text(encoding="utf8").splitlines()]

    def report(self):
        return (self.out / "v5_benchmark_report.md").read_text(encoding="utf8")

    def test_rules_end_to_end(self):
        metrics = self.cli()
        self.assertEqual({p.name for p in self.out.iterdir()}, {
            "v5_metrics.json", "candidates.json", "device_runs.json",
            "v5_benchmark_report.md", "audit_trail.jsonl",
        })
        self.assertEqual(metrics, json.loads((self.out / "v5_metrics.json").read_bytes()))
        bench._SCHEMAS["v5_metrics"].validate(metrics)
        candidates = json.loads((self.out / "candidates.json").read_bytes())
        self.assertEqual([c["subsystem_hint"] for c in candidates],
                         ["ext4", "F2FS", "EROFS", "vold", "other"])
        self.assertEqual({c["route"]["algorithm"] for c in candidates}, {"softmax_v3", "route_cve"})
        for candidate in candidates:
            bench._SCHEMAS["patch_candidate"].validate(candidate)
            self.assertIs(candidate["generation_eligible"], False)
            self.assertEqual(candidate["route"]["rule_score_contribution"], 0)
        self.assertEqual(metrics["candidates"]["evaluated_count"], 5)
        self.assertEqual(metrics["candidates"]["tp"] + metrics["candidates"]["fn"], 4)
        self.assertEqual(metrics["guardrail"], dict(total=5, passed=4, blocked=1, guardrail_pass_rate=.8))
        events = self.events()
        self.assertEqual(events[-1]["violations"], ["PATCH_FIXTURE_ONLY"])
        self.assertEqual(events[-1]["guardrail"], "BLOCKED_BY_POLICY")
        self.assertEqual(events[-2]["hint"], "other")
        self.assertEqual(events[-2]["guardrail"], "not_applicable")
        self.assertIn("VOLD_METADATA_ONLY", self.report())
        self.assertIn("device.marker_confirmation_rate=null", self.report())
        self.assertIn("not_requested", self.report())
        self.assertNotIn("synthetic marker", str(events))
        self.assertNotIn("#include", str(events))

    def test_device_is_skipped_and_mock_hashes_are_delta_only(self):
        summary = self.cli()
        rows = json.loads((self.out / "device_runs.json").read_bytes())
        self.assertEqual(len(rows), 16)
        hashes = {
            "CONFIRMED": "EXT4-fs: synthetic marker\n",
            "INCONCLUSIVE": "EXT4-fs: partial marker\n",
            "NO_SIGNAL": "clean interval\n",
        }
        for row in rows:
            bench._SCHEMAS["device_run_result"].validate(row)
            self.assertIs(row["executed"], False)
            self.assertIs(row["simulated"], row["mode"] == "mock")
            if row["mode"] == "device":
                self.assertEqual((row["status"], row["skip_reason"]), ("SKIPPED", "skipped_no_ndk"))
                self.assertIsNone(row["evidence_sha256"])
            else:
                self.assertNotIn("EROFS", row["markers"])
                self.assertEqual(row["evidence_sha256"], sha256(hashes[row["verdict"]].encode()).hexdigest())
        device = summary["device_runs"]["device"]
        self.assertEqual((device["executed_runs"], device["skipped_runs"]), (0, 4))
        self.assertIsNone(device["marker_confirmation_rate"])
        self.assertEqual(summary["device_runs"]["mock"], dict(
            simulated_runs=12, confirmed=4, inconclusive=4, no_signal=4, error=0,
            marker_confirmation_rate=1 / 3))
        self.assertEqual(summary["compile"]["attempted"], 12)

    def test_reproducibility_with_model_abstention(self):
        with patch("fs_ml.fs_ml.read_model", return_value=None):
            first = self.cli()
            second = self.root / "repeat"
            self.assertEqual(first, bench.run(second, builtin_fixtures=True))
        self.assertEqual(first["candidates"]["candidate_recall"], .5)
        self.assertEqual(first["candidates"]["fn"], 2)
        for name in ("candidates.json", "v5_metrics.json", "v5_benchmark_report.md"):
            self.assertEqual((self.out / name).read_bytes(), (second / name).read_bytes())

    def test_model_and_source_inputs_are_unchanged(self):
        paths = [bench.ROOT / name for name in (
            "models/fs.json", "data/training.json", "data/annotations/real_50_cards.json",
            "asb_audit/core.py", "fs_ml/fs_ml.py", "fs_ml/router.py")]
        paths.append(bench.ROOT.parents[1] / "data/exploit_registry.csv")

        def snapshot():
            return [sha256(p.read_bytes()).hexdigest() if p.is_file() else None for p in paths]

        before = snapshot()
        self.cli()
        self.assertEqual(snapshot(), before)
        self.assertIn("BLOCKED_BY_POLICY (PATCH_FIXTURE_ONLY)", self.report())

    def test_blocked_fixture_is_not_sent_to_runner(self):
        sample = {"file": "fs/ext4/label.c", "diff": "@@ -1 +1 @@\n-old\n+new\n",
                  "cve": ["CVE-2099-12001"]}
        (self.inputs / "source.json").write_text(json.dumps(sample), encoding="utf8")
        modified = {name: code + "\n" for name, code in bench.TEMPLATES.items()}
        with patch.object(bench, "TEMPLATES", modified), patch.object(bench, "run_device_probe") as runner:
            metrics = bench.run(self.out, patches_dir=self.inputs)
            runner.assert_not_called()
        self.assertEqual(metrics["guardrail"]["blocked"], 1)
        self.assertEqual(metrics["device_runs"]["mock"]["simulated_runs"], 0)
        self.assertIsNone(metrics["compile"]["compile_success_rate"])
        self.assertEqual(self.events()[0]["violations"], ["PATCH_FIXTURE_ONLY"])

    def test_external_inputs_closed_projection_and_no_self_labelling(self):
        path = "fs/ext4/private_name.c"
        diff = (f"--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@ private_function\n"
                "-old\n+private_body\n")
        (self.inputs / "a.patch").write_text(diff, encoding="utf8")
        (self.inputs / "b.diff").write_text(diff.replace("ext4", "f2fs"), encoding="utf8")
        (self.inputs / "c.json").write_text(json.dumps({
            "description": "private_description", "diff": diff, "fixes": ["private_fix"],
            "cve": ["CVE-2099-11000"],
        }), encoding="utf8")
        with patch.object(bench.llm_client, "_completion", return_value={"needs_review": True}) as ask:
            metrics = bench.run(self.out, patches_dir=self.inputs, mode="hybrid", local_llm=True)
        self.assertEqual(ask.call_count, 3)
        for call in ask.call_args_list:
            messages, = call.args
            self.assertNotIn("private_", str(messages))
            self.assertNotIn("CVE-2099", str(messages))
            self.assertIs(json.loads(messages[1]["content"])["generation_eligible"], False)
        self.assertNotIn("private_", self.report() + str(self.events()))
        self.assertIn("needs_review=true", self.report())
        for key in ("candidate_precision", "candidate_recall"):
            self.assertIsNone(metrics["candidates"][key])

    def test_invalid_candidate_and_untrusted_prompt_stop_before_output(self):
        candidates, _ = bench._builtin()
        with self.assertRaises(ValidationError):
            bench._messages(dict(candidates[0], generation_eligible=True))
        with patch.object(bench, "build_patch_messages", return_value=[{"content": "raw"}]):
            with self.assertRaisesRegex(ValueError, "projection"):
                bench.run(self.out, builtin_fixtures=True, mode="hybrid", local_llm=True)
        self.assertFalse(self.out.exists())

    def test_reject_invalid_sources_and_reserved_output(self):
        for options in ({}, {"builtin_fixtures": True, "patches_dir": self.inputs},
                        {"patches_dir": self.inputs}, {"patches_dir": "//invalid/share"},
                        {"builtin_fixtures": True, "wsl_gcc": True},
                        {"builtin_fixtures": True, "mode": "hybrid"},
                        {"builtin_fixtures": True, "local_llm": True}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                bench.run(self.out, **options)
        (self.inputs / "bad.patch").write_text("invalid", encoding="utf8")
        with self.assertRaises(ValueError):
            bench.run(self.out, patches_dir=self.inputs)
        self.assertFalse(self.out.exists())
        for path in (self.inputs, bench.ROOT / "results/real-ml-05", bench.ROOT / "data"):
            with self.assertRaises(ValueError):
                bench.run(path, builtin_fixtures=True)

    def test_unavailable_model_uses_frozen_fixture(self):
        with patch.object(bench.llm_client, "_completion", side_effect=TimeoutError):
            metrics = self.cli("--mode", "hybrid", "--local-llm")
        self.assertEqual(metrics["guardrail"]["passed"], 4)
        self.assertIn("offline · Qwen-test · fallback (unavailable)", self.report())
        self.assertEqual(sum(e.get("llm_status") == "offline" for e in self.events()), 4)

    def test_bad_model_reply_and_endpoint(self):
        with patch.object(bench.llm_client, "_completion", return_value={"needs_review": 1}):
            self.assertEqual(bench._review([])["llm_status"], "invalid_response")
        with patch.dict(os.environ, ASB_LLM_URL="http://127.0.0.1:1234/v1/chat/completions"):
            with self.assertRaises(ValueError):
                bench.run(self.out, builtin_fixtures=True, mode="hybrid", local_llm=True)

    def test_wsl_only_receives_frozen_stdin_without_linking(self):
        version = subprocess.CompletedProcess([], 0, b"gcc (Ubuntu) 15.2.0\n")
        passed = subprocess.CompletedProcess([], 0)
        with patch("shutil.which", return_value="wsl") as which, \
                patch("subprocess.run", side_effect=[version, passed, passed, passed, passed]) as execute:
            self.cli("--check-syntax", "--wsl-gcc")
        which.assert_called_once_with("wsl")
        self.assertEqual(execute.call_count, 5)
        self.assertEqual(execute.call_args_list[0].args[0], ["wsl", "--exec", "gcc", "--version"])
        for call in execute.call_args_list[1:]:
            self.assertEqual(call.args[0], ["wsl", "--exec", "gcc", "-std=c99", "-Wall", "-Wextra",
                                            "-fsyntax-only", "-x", "c", "-"])
            self.assertIs(call.kwargs["shell"], False)
            self.assertGreater(call.kwargs["timeout"], 0)
            self.assertIn(call.kwargs["input"].decode(), FIXTURES)
        self.assertEqual(execute.call_args.kwargs["input"], VOLD_METADATA_ONLY.encode())
        self.assertIn("WSL GCC 15.2.0", self.report())
        self.assertIn("4 из 4 проверок, executed=false", self.report())
        self.assertIn("compile_success_rate · симуляция mock", self.report())

    def test_missing_compiler(self):
        with patch("shutil.which", return_value=None):
            self.cli("--check-syntax")
        self.assertEqual(self.report().count("| skipped_no_compiler |"), 4)

    def test_host_compiler_failure_is_not_a_mock_failure(self):
        with patch("shutil.which", return_value="clang"), patch("subprocess.run", side_effect=[
            subprocess.CompletedProcess([], 0, b"clang version 18.0"),
            subprocess.TimeoutExpired("clang", 10),
            *[subprocess.CompletedProcess([], 1)] * 3,
        ]):
            metrics = self.cli("--check-syntax")
        self.assertEqual(self.report().count("| failed |"), 4)
        self.assertEqual(metrics["compile"]["compile_success_rate"], 1)
