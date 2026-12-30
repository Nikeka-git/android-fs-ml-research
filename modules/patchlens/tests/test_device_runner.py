"""CI contracts using synthetic observations only. No compiler or device required."""
from datetime import datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator

from research_trigger_engine import device_runner as runner
from research_trigger_engine.templates import TEMPLATES, VOLD_METADATA_ONLY

CODE = TEMPLATES["ext4_journal_metadata_probe"]


class DeviceRunnerTests(unittest.TestCase):
    def setUp(self):
        for name in ("socket.socket.connect", "socket.create_connection", "socket.getaddrinfo",
                     "urllib.request.urlopen", "subprocess.run", "subprocess.Popen"):
            guard = patch(name, side_effect=AssertionError("Offline CI only"))
            mock = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(mock.assert_not_called)
        schema = json.loads(runner.SCHEMA.read_bytes())
        Draft202012Validator.check_schema(schema)
        self.validator = Draft202012Validator(schema)

    def observe(self, code=CODE, **kwargs):
        result = runner.run_device_probe(code, **kwargs)
        self.validator.validate(result)
        self.assertIs(result["simulated"], kwargs.get("mode") == "mock")
        self.assertIs(result["executed"], False)
        return result

    def assert_skip(self, result, reason):
        self.assertEqual(result["status"], "SKIPPED")
        self.assertEqual(result["skip_reason"], reason)
        self.assertEqual(result["verdict"], "SKIPPED")
        self.assertIsNone(result["remote_path"])
        self.assertIsNone(result["evidence_sha256"])
        self.assertEqual(result["compile_status"],
                         "skipped_no_ndk" if reason == "skipped_no_ndk" else "not_run")

    def test_ndk_default_disabled_and_missing(self):
        with patch.object(runner, "_find_ndk", side_effect=AssertionError("No discovery")):
            self.assert_skip(self.observe(), "skipped_no_ndk")
            self.assert_skip(self.observe(allow_ndk=False), "skipped_no_ndk")
            with patch.dict(os.environ, ALLOW_NDK="no"):
                self.assert_skip(self.observe(allow_ndk=True), "skipped_no_ndk")
        with TemporaryDirectory() as td, patch.dict(os.environ, ALLOW_NDK="yes"):
            self.assert_skip(self.observe(allow_ndk=True, ndk_path=td), "skipped_no_ndk")
            out = Path(td) / "fixture"
            self.assertEqual(runner.compile_android_probe(CODE, out), "skipped_no_ndk")
            self.assertFalse(out.exists())

    def test_mocked_tool_discovery_never_claims_device_execution(self):
        with (patch.dict(os.environ, ALLOW_NDK="yes", ALLOW_ADB="yes"),
              patch.object(runner, "_find_ndk", return_value="mock-compiler"),
              patch.object(runner, "compile_android_probe", side_effect=AssertionError("Too early")),
              patch.object(runner.shutil, "which", return_value=None) as locate):
            self.assert_skip(self.observe(allow_ndk=True), "skipped_no_adb")
            with patch.dict(os.environ, ALLOW_ADB="no"):
                self.assert_skip(self.observe(allow_ndk=True, allow_adb=True), "skipped_no_adb")
            locate.assert_not_called()
            self.assert_skip(self.observe(allow_ndk=True, allow_adb=True), "skipped_no_adb")
            locate.return_value = "mock-bridge"
            with patch.object(runner._USB, "available", return_value=False):
                self.assert_skip(self.observe(allow_ndk=True, allow_adb=True), "skipped_no_device")

    def test_policy_precedes_build_and_delivery(self):
        adapter = runner.MockAdapter()
        denied = {"verified": True, "generation_eligible": False}
        cases = [
            ("", {}), (CODE.replace("alarm(10);", ""), {}),
            (CODE, {"card": denied}), (CODE, {"candidate": denied}),
            (CODE, {"card": {"generation_eligible": True, "verified": False}}),
            (CODE, {"card": {"generation_eligible": True}}),
            (CODE, {"card": {"verified": True, "generation_eligible": True, "meta": denied}}),
            (CODE, {"card": {}}), (TEMPLATES["vold_mount_policy_probe"], {}),
            (CODE + "\n/* altered */", {}),
        ]
        for code, options in cases:
            result = self.observe(code, mode="mock", adapter=adapter, **options)
            for key in ("status", "verdict", "guardrail_status"):
                self.assertEqual(result[key], "BLOCKED_BY_POLICY")
            self.assertEqual(result["compile_status"], "not_run")
        self.assertEqual(self.observe(adapter=adapter)["status"], "BLOCKED_BY_POLICY")
        with patch.object(runner, "_find_ndk", side_effect=AssertionError("Gate first")):
            self.assertEqual(self.observe(card=denied, allow_ndk=True)["status"], "BLOCKED_BY_POLICY")
        self.assertEqual(adapter.calls, [])

    def test_remote_path_bounds_and_timeout(self):
        adapter = runner.MockAdapter()
        for path in ("/tmp/sample", runner.REMOTE, runner.REMOTE + ".", runner.REMOTE + "../x",
                     runner.REMOTE + "a..b", runner.REMOTE + "a/x", runner.REMOTE + "a;b",
                     runner.REMOTE + "a b", runner.REMOTE + "a\n", runner.REMOTE + "a|b"):
            result = self.observe(mode="mock", adapter=adapter, remote_path=path)
            self.assertEqual(result["status"], "BLOCKED_BY_POLICY")
            self.assertIsNone(result["remote_path"])
        for timeout in (0, 31, True, 2.5):
            with self.assertRaises(ValueError):
                runner.run_device_probe(CODE, mode="mock", adapter=adapter, timeout_sec=timeout)
        self.assertEqual(adapter.calls, [])

    def test_compile_arguments_sequence_and_cleanup(self):
        path = runner.REMOTE + "fixture_1.test"
        adapter = runner.MockAdapter("old\n", "old\nclean\n")
        result = self.observe(VOLD_METADATA_ONLY, mode="mock", adapter=adapter, timeout_sec=30,
                              remote_path=path, target_abi="x86_64",
                              card={"verified": True, "generation_eligible": True})
        args, shell, timeout = adapter.compile_args
        self.assertEqual(args, ("mock-clang", "--target=x86_64-linux-android24",
                                "-std=c99", "-Wall", "-Wextra", "-x", "c", "-", "-o", "probe"))
        self.assertIs(shell, False)
        self.assertEqual(timeout, 30)
        self.assertEqual(adapter.calls, ["compile", "before", "deliver",
                                        ("timeout", 30, path), "after", "cleanup"])
        self.assertEqual(result["compile_status"], "PASSED")
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["verdict"], "NO_SIGNAL")

    def test_only_new_diagnostics_are_counted(self):
        old = "KASAN synthetic\nEXT4-fs error synthetic\n"
        for delta, expected in [
            ("", []), ("clean\n", []), ("KASAN synthetic\n", ["KASAN"]),
            ("KFENCE\n", ["KFENCE"]), ("BUG: synthetic\n", ["BUG"]),
            ("EXT4-fs\n", ["EXT4"]), ("F2FS-fs error\n", ["F2FS"]),
            ("EROFS\n", ["EROFS"]), ("Call Trace:\n", ["TRACE"]),
            ("Call Trace:\nBUG: synthetic\nKASAN\nKASAN\n", ["KASAN", "BUG", "TRACE"]),
        ]:
            with self.subTest(delta=delta):
                result = self.observe(mode="mock", adapter=runner.MockAdapter(old, old + delta))
                verdict = "NO_SIGNAL" if not expected else (
                    "INCONCLUSIVE" if expected == ["TRACE"] else "CONFIRMED")
                self.assertEqual(result["verdict"], verdict)
                self.assertEqual(result["markers"], expected)
                self.assertEqual(result["kernel_signal_primary"], expected[0] if expected else None)
                self.assertEqual(result["evidence_sha256"], sha256(delta.encode()).hexdigest())

    def test_incomplete_observations_never_confirm(self):
        for adapter in (runner.MockAdapter("old\n", "old\nKASAN", truncated=True),
                        runner.MockAdapter("old\n", "KFENCE\n"),
                        runner.MockAdapter("old\n", "old\nBUG:\n", timed_out=True)):
            result = self.observe(mode="mock", adapter=adapter)
            self.assertEqual(result["verdict"], "INCONCLUSIVE")
            self.assertEqual(result["status"], "TIMEOUT" if adapter.timed_out else "COMPLETED")
            self.assertEqual(adapter.calls[-2:], ["after", "cleanup"])
        self.assertIsNone(runner.parse_diagnostic_markers("dropped\n", "BUG:\n")["evidence_sha256"])

    def test_failed_compile_or_delivery(self):
        adapter = runner.MockAdapter(compile_returncode=1)
        result = self.observe(mode="mock", adapter=adapter)
        self.assertEqual((result["status"], result["compile_status"]), ("ERROR", "FAILED"))
        self.assertEqual(adapter.calls, ["compile"])
        adapter = runner.MockAdapter()
        with patch.object(adapter, "deliver", side_effect=OSError("private details")):
            result = self.observe(mode="mock", adapter=adapter)
        self.assertEqual(result["verdict"], "ERROR")
        self.assertNotIn("private details", json.dumps(result))
        self.assertEqual(adapter.calls[-1], "cleanup")

    def test_external_timeout_still_takes_after_snapshot(self):
        adapter = runner.MockAdapter("", "KASAN\n")
        with patch.object(adapter, "run", side_effect=subprocess.TimeoutExpired("synthetic", 1)):
            result = self.observe(mode="mock", timeout_sec=1, adapter=adapter)
        self.assertEqual((result["status"], result["verdict"]), ("TIMEOUT", "INCONCLUSIVE"))
        self.assertEqual(adapter.calls[-2:], ["after", "cleanup"])

    def test_redacted_json_lines_and_schema_rejects_false_success(self):
        with TemporaryDirectory() as td:
            trail = Path(td) / "audit_trail.jsonl"
            delta = "KASAN private_tail\n"
            adapter = runner.MockAdapter("private_head\n", "private_head\n" + delta)
            result = self.observe(mode="mock", adapter=adapter, trail_path=trail,
                                  remote_path=runner.REMOTE + "private_filename")
            skipped = self.observe(trail_path=trail)
            blocked = self.observe("", trail_path=trail)
            text = trail.read_text(encoding="utf8")
            self.assertNotIn("private_", text)
            events = [json.loads(line) for line in text.splitlines()]
            self.assertEqual(len(events), 3)
            for event, record in zip(events, (result, skipped, blocked)):
                self.assertEqual(event.pop("event"), "device_run")
                stamp = datetime.fromisoformat(event.pop("timestamp"))
                self.assertEqual(stamp.utcoffset(), timedelta(0))
                self.validator.validate(event)
                self.assertEqual(event["run_id"], record["run_id"])
                self.assertEqual(event["evidence_sha256"], record["evidence_sha256"])
            self.assertEqual(result["evidence_sha256"], sha256(delta.encode()).hexdigest())
            for bad in ({**result, "executed": True}, {**result, "simulated": False},
                        {**result, "remote_path": runner.REMOTE + "../x"},
                        {**skipped, "executed": True}, {**blocked, "verdict": "CONFIRMED"}):
                self.assertFalse(self.validator.is_valid(bad))
