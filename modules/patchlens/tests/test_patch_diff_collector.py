"""Synthetic metadata only. No external patches, repositories or devices."""
from contextlib import redirect_stderr
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator, FormatChecker

from fs_ml import fs_ml, router
from research_trigger_engine import patch_diff_collector as collector

# The placeholder ID follows the synthetic verification fixture in tools.check.
SYNTHETIC_CVE = "CVE-2099-1000"
PATHS = {"fs/ext4/sample.c": "ext4", "fs/f2fs/sample.c": "F2FS",
         "fs/erofs/sample.c": "EROFS", "system/vold/sample.cpp": "vold"}
HUNK = "@@ -1 +1 @@ sample_label\n-old label\n+new label\n"


def synthetic_diff(path):
    return f"--- a/{path}\n+++ b/{path}\n{HUNK}"


def checksums():
    return [hashlib.sha256((fs_ml.ROOT / f).read_bytes()).hexdigest()
            for f in ("models/fs.json", "data/training.json")]


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.validator = Draft202012Validator(json.loads(collector.SCHEMA.read_bytes()),
                                              format_checker=FormatChecker())
        for name in ("socket.create_connection", "socket.socket.connect",
                     "urllib.request.urlopen", "http.client.HTTPConnection.connect"):
            guard = patch(name, side_effect=AssertionError("Network forbidden"))
            mock = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(mock.assert_not_called)

    def validate(self, records):
        for record in records:
            self.validator.validate(record)
            self.assertIs(record["generation_eligible"], False)
            self.assertEqual(record["route"]["rule_score_contribution"], 0)
            self.assertNotIn("score", record["route"])
        return records

    def parse(self, text, **kwargs):
        return self.validate(collector.collect(text, **kwargs))

    def test_unified_paths_and_negative_control(self):
        text = "".join(synthetic_diff(f) for f in [*PATHS, "net/sample.c"])
        records = self.parse(text)
        self.assertEqual([r["file"] for r in records], list(PATHS))
        for r in records:
            self.assertEqual(r["source_kind"], "unified_diff")
            self.assertEqual(r["subsystem_hint"], PATHS[r["file"]])
            self.assertEqual(r["function"], "sample_label")
            self.assertEqual(r["diff"], synthetic_diff(r["file"]))
            self.assertEqual((r["commit_id"], r["date"], r["cve"]), ("unknown", "unknown", []))
        other = self.parse(text, include_other=True)[-1]
        self.assertEqual((other["file"], other["subsystem_hint"]), ("net/sample.c", "other"))

    def test_synthetic_git_show_and_cve_router(self):
        # This ID is a digest of fixture text, never a claimed upstream commit.
        for path, label in PATHS.items():
            part = f"diff --git a/{path} b/{path}\n" + synthetic_diff(path)
            synthetic_id = hashlib.sha256(part.encode()).hexdigest()
            msg = (f"commit {synthetic_id}\nAuthor: Synthetic fixture\n"
                   "Date:   Thu Dec 18 12:00:00 2025 +0000\n\n"
                   f"    Synthetic label {SYNTHETIC_CVE}\n\n"
                   "    Fixes: fixture-only\n    Bug: A-1234\n\n")
            with patch.object(router, "route_cve", wraps=router.route_cve) as route:
                record, = self.parse(msg + part)
                route.assert_called_once()
                self.assertEqual(route.call_args.args[0]["cve"], SYNTHETIC_CVE)
            self.assertEqual(record["source_kind"], "local_git")
            self.assertEqual(record["commit_id"], synthetic_id)
            self.assertEqual(record["file"], path)
            self.assertEqual(record["date"], "2025-12-18")
            self.assertEqual(record["description"], "Synthetic label " + SYNTHETIC_CVE)
            self.assertEqual(record["fixes"], ["fixture-only", "A-1234"])
            self.assertEqual(record["cve"], [SYNTHETIC_CVE])
            self.assertEqual(record["function"], "sample_label")
            self.assertEqual(record["diff"], part)
            self.assertEqual(record["route"]["fs_relevance"], label)
            self.assertEqual(record["route"]["algorithm"], "route_cve")

    def test_snapshot_recomputes_route_and_never_enables_generation(self):
        rows = [{"file": f, "diff": HUNK, "description": "Synthetic A-2345",
                 "date": "2025-12-18", "generation_eligible": True,
                 "route": {"rule_score_contribution": 99},
                 "cve": [SYNTHETIC_CVE] if i % 2 else []}
                for i, f in enumerate(PATHS)]
        records = self.parse(json.dumps({"commits": rows}))
        self.assertEqual(len(records), len(PATHS))
        for src, rec in zip(rows, records):
            self.assertEqual(rec["source_kind"], "json_snapshot")
            for key in ("file", "date", "diff", "description", "cve"):
                self.assertEqual(rec[key], src[key])
            self.assertEqual(rec["fixes"], ["A-2345"])
            self.assertEqual(rec["route"]["algorithm"], "route_cve" if src["cve"] else "softmax_v3")
            self.assertFalse(self.validator.is_valid({**rec, "generation_eligible": True}))

    def test_frozen_model_without_cve(self):
        before = checksums()
        decide = fs_ml.decision
        with (patch.object(fs_ml, "features", wraps=fs_ml.features) as features,
              patch.object(fs_ml, "predict", wraps=fs_ml.predict) as predict,
              patch.object(fs_ml, "decision", wraps=fs_ml.decision) as decision,
              patch.object(router, "route_cve", side_effect=AssertionError("No CVE"))):
            records = self.parse("".join(synthetic_diff(f) for f in PATHS))
            for method in (features, predict, decision):
                self.assertEqual(method.call_count, len(PATHS))
            for rec, call in zip(records, decision.call_args_list):
                self.assertEqual(rec["route"]["algorithm"], "softmax_v3")
                self.assertEqual(rec["route"]["fs_relevance"], decide(call.args[0]))
        self.assertEqual(checksums(), before)

    def test_missing_and_uncertain_model(self):
        text = synthetic_diff("fs/erofs/sample.c")
        for context in (patch.object(fs_ml, "read_model", return_value=None),
                        patch.object(fs_ml, "predict", return_value={"ext4": .51, "EROFS": .49})):
            with context:
                rec, = self.parse(text)
                route = rec["route"]
                self.assertEqual((route["fs_relevance"], route["route_source"],
                                  route["confidence"]), ("unknown", "abstain", None))

    def test_header_like_content_remains_in_the_same_file(self):
        part = ("--- a/fs/ext4/sample.c\n+++ b/fs/ext4/sample.c\n"
                "@@ -1,2 +1,2 @@\n--- old label\n+++ new label\n context\n")
        next_part = synthetic_diff("system/vold/sample.cpp")
        rows = self.parse(part + next_part)
        self.assertEqual([r["diff"] for r in rows], [part, next_part])

    def test_deleted_file_and_unnamed_hunk(self):
        text = "--- a/fs/ext4/sample.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-label\n"
        rec, = self.parse(text)
        self.assertEqual((rec["file"], rec["function"]), ("fs/ext4/sample.c", "unknown"))

    def test_malformed_and_oversized_input(self):
        text = synthetic_diff("fs/ext4/sample.c")
        for bad in (text + "\x00", text + "x" * collector.MAX_DIFF,
                    json.dumps({"diff": text + "\x00"}), text.replace("ext4/", "ext4/../"),
                    json.dumps({"file": "fs/f2fs/sample.c", "diff": text}),
                    json.dumps({"diff": text, "cve": ["invalid"]}), "missing diff"):
            with self.subTest(prefix=bad[:32]), self.assertRaises(ValueError):
                self.parse(bad)

    def test_cli_validates_before_export_and_confines_writes(self):
        with TemporaryDirectory() as td, patch.object(collector, "ROOT", Path(td).resolve()):
            root = collector.ROOT
            src = root / "synthetic.txt"
            src.write_text(synthetic_diff("fs/f2fs/sample.c"), encoding="utf8")
            dest = root / "runtime" / "synthetic.json"

            def run(path):
                collector.main(["--input", str(src), "--out", str(path)])

            run(dest)
            records = self.validate(json.loads(dest.read_bytes()))
            self.assertEqual(len(records), 1)
            saved = dest.read_bytes()
            for invalid in (dest, root / "schemas" / "wrong.json",
                            root / "results" / "real-ml-05" / "wrong.json",
                            root / "runtime" / ".." / "wrong.json"):
                with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                    run(invalid)
            self.assertEqual(dest.read_bytes(), saved)
            data = root / "results" / "output.json"
            with (patch.object(collector, "_route", return_value={}),
                  self.assertRaises(SystemExit), redirect_stderr(io.StringIO())):
                run(data)
            self.assertFalse(data.exists())
            run(data)
            self.assertEqual(self.validate(json.loads(data.read_bytes())), records)
