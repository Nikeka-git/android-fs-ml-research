"""Offline regression tests for the real-CVE evaluation contract."""

import csv
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch

from asb_audit.core import analyze
from experiments.eval_real_ml import (
    ablation_names_removed,
    load_dataset,
    regex_baseline,
    run,
    split_dataset,
)
from fs_ml.fs_ml import LABELS, MODEL, ROOT, context


def examples(size=8):
    """Small controlled fixture with independent text cues and unique document terms."""
    clues = [
        "journal inode transaction",
        "checkpoint segment flash",
        "decompressor image cluster",
        "mount volume manager",
        "camera display pixel",
    ]
    rows = []
    for index, (label, clue) in enumerate(zip(LABELS, clues, strict=True)):
        name = label.lower() if label != "other" else ""
        for j in range(size):
            rows.append(
                {
                    "cve_id": f"CVE-2025-{1000 + index * 100 + j}",
                    "date": f"2025-{j + 1:02}-01",
                    "component": "Kernel",
                    "description": f"{name} {clue} doc{index}x{j}",
                    "path_hints": f"fs/{name}/info.c" if name else "drivers/display.c",
                    "fs_type": label.swapcase(),
                }
            )
    return rows


class RealMLEvaluation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.registry = self.root / "input.csv"
        self.notes = self.root / "extra.json"
        self.out = self.root / "out"
        for name in ("socket.socket", "socket.getaddrinfo"):
            network = patch(name, side_effect=AssertionError("Network access"))
            network.start()
            self.addCleanup(network.stop)

    def write_csv(self, records):
        keys = sorted({key for row in records for key in row})
        with self.registry.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=keys)
            writer.writeheader()
            writer.writerows(records)

    def test_registry_annotations_and_bounds(self):
        records = examples(1)
        cid = records[0]["cve_id"]
        records[0].update(
            fs_type="unknown",
            cwe_ids="CWE-20",
            kernel_version="5.10",
            nvd_url="https://nvd.nist.gov/vuln/detail/" + cid,
            date="",
        )
        self.write_csv(records)
        self.notes.write_text(
            json.dumps(
                {
                    cid: {
                        "filesystems": ["ext4"],
                        "context": {
                            "description": "journal " * 400,
                            "path_hints": [f"fs/module{i}:" + "x" * 120 for i in range(9)],
                        },
                    }
                }
            ),
            encoding="utf8",
        )
        rows, stats = load_dataset(self.registry, self.notes)
        self.assertEqual(stats["skipped_unlabeled"], 0)
        self.assertEqual([r["label"] for r in rows], LABELS)
        row = rows[0]
        self.assertEqual(row["date"], "2025-01-01")
        self.assertEqual(row["source_url"], records[0]["nvd_url"])
        paths, desc, branch, cwe = context(
            {k: row[k] for k in ("description", "path_hints", "kernel_branch", "cwe_class_guess")}
        )
        self.assertEqual((len(paths), len(desc), branch, cwe), (6, 2048, "5.10", "CWE-20"))
        self.assertEqual(len(paths[0]), 96)

    def test_conflicts_missing_text_and_unknown_are_excluded(self):
        records = examples(1)
        records[1]["description"] = " "
        records[2]["fs_type"] = "unknown"
        records[3].update(
            date="",
            date_added="2026-12-08",
            bulletin_url="https://source.android.com/docs/security/bulletin/2025-04-01",
        )
        self.write_csv(records + [dict(records[0], fs_type="EROFS"), records[4]])
        rows, stats = load_dataset(self.registry)
        self.assertEqual(stats["skipped_unlabeled"], 3)
        self.assertEqual([r["label"] for r in rows], ["vold", "other"])
        self.assertEqual(rows[0]["date"], "2025-04-01")

    def test_chronological_disjoint_split(self):
        self.write_csv(examples())
        rows, _ = load_dataset(self.registry)
        train, test, strategy = split_dataset(rows + [rows[0]])
        self.assertEqual((strategy, len(train), len(test)), ("chronological", 30, 10))
        self.assertLess(max(r["date"] for r in train), min(r["date"] for r in test))
        self.assertTrue({r["cve_id"] for r in train}.isdisjoint(r["cve_id"] for r in test))
        for part in (train, test):
            self.assertEqual({r["label"] for r in part}, set(LABELS))

    def test_chronological_singleton_requires_explicit_opt_in(self):
        records = examples()
        records[-2]["date"] = "2025-01-01"
        records[5]["date"] = "2025-08-01"
        self.write_csv(records)
        rows, _ = load_dataset(self.registry)
        self.assertEqual(split_dataset(rows)[2], "stratified")
        report = run(self.out, self.registry, min_test_per_class=1)
        self.assertEqual(report["split_strategy"], "chronological")
        self.assertEqual(report["test_distribution"]["other"], 1)
        self.assertLess(report["train_last_date"], report["test_first_date"])

    def test_ablation_removes_topic_tokens_inside_identifiers(self):
        from fs_ml.fs_ml import vector

        row = {"description": "ext4_inode z_erofs", "path_hints": ["fs/f2fs_node.c", "src/VOLD_parser"]}
        stripped = vector(ablation_names_removed(row))
        self.assertTrue({"word:inode", "word:node", "word:parser"}.issubset(stripped))
        for name in ("ext4", "f2fs", "erofs", "vold"):
            self.assertNotIn("word:" + name, stripped)

    def test_duplicate_words_fail_before_training_including_ablation(self):
        self.write_csv(examples())
        rows, _ = load_dataset(self.registry)
        for extra in ("", " vold"):
            rows[7]["description"] = rows[0]["description"] + extra
            with self.assertRaisesRegex(ValueError, "word"):
                split_dataset(rows)

    def test_tied_dates_stratification_and_seed(self):
        records = examples(9)
        for row in records:
            row["date"] = "2025-01-01"
        self.write_csv(records)
        rows, _ = load_dataset(self.registry)
        train, test, strategy = split_dataset(rows, seed=42)
        self.assertEqual(strategy, "stratified")
        self.assertEqual((train, test, strategy), split_dataset(rows[::-1]))
        self.assertTrue(0.25 <= len(test) / len(rows) <= 0.30)
        self.assertEqual({row["label"] for row in test}, set(LABELS))

    def test_all_runs_share_test_and_ablation_preserves_clues(self):
        self.write_csv(examples())
        first = run(self.out, self.registry)
        self.assertEqual(first, run(self.out, self.registry))
        self.assertEqual(first, json.loads((self.out / "real_ml_eval.json").read_bytes()))
        self.assertIn("Macro-F1", (self.out / "real_ml_eval.md").read_text(encoding="utf8"))
        results = first["results"]
        for name in ("original", "ablation_names_removed", "ablation_train_and_test"):
            metrics = results[name]
            self.assertEqual([p["cve_id"] for p in metrics["predictions"]], first["test_ids"])
            self.assertEqual(metrics["accuracy"], 1)
            self.assertEqual(metrics["macro_f1"], 1)
            self.assertEqual(len(metrics["confusion_matrix"]), 5)
            self.assertTrue(all(len(row) == 6 for row in metrics["confusion_matrix"]))
        baseline = results["regex_baseline"]
        self.assertEqual(baseline["original"]["accuracy"], 0.8)
        reduced = baseline["ablation_names_removed"]
        self.assertEqual(reduced["coverage"], 0)
        self.assertIsNone(reduced["selective_accuracy"])
        for label in LABELS:
            self.assertEqual(reduced["per_class"][label]["tp"], 0)
            self.assertEqual(reduced["per_class"][label]["abstain"], 2)
            self.assertEqual(len(first["top_features"][label]), 8)
        stripped = ablation_names_removed(
            {"description": "ExT4 checkpoint", "path_hints": ["fs/F2FS", "vold"]}
        )
        self.assertEqual(stripped["description"], "checkpoint")
        self.assertEqual(stripped["path_hints"], ["fs/"])
        self.assertEqual(regex_baseline(stripped), "unknown")

    def test_shortfall_skips_training(self):
        self.write_csv(examples()[:-1])
        with patch("experiments.eval_real_ml.train_head") as fit:
            report = run(self.out, self.registry)
            fit.assert_not_called()
        self.assertEqual(report["status"], "INSUFFICIENT_CLASS_SUPPORT")
        self.assertEqual(report["class_shortfall"]["other"], 1)
        self.assertEqual(sum(report["class_shortfall"].values()), 1)
        self.assertEqual(report["results"], {})
        self.assertIn("INSUFFICIENT_CLASS_SUPPORT", (self.out / "real_ml_eval.md").read_text(encoding="utf8"))

    def test_files_and_rule_score_unchanged(self):
        self.write_csv(examples())
        paths = (MODEL, ROOT / "data/training.json")
        before = [path.read_bytes() if path.exists() else None for path in paths]
        raw = b'{"CVE-2025-1000":[["2025-01-01","Kernel"]]}'
        day = date(2025, 1, 10)
        reference = analyze(raw, day, enabled=False)["rows"][0]
        run(self.out, self.registry)
        self.assertEqual(before, [path.read_bytes() if path.exists() else None for path in paths])
        hints = {"CVE-2025-1000": {"description": "f2fs segment flash"}}
        actual = analyze(raw, day, hints=hints)["rows"][0]
        self.assertEqual(actual["score"], reference["score"])
        self.assertEqual(actual["score"], 75)
