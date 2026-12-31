"""Offline regression tests for the real-CVE evaluation contract."""

import csv
import json
import re
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch

from asb_audit.core import analyze
from experiments.eval_real_ml import (
    _pa1_checks,
    _regex_first,
    ablation_names_removed,
    load_dataset,
    regex_baseline,
    run,
    split_dataset,
)
from fs_ml.fs_ml import LABELS, MODEL, ROOT, context, identifier_parts, vector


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
        row = {"description": "ext4_inode z_erofs", "path_hints": ["fs/f2fs_node.c", "src/VOLD_parser"]}
        stripped = vector(ablation_names_removed(row))
        self.assertTrue({"word:inode", "word:node", "word:parser"}.issubset(stripped))
        for name in ("ext4", "f2fs", "erofs", "vold"):
            self.assertNotIn("word:" + name, stripped)

    def test_identifier_parts_are_opt_in_and_preserve_acronyms(self):
        cases = {
            "StorageManagerService": ["Storage", "Manager", "Service"],
            "getMountModeInternal": ["get", "Mount", "Mode", "Internal"],
            "ext4_mb_init": ["ext4", "mb", "init"],
            "F2FS": ["F2FS"],
            "F2FSNode": ["F2FS", "Node"],
            "EROFS": ["EROFS"],
            "EROFSFile": ["EROFS", "File"],
            "VoldNativeService": ["Vold", "Native", "Service"],
        }
        for name, parts in cases.items():
            with self.subTest(name=name):
                self.assertEqual(identifier_parts(name), parts)
                row = {"description": name}
                legacy = vector(row)
                self.assertEqual(legacy, vector(row, split_identifiers=False))
                self.assertEqual({k for k in legacy if k.startswith("word:")},
                                 {"word:" + part.lower() for part in name.split("_")})
                split = vector(row, split_identifiers=True)
                self.assertTrue(legacy.keys() <= split.keys())
                self.assertTrue({"word:" + part.lower() for part in parts} <= split.keys())
                self.assertFalse({"word:f2", "word:fs"} & split.keys())

    def test_identifier_ablation_cleans_description_and_paths_without_mutation(self):
        row = {
            "description": "F2FS F2FSNode EROFS ext4_mb_init VoldNativeService StorageManagerService",
            "path_hints": ["fs/EROFSFile/F2FSNode.c", "src/getExt4Info/checkVoldState.c"],
        }
        before = json.dumps(row)
        clean = ablation_names_removed(row, split_identifiers=True)
        self.assertEqual(json.dumps(row), before)
        self.assertEqual(regex_baseline(clean), "unknown")
        for split in (False, True):
            terms = {k[5:] for k in vector(clean, split_identifiers=split) if k.startswith("word:")}
            self.assertFalse(any(name in word for name in ("ext4", "f2fs", "erofs", "vold")
                                 for word in terms))
            if split:
                self.assertTrue({"node", "native", "storage", "manager", "service", "mb", "init",
                                 "file", "info", "state"} <= terms)
        unrelated = {"description": "clusterofs"}
        self.assertEqual(ablation_names_removed(unrelated, split_identifiers=True)["description"],
                         unrelated["description"])

    def test_regex_first_only_consults_fallback_on_abstention(self):
        calls = []

        def fallback(row):
            calls.append(row["description"])
            return "vold"

        classify = _regex_first(fallback)
        self.assertEqual(classify({"description": "F2FS F2FS"}), "F2FS")
        self.assertEqual(classify({"description": "volume"}), "vold")
        self.assertEqual(classify({"description": "ext4 EROFS"}), "vold")
        self.assertEqual(calls, ["volume", "ext4 EROFS"])
        self.assertEqual(_regex_first(lambda row: "unknown")({"description": "volume"}), "unknown")

    def test_extended_eval_matches_legacy_split_and_default_outputs(self):
        self.write_csv(examples())
        baseline = run(self.out, self.registry)
        files = {p: p.read_bytes() for p in self.out.iterdir()}
        self.assertNotIn("extended_eval", baseline)
        self.assertEqual(baseline, run(self.out, self.registry, extended_eval=False))
        self.assertEqual(files, {p: p.read_bytes() for p in self.out.iterdir()})
        extended = run(self.out, self.registry, extended_eval=True)
        self.assertEqual(extended, run(self.out, self.registry, extended_eval=True))
        self.assertEqual(extended, json.loads((self.out / "real_ml_eval.json").read_bytes()))
        extra = extended.pop("extended_eval")
        self.assertEqual(extended, baseline)
        self.assertEqual(extra["majority_train"], LABELS[0])
        methods = extra["methods"]
        self.assertEqual(set(methods), {
            "regex_baseline", "regex_plus_majority", "softmax_v3", "softmax_v3_split_identifiers",
            "hybrid_regex_ml", "hybrid_regex_ml_split_identifiers",
        })
        markdown = (self.out / "real_ml_eval.md").read_text(encoding="utf8")
        for name, variants in methods.items():
            self.assertIn(name, markdown)
            self.assertEqual(set(variants), {"original", "ablation_names_removed", "ablation_train_and_test"})
            for mode, result in variants.items():
                preds = result["predictions"]
                self.assertEqual([r["cve_id"] for r in preds], baseline["test_ids"])
                self.assertEqual(result["vold_recall"], result["per_class"]["vold"]["recall"])
                self.assertEqual(set(result["per_class"]), set(LABELS))
                self.assertEqual(result["profile_to_other"], sum(
                    p["label"] != "other" and p["prediction"] == "other" for p in preds))
                self.assertEqual(result["errors"], [p for p in preds if p["prediction"] != p["label"]])
                for p in result["errors"]:
                    self.assertIn(f"{p['cve_id']} ({p['label']} → {p['prediction']})", markdown)
                if name != "regex_baseline":
                    self.assertIn("pa1_vs_regex", result)
        self.assertIsNone(methods["regex_baseline"]["ablation_names_removed"]["selective_accuracy"])
        for mode, regex in methods["regex_baseline"].items():
            for suffix in ("", "_split_identifiers"):
                ml = methods["softmax_v3" + suffix][mode]["predictions"]
                hybrid = methods["hybrid_regex_ml" + suffix][mode]["predictions"]
                for rule, fallback, actual in zip(regex["predictions"], ml, hybrid, strict=True):
                    self.assertEqual(actual, fallback if rule["prediction"] == "unknown" else rule)

    def test_real_ml_05_verified_card_regression(self):
        # Sparse CI omits the root registry. In verified mode it supplies no examples.
        self.write_csv(examples(1))
        cards = ROOT / "data/annotations/real_50_cards.json"
        report = run(self.out, self.registry, cards, require_verified=True, stratified=True)
        self.assertEqual(report["dataset_sha256"],
                         "4e3b353f4ec22d41ba9d8c004d75180e842aab2f0559a01336494966b13f032e")
        self.assertEqual((report["seed"], report["train_size"], report["test_size"]), (42, 38, 14))
        results = report["results"]
        for run_result, hits, f1 in (
            (results["original"], 12, .83111),
            (results["ablation_names_removed"], 8, .51778),
            (results["ablation_train_and_test"], 7, .37206),
            (results["regex_baseline"]["original"], 10, .80000),
        ):
            self.assertEqual(run_result["accuracy"], round(hits / 14, 5))
            self.assertEqual(run_result["macro_f1"], f1)

    def test_annotation_directories_are_isolated(self):
        self.write_csv(examples(1))
        old = ROOT / "data/annotations"
        new = ROOT / "data/annotations_v6"
        self.assertEqual(list(old.glob("*.json")), [old / "real_50_cards.json"])
        self.assertEqual(list(new.glob("*.json")), [new / "real_ml_06_cards.json"])
        old_rows, old_stats = load_dataset(self.registry, old, require_verified=True)
        new_rows, new_stats = load_dataset(self.registry, new, require_verified=True)
        self.assertEqual((len(old_rows), old_stats["skipped_unverified"]), (52, 3))
        self.assertEqual((len(new_rows), new_stats["skipped_unverified"]), (56, 3))
        old_ids = {r["cve_id"] for r in old_rows}
        self.assertEqual(old_rows, [r for r in new_rows if r["cve_id"] in old_ids])

    def test_real_ml_06_card_validation(self):
        from jsonschema import Draft202012Validator

        validator = Draft202012Validator(json.loads((ROOT / "schemas/cve_card.schema.json").read_bytes()))
        cards = json.loads((ROOT / "data/annotations_v6/real_ml_06_cards.json").read_bytes())
        old = json.loads((ROOT / "data/annotations/real_50_cards.json").read_bytes())
        self.assertEqual(cards[:55], old)
        self.assertEqual(len(cards), 59)
        self.assertEqual(len({c["cve_id"] for c in cards}), 59)
        self.assertEqual(sum(c["verified"] is True for c in cards), 56)
        self.assertEqual(sum(c["status"] == "unverified_placeholder" for c in cards), 3)
        for card in cards:
            with self.subTest(cve=card["cve_id"]):
                validator.validate(card)
                self.assertIs(card["generation_eligible"], False)

    def test_real_ml_06_chronological_regression(self):
        self.write_csv(examples(1))
        report = run(self.out, self.registry, ROOT / "data/annotations_v6",
                     require_verified=True, min_test_per_class=1, extended_eval=True)
        self.assertEqual(report["dataset_sha256"],
                         "f839ecf485795469f33584f4cd858512f0877c705abf6a26525950472db48ac0")
        self.assertEqual(report["split_strategy"], "chronological")
        self.assertNotIn("split_fallback_reason", report)
        self.assertEqual((report["train_size"], report["test_size"]), (41, 15))
        self.assertEqual((report["train_last_date"], report["test_first_date"]),
                         ("2025-12-09", "2025-12-16"))
        self.assertTrue(set(report["train_ids"]).isdisjoint(report["test_ids"]))
        self.assertEqual(len(report["extended_eval"]["methods"]), 6)

    def test_real_ml_06_git_policy(self):
        from tools.check_git import MAX_BYTES, RULES, allowed

        prefix = "modules/patchlens/data/annotations_v6/"
        name = "real_ml_06_cards.json"
        self.assertTrue(allowed(prefix + name))
        for other in ("cards.json", "real_ml_06_no_20847.json", "selection.json", "screening_log.md",
                      "nvd_verification_dump.json", "nested/" + name, "a.py"):
            with self.subTest(path=other):
                self.assertFalse(allowed(prefix + other))
        raw = (ROOT / "data/annotations_v6" / name).read_bytes()
        self.assertLessEqual(len(raw), MAX_BYTES)
        content = raw.decode("utf-8")
        self.assertEqual([key for key, pattern in RULES.items() if re.search(pattern, content)], [])
        self.assertRegex("unit" + "@example.org", RULES["email"])

    def test_majority_is_from_training_only(self):
        records = examples()
        # Swap the most common labels across the time boundary while preserving class support.
        records[0]["fs_type"] = "other"
        records[-1]["fs_type"] = "ext4"
        self.write_csv(records)
        report = run(self.out, self.registry, min_test_per_class=1, extended_eval=True)
        self.assertEqual(report["split_strategy"], "chronological")
        self.assertEqual(report["extended_eval"]["majority_train"], "other")
        self.assertLess(report["test_distribution"]["other"], report["test_distribution"]["ext4"])
        control = report["extended_eval"]["methods"]["regex_plus_majority"]
        self.assertEqual(control["ablation_train_and_test"]["profile_to_other"], 9)
        for mode, result in control.items():
            regex = report["extended_eval"]["methods"]["regex_baseline"][mode]
            for r, p in zip(regex["predictions"], result["predictions"], strict=True):
                self.assertEqual(p["prediction"], "other" if r["prediction"] == "unknown" else r["prediction"])

    def test_pa1_rejects_profile_regression_even_with_higher_accuracy(self):
        reference = dict(accuracy=.7, macro_f1=.8, vold_recall=1., profile_to_other=0)
        improved = dict(reference, accuracy=.9, macro_f1=.85)
        self.assertTrue(all(_pa1_checks(improved, reference).values()))
        self.assertFalse(all(_pa1_checks(reference, reference).values()))
        for change in ({"vold_recall": .5}, {"profile_to_other": 1}):
            self.assertFalse(all(_pa1_checks({**improved, **change}, reference).values()))

    def test_duplicate_words_fail_before_training_including_ablation(self):
        self.write_csv(examples())
        rows, _ = load_dataset(self.registry)
        for extra in ("", " vold"):
            rows[7]["description"] = rows[0]["description"] + extra
            with self.assertRaisesRegex(ValueError, "word"):
                split_dataset(rows)

    def test_fallback_reason_only_when_chronology_fails(self):
        records = examples()
        for tied, forced, expected in (
            (False, False, "chronological"),
            (True, False, "stratified"),
            (True, True, "stratified"),
        ):
            with self.subTest(tied=tied, forced=forced):
                self.write_csv([dict(r, date="2025-01-01") for r in records] if tied else records)
                run(self.out, self.registry, stratified=forced)
                saved = json.loads((self.out / "real_ml_eval.json").read_bytes())
                markdown = (self.out / "real_ml_eval.md").read_text(encoding="utf8")
                self.assertEqual(saved["split_strategy"], expected)
                if tied and not forced:
                    self.assertIn("границы дат", saved["split_fallback_reason"])
                    self.assertIn(saved["split_fallback_reason"], markdown)
                else:
                    self.assertNotIn("split_fallback_reason", saved)
                    self.assertNotIn("Причина перехода", markdown)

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

    def test_directory_cards_and_quarantine_before_split(self):
        self.write_csv(examples(1))
        cards = []
        for record in examples():
            cards.append({"cve_id": record["cve_id"], "verified": True,
                          "description": record["description"], "fs_relevance": record["fs_type"],
                          "asb_date": record["date"], "cwe": "CWE-20"})
        rejected = [
            dict(cards[0], cve_id=f"CVE-2099-100{i}", **fields)
            for i, fields in enumerate(({"verified": False}, {"status": "unverified_placeholder"},
                                        {"verified": 1}, {"verified": "true"}, {"verified": None}))
        ]
        del rejected[-1]["verified"]
        folder = self.root / "annotations"
        folder.mkdir()
        (folder / "one.json").write_text(json.dumps(cards[0]), encoding="utf8")
        (folder / "more.json").write_text(json.dumps(cards[1:] + rejected), encoding="utf8")
        rows, stats = load_dataset(self.registry, folder)
        self.assertEqual((len(rows), stats["skipped_unverified"]), (40, 5))
        self.assertEqual(rows[1]["date"], cards[1]["asb_date"])
        self.assertEqual(rows[1]["cwe_class_guess"], "CWE-20")
        for force in (True, False):
            report = run(self.out, self.registry, folder, stratified=force)
            self.assertEqual(report["split_strategy"], "stratified" if force else "chronological")
            self.assertEqual(set(report["train_ids"] + report["test_ids"]), {c["cve_id"] for c in cards})
            self.assertEqual(report["skipped_unverified"], 5)
            self.assertIn("skipped_unverified", (self.out / "real_ml_eval.md").read_text(encoding="utf8"))

    def test_quarantine_dominates_duplicate_and_legacy_registry(self):
        self.write_csv(examples())
        example = examples()[0]
        self.notes.write_text(json.dumps([dict(example, verified=True), dict(example, verified=False)]),
                              encoding="utf8")
        rows, stats = load_dataset(self.registry, self.notes)
        self.assertEqual(rows, [])
        self.assertEqual(stats["skipped_unverified"], 2)
        self.notes.write_text(json.dumps([example]), encoding="utf8")
        self.assertEqual(load_dataset(self.registry, self.notes, require_verified=True)[0], [])
        self.assertEqual(len(load_dataset(self.registry, self.notes)[0]), 40)

    def test_offline_nvd_status_and_notes(self):
        from scripts.verify_nvd_batch import parse_nvd_payload
        from scripts.apply_verification import update_card

        cid = "CVE-2099-1000"
        for status in ("Rejected", "Deferred", "Analyzed", "Undergoing Analysis"):
            payload = {"vulnerabilities": [{"cve": {"id": cid, "vulnStatus": status}}]}
            row = parse_nvd_payload(cid, payload)
            self.assertEqual(row["vuln_status"], status)
            self.assertIn(status, row["notes"])
            self.assertEqual(row["verified"], status != "Rejected")
            updated = update_card({"cve_id": cid}, {cid: row}, {})
            self.assertIn(status, updated["notes"])
            self.assertEqual(updated["verified"], status != "Rejected")
        self.assertFalse(parse_nvd_payload(cid, {})["verified"])

    def test_untouched_card_and_forced_quarantine(self):
        from scripts.apply_verification import update_card

        card = {"cve_id": "CVE-2099-1000", "verified": True, "notes": "closed-source"}
        self.assertEqual(update_card(card, {}, {}), card)
        card["verified"] = False
        quarantined = update_card(card, {}, {})
        self.assertEqual(quarantined["status"], "unverified_placeholder")
        self.assertIs(quarantined["generation_eligible"], False)
        self.assertNotIn("status", card)

    def test_card_schema_enforces_quarantine(self):
        from jsonschema import ValidationError
        from tools.check import check_cards

        card = dict(cve_id="CVE-2099-1000", verified=False, asb_date="unknown", component="Kernel",
                    subcomponent="Network", severity="unknown", cvss=None, cwe="unknown",
                    kernel_branch="unknown", description="example", path_hints=[], patch_ref="unknown",
                    fs_relevance="other", fs_label_source="manual", trigger_class="generic_fs_probe",
                    race_capable=False, vulnerability_class="unknown", exploitability_constraints=[],
                    status="unverified_placeholder", failure_reason=[], expected_signals=[],
                    generation_eligible=False, notes="")
        folder = self.root / "cards"
        folder.mkdir()
        path = folder / "card.json"
        path.write_text(json.dumps(card), encoding="utf8")
        check_cards(folder, self.root)
        for change in ({"generation_eligible": True}, {"status": "UNKNOWN"}, {"extra": "invalid"}):
            path.write_text(json.dumps({**card, **change}), encoding="utf8")
            with self.assertRaises(ValidationError):
                check_cards(folder, self.root)

    def test_annotation_git_policy(self):
        from tools.check_git import allowed, inspect

        prefix = "modules/patchlens/data/annotations/"
        self.assertTrue(allowed(prefix + "cards.json"))
        for name in ("asb.json", "x.real.json", "nested/a.json", "a.py", "nvd_verification_dump.json"):
            self.assertFalse(allowed(prefix + name))
        with patch("tools.check_git.git", side_effect=[b"40", b"unit" + b"@example.org"]):
            self.assertIn("email", inspect(prefix + "cards.json", "100644", "unused"))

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
        run(self.out, self.registry, extended_eval=True)
        self.assertEqual(before, [path.read_bytes() if path.exists() else None for path in paths])
        hints = {"CVE-2025-1000": {"description": "f2fs segment flash"}}
        actual = analyze(raw, day, hints=hints)["rows"][0]
        self.assertEqual(actual["score"], reference["score"])
        self.assertEqual(actual["score"], 75)
