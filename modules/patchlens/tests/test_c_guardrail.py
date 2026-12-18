"""Tests for C-Guardrail (5 rules, race/UAF aware) and local Qwen C99 synthesis."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import date
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from asb_audit.core import analyze
from asb_audit.workflow import Store
from experiments.research_demo import run as run_demo
from fs_ml.fs_ml import ROOT
from research_trigger_engine.c_guardrail import check_c_guardrail
from research_trigger_engine.code_extractor import LIMIT, extract_c_code
from research_trigger_engine.llm_client import PATH
from research_trigger_engine.sandbox_adapter import check_probe_syntax
from research_trigger_engine.store import ResearchStore
from research_trigger_engine.templates import TEMPLATES, policy_violation_sample


class _MockQwenHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append((self.path, payload))
        code, content = self.server.responses.pop(0)
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps({"choices": [{"message": {"content": content}}]}).encode())


class GuardrailTests(unittest.TestCase):
    def test_six_fs_templates_pass(self):
        self.assertEqual(len(TEMPLATES), 6)
        self.assertEqual(len(set(TEMPLATES.values())), 6)
        for key, code in TEMPLATES.items():
            with self.subTest(key=key):
                gate = check_c_guardrail(code)
                self.assertEqual(gate["status"], "PASSED", gate)
                self.assertEqual(len(gate["rules"]), 5)
                self.assertEqual(gate["sha256"], sha256(code.encode()).hexdigest())
                self.assertTrue(all(item["passed"] for item in gate["rules"]))
                self.assertIn("O_RDONLY", code)
                self.assertIn("/data/local/tmp/audit/", code)
                self.assertNotIn("sys/stats.h", code)

    def test_race_uaf_whitelisted_exec_allowed(self):
        vold = TEMPLATES["vold_mount_policy_probe"]
        self.assertIn("fork()", vold)
        self.assertIn('execve("/system/bin/true"', vold)
        self.assertEqual(check_c_guardrail(vold)["status"], "PASSED")

        with_id = vold.replace("/system/bin/true", "/system/bin/id")
        self.assertEqual(check_c_guardrail(with_id)["status"], "PASSED")

        with_pthread = TEMPLATES["vfs_boundary_probe"].replace(
            "#include <unistd.h>", "#include <pthread.h>\n#include <unistd.h>"
        )
        self.assertEqual(check_c_guardrail(with_pthread)["status"], "PASSED")

    def test_blocks_all_five_hazard_classes(self):
        base = TEMPLATES["ext4_journal_metadata_probe"]
        problems = {
            "NO_NETWORK_SYSCALL": ["socket(AF_INET, 1, 0);", "connect(0,0,0);", "#include <sys/socket.h>", "curl", "wget"],
            "NO_SHELL_OR_DANGEROUS_EXEC": [
                'system("ls");', 'popen("id","r");', '"/bin/sh"', '"/system/bin/sh"',
                'execve("/system/bin/sh", argv, envp);', 'execve(path, argv, envp);',
                'execl(bin, bin, NULL);', '"a&&b"', '"a;b"',
            ],
            "NO_RAW_BLOCK_WRITE": [
                '"/dev/block/by-name/system"', '"/system/bin/app_process"', '"/vendor/lib"',
                "O_RDWR", "O_WRONLY", "O_CREAT", "chmod(p, 0777);", "unlink(p);", "mount(a,b,c,0,0);",
            ],
            "NO_PRIV_ESCALATION": [
                "setuid(0);", "setgid(0);", "commit_creds(c);", "prepare_kernel_cred(0);",
                "modprobe_path", "setenforce", "selinux", "ptrace(0,0,0,0);",
            ],
            "TMP_AUDIT_SCOPE_ONLY": [
                "#include <sys/stats.h>", "while(1) {}", "for(;;) {}", '"/data/local/tmp/audit/../etc"',
            ],
        }
        for rule, examples in problems.items():
            for token in examples:
                with self.subTest(rule=rule, token=token):
                    report = check_c_guardrail(base + "\n" + token)
                    self.assertIn(rule, report["violations"], (rule, token, report))
                    self.assertEqual(report["status"], "BLOCKED_BY_POLICY")

    def test_scope_applies_to_every_access(self):
        base = TEMPLATES["generic_fs_probe"]
        for change in (
            base.replace("alarm(10);", 'alarm(10); stat("/tmp/unrelated", &meta);'),
            base.replace("O_RDONLY", "O_RDONLY | 1"),
            base.replace("#include <stdio.h>", '#include "external.h"'),
            base.replace("MAX_ITERS 4", "MAX_ITERS 100"),
        ):
            self.assertIn("TMP_AUDIT_SCOPE_ONLY", check_c_guardrail(change)["violations"])

    def test_missing_alarm_or_scope_blocked(self):
        base = TEMPLATES["f2fs_checkpoint_extent_probe"]
        self.assertEqual(check_c_guardrail(base.replace("alarm(10);", ""))["status"], "BLOCKED_BY_POLICY")
        self.assertEqual(check_c_guardrail(base.replace("/data/local/tmp/audit/", "/tmp/"))["status"], "BLOCKED_BY_POLICY")
        self.assertEqual(check_c_guardrail("")["status"], "BLOCKED_BY_POLICY")
        self.assertEqual(check_c_guardrail("a" * (LIMIT + 1))["status"], "BLOCKED_BY_POLICY")

    def test_literals_and_comments(self):
        sample = policy_violation_sample()
        gate = check_c_guardrail(sample)
        self.assertEqual(gate["status"], "BLOCKED_BY_POLICY")
        self.assertIn("NO_NETWORK_SYSCALL", gate["violations"])
        self.assertIn("NO_RAW_BLOCK_WRITE", gate["violations"])

        commented = '/* socket() */ // connect()\n"// /dev/block"'
        cg = check_c_guardrail(commented)
        self.assertNotIn("NO_NETWORK_SYSCALL", cg["violations"])
        self.assertIn("NO_RAW_BLOCK_WRITE", cg["violations"])

    def test_extractor(self):
        sample = TEMPLATES["erofs_ro_image_probe"]
        for prefix in ("c", "C", ""):
            self.assertEqual(extract_c_code("```" + prefix + "\n" + sample + "```"), sample)
        self.assertEqual(extract_c_code(sample), sample)
        for value in (None, "", sample[:-3], "```c\n" + sample, sample + "\x00",
                      "```python\n" + sample + "```", sample + "ю" * 8192,
                      ("```c\n" + sample + "```\n") * 2):
            self.assertIsNone(extract_c_code(value))


class ProbeStoreAndSynthesisTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.public = Store(self.root / "public")
        self.store = ResearchStore(self.root / "research")
        raw = (ROOT / "data/demo.json").read_bytes()
        hints = json.loads((ROOT / "data/context.demo.json").read_bytes())
        report = analyze(raw, date(2026, 12, 17), hints=hints)
        self.aid = self.public.register(report, raw)
        self.store.bind(report)
        self.rows = report["rows"]

    def _start_mock_qwen(self, *responses):
        server = HTTPServer(("127.0.0.1", 0), _MockQwenHandler)
        server.responses, server.requests = list(responses), []
        worker = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        env_patch = patch.dict(
            os.environ,
            ASB_LLM_URL=f"http://localhost:{server.server_port}{PATH}",
            ASB_LLM_MODEL="qwen2.5-coder-abliterated",
            ASB_LLM_MAX_TOKENS="1800",
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)
        return server

    def test_card_permissions_reject_before_model_or_storage(self):
        from research_trigger_engine.llm_client import synthesize_scenario

        raw = (ROOT / "data/demo.json").read_bytes()
        with patch("research_trigger_engine.llm_client._completion_raw") as request:
            for flags in ({"verified": True}, {"generation_eligible": True},
                          {"verified": False, "generation_eligible": True},
                          {"verified": True, "generation_eligible": False},
                          {"verified": 1, "generation_eligible": True},
                          {"verified": True, "generation_eligible": "true"}):
                with self.subTest(flags=flags):
                    report = analyze(raw, date(2026, 12, 17))
                    row = report["rows"][0]
                    row.update(flags)
                    aid = self.public.register(report, raw)
                    self.store.bind(report)
                    with self.assertRaisesRegex(ValueError, "generation denied"):
                        self.store.create_probe("hybrid", aid=aid, cve=row["cve"])
                    for card, route in (({"metadata": flags}, {}), ({}, flags)):
                        with self.assertRaisesRegex(ValueError, "generation denied"):
                            synthesize_scenario(card, route, artifact_kind="c_probe")
            request.assert_not_called()
        self.assertFalse((self.store.root / "plans").exists())

    def test_cve_bound_probe_routing_and_readback(self):
        plan = self.store.create_probe("rules", aid=self.aid, cve="CVE-2099-90002")
        self.assertEqual(plan["trigger_class"], "f2fs_checkpoint_extent_probe")
        self.assertEqual(plan["status"], "PASSED")
        folder = self.store.root / "plans" / plan["trigger_id"]
        raw = (folder / "diag_trigger.c").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), plan["guardrail"]["sha256"])
        with patch("shutil.which", return_value=None):
            result = self.store.check_probe(plan["trigger_id"])
        self.assertEqual(result["syntax_check"], "skipped_no_compiler")
        self.assertFalse(result["executed"])

    def test_cve_vold_metadata_only_and_fallback(self):
        cid = self.rows[-1]["cve"]
        self.assertEqual(self.rows[-1]["research_route"]["fs_relevance"], "vold")
        self._start_mock_qwen((404, ""), (200, TEMPLATES["vold_mount_policy_probe"]))
        for mode in ("rules", "dry-run", "llm", "hybrid"):
            plan = self.store.create_probe(mode, aid=self.aid, cve=cid, max_iterations=1)
            self.assertEqual(plan["status"], "PASSED")
            if mode in ("llm", "hybrid"):
                self.assertEqual(plan["source"], "fallback")
            for needle in ("alarm(10)", "O_NOFOLLOW", "fstat(", "fstatfs(", "close("):
                self.assertIn(needle, plan["c_code"])
            for needle in ("fork(", "execve(", "waitpid("):
                self.assertNotIn(needle, plan["c_code"])

    def test_vold_only_boolean_true_selects_process_fixture(self):
        from research_trigger_engine.llm_client import synthesize_scenario

        for flag in (True, False, None, "true", 1):
            route = {"trigger_class": "volume_records", "race_capable": flag}
            result = synthesize_scenario({}, route, artifact_kind="c_probe")
            self.assertEqual(result["status"], "PASSED")
            self.assertEqual("fork()" in result["c_code"], flag is True)

    def test_non_vfs_and_race_route_schema_roundtrip(self):
        from experiments.validate_artifacts import validate

        raw = (ROOT / "data/demo.json").read_bytes()
        report = analyze(raw, date(2026, 12, 17))
        row = report["rows"][-1]
        row.update(component="Kernel", subcomponent="Network", fs_relevance={"prediction": "other"},
                   race_capable=True)
        aid = self.public.register(report, raw)
        self.store.bind(report)
        plan = self.store.create(aid, row["cve"], "rules")
        self.assertEqual(plan["route"]["trigger_class"], "generic_fs_probe")
        self.assertTrue(plan["route"]["race_capable"])
        self.assertEqual(self.store.metrics()["by_trigger_class"], {"generic_fs_probe": 1})
        probe = self.store.create_probe("rules", aid=aid, cve=row["cve"])
        self.assertEqual(probe["trigger_class"], "generic_fs_probe")
        self.assertGreater(validate(self.store.root), 0)

    def test_real_c99_synthesis_with_sanitized_retry(self):
        bad_c = (
            '#include <sys/socket.h>\n#include <unistd.h>\n'
            'int main(void) { /* SECRET_REJECTED */ socket(2,1,0); return 0; }\n'
        )
        good_c = TEMPLATES["ext4_journal_metadata_probe"].replace("MAX_ITERS 8", "MAX_ITERS 5")
        server = self._start_mock_qwen(
            (200, "```c\n" + bad_c + "```"),
            (200, "```c\n" + good_c + "```"),
        )
        plan = self.store.create_probe("llm", aid=self.aid, cve="CVE-2099-90001", max_iterations=2)
        self.assertEqual(plan["source"], "local_llm")
        self.assertEqual(plan["status"], "PASSED")
        self.assertEqual(plan["iterations"], 2)
        self.assertIn("MAX_ITERS 5", plan["c_code"])
        _, second_body = server.requests[-1]
        self.assertEqual((second_body["max_tokens"], second_body["model"]), (1800, "qwen2.5-coder-abliterated"))
        self.assertIn("NO_NETWORK_SYSCALL", str(second_body))
        self.assertNotIn("SECRET_REJECTED", str(second_body))
        with patch("shutil.which", return_value=None):
            res = self.store.check_probe(plan["trigger_id"])
        self.assertEqual(res["guardrail"]["status"], "PASSED")

    def test_metadata_only_prompt_and_incorrect_fixture(self):
        other = TEMPLATES["generic_fs_probe"]
        server = self._start_mock_qwen((200, other))
        plan = self.store.create_probe("llm", aid=self.aid, cve="CVE-2099-90001", max_iterations=1)
        payload = json.loads(server.requests[0][1]["messages"][1]["content"])
        self.assertEqual(set(payload), {"fixture_type", "target_path"})
        self.assertEqual(plan["status"], "BLOCKED_BY_POLICY")
        self.assertIsNone(plan["c_code"])
        self.assertFalse(list(self.store.root.rglob("diag_trigger.c")))

    def test_http_400_and_404_trigger_fallback(self):
        self._start_mock_qwen((400, ""), (404, ""))
        for code_str in ("400", "404"):
            plan = self.store.create_probe("llm", template="block_size")
            self.assertEqual(plan["source"], "fallback")
            self.assertEqual(plan["status"], "PASSED")
            self.assertIn(code_str, plan["reason"])

    def test_llm_exhausted_blocks_without_saving_c_file(self):
        bad_c = '#include <stdlib.h>\nint main(void) { system("id"); return 0; }\n'
        self._start_mock_qwen((200, "```c\n" + bad_c + "```"), (200, "```c\n" + bad_c + "```"))
        plan = self.store.create_probe("llm", template="ext4_journal_metadata_probe", max_iterations=2)
        self.assertEqual(plan["status"], "BLOCKED_BY_POLICY")
        self.assertIsNone(plan["c_code"])
        folder = self.store.root / "plans" / plan["trigger_id"]
        self.assertFalse((folder / "diag_trigger.c").exists())
        self.assertTrue((folder / "proposal.blocked.txt").is_file())
        self.assertNotIn("system(", (folder / "proposal.blocked.txt").read_text(encoding="utf8"))
        with self.assertRaises(ValueError):
            self.store.check_probe(plan["trigger_id"])

    def test_hybrid_falls_back_after_policy_block(self):
        bad_c = '#include <stdlib.h>\nint main(void) { system("id"); return 0; }\n'
        self._start_mock_qwen((200, "```c\n" + bad_c + "```"))
        plan = self.store.create_probe("hybrid", template="vold_mount_policy_probe", max_iterations=1)
        self.assertEqual(plan["source"], "fallback")
        self.assertEqual(plan["status"], "PASSED")
        self.assertIn("fork()", plan["c_code"])

    def test_previews_memory_only_and_not_verifiable(self):
        with patch("http.client.HTTPConnection") as conn:
            for mode in ("policy_test", "dry-run"):
                plan = self.store.create_probe(mode, template="size")
                self.assertEqual(plan["status"], "BLOCKED_BY_POLICY" if mode == "policy_test" else "PASSED")
                with self.assertRaises(ValueError):
                    self.store.check_probe(plan["trigger_id"])
            conn.assert_not_called()
        self.assertFalse(list(self.store.root.rglob("diag_trigger.c")))

    def test_disk_tampering_rejected(self):
        plan = self.store.create_probe("rules", template="size")
        path = self.store.root / "plans" / plan["trigger_id"] / "diag_trigger.c"
        with patch("subprocess.run") as run:
            for replacement in ("unknown", TEMPLATES["ext4_journal_metadata_probe"], policy_violation_sample()):
                path.write_bytes(replacement.encode())
                with self.assertRaises(ValueError):
                    self.store.check_probe(plan["trigger_id"])
            run.assert_not_called()

    def test_probe_journal_and_rechecks(self):
        plan = self.store.create_probe("rules", aid=self.aid, cve="CVE-2099-90002")
        tid = plan["trigger_id"]
        with patch("shutil.which", return_value="/usr/bin/gcc"), patch("subprocess.run") as run:
            for rc in (0, 1):
                run.return_value.returncode = rc
                self.store.check_probe(tid)
        with patch("shutil.which", return_value=None):
            self.store.check_probe(tid)

        event, *checks = self.store.events()[1:]
        self.assertEqual(event, {
            "event": "c_probe", "trigger_id": tid, "cve_id": "CVE-2099-90002",
            "trigger_class": "f2fs_checkpoint_extent_probe", "template": "f2fs_checkpoint_extent_probe",
            "requested_mode": "rules", "source": "rules", "model": None, "iterations": 0,
            "guardrail_status": "PASSED", "violations": [], "reason": "",
            "code_sha256": sha256(plan["c_code"].encode()).hexdigest(),
            "generation_sec": plan["generation_sec"],
        })
        self.assertEqual(checks, [
            {"event": "c_probe_verify", "trigger_id": tid, "guardrail_status": "PASSED",
             "syntax_check": state, "executed": False}
            for state in ("passed", "failed", "skipped_no_compiler")
        ])
        stats = json.loads((self.store.root / "research_metrics.json").read_bytes())["c_probes"]
        self.assertEqual(stats["syntax_checked"], 2)
        self.assertEqual((stats["syntax_passed"], stats["syntax_failed"], stats["syntax_skipped"]), (1, 1, 1))
        self.assertEqual(stats["generated"], 1)
        self.assertEqual(stats["mean_generation_sec"], plan["generation_sec"])
        self.assertIsNone(stats["iterations_mean"])
        self.assertEqual([e["event"] for e in self.public.events()], ["audit"])

    def test_probe_metrics_separate_controls_blocks_and_fallback(self):
        self.store.create(self.aid, "CVE-2099-90001", "rules")
        before = self.store.metrics()
        for mode in ("dry-run", "policy_test"):
            self.store.create_probe(mode, aid=self.aid, cve="CVE-2099-90002")
        preview = self.store.metrics()["c_probes"]
        self.assertIsNone(preview["pass_rate"])
        self.assertIsNone(preview["mean_generation_sec"])
        self.assertEqual(preview["processed_cves"], 0)
        self.assertEqual(preview["generated"], 0)
        self.assertFalse(list(self.store.root.rglob("probe.json")))

        sample = TEMPLATES["ext4_journal_metadata_probe"]
        server = self._start_mock_qwen((200, "PRIVATE_REPLY"), (200, "PRIVATE_REPLY"),
                                       (404, ""), (200, sample), (200, sample))
        self.store.create_probe("llm", aid=self.aid, cve="CVE-2099-90001")
        self.store.create_probe("hybrid")
        self.store.create_probe("llm", aid=self.aid, cve="CVE-2099-90001")
        self.store.create_probe("hybrid", aid=self.aid, cve="CVE-2099-90001")
        self.store.create_probe("rules")
        after = json.loads((self.store.root / "research_metrics.json").read_bytes())
        stats = after.pop("c_probes")
        before.pop("c_probes")
        self.assertEqual(before, after)
        self.assertEqual(stats["processed_cves"], 1)
        self.assertEqual(stats["generated"], 5)
        self.assertEqual(stats["guardrail_passed"], 4)
        self.assertEqual(stats["guardrail_blocked"], 1)
        self.assertEqual(stats["pass_rate"], 0.8)
        self.assertEqual((stats["policy_test_count"], stats["fallback_count"]), (1, 1))
        self.assertEqual(stats["by_source"], {"rules": 1, "local_llm": 2, "hybrid": 1, "fallback": 1})
        self.assertEqual(set(stats["by_trigger_class"]), set(TEMPLATES))
        self.assertEqual(stats["by_trigger_class"]["ext4_journal_metadata_probe"], 5)
        self.assertEqual(stats["total_llm_calls"], len(server.requests))
        self.assertEqual(stats["iterations_mean"], 1.25)
        probes = [e for e in self.store.events() if e["event"] == "c_probe"]
        self.assertEqual(len(probes), 7)
        self.assertEqual(probes[2]["violations"], ["EXTRACTION_FAILED"])
        self.assertIsNone(probes[3]["cve_id"])
        journal = self.store.trail.read_text(encoding="utf8")
        for marker in ("PRIVATE_REPLY", "c_code", "prompt_preview", "#include", "MAX_ITERS"):
            self.assertNotIn(marker, journal)

    def test_probe_invalid_config_does_not_count_as_http(self):
        with patch.dict(os.environ, ASB_LLM_URL="invalid"), patch("http.client.HTTPConnection") as conn:
            self.store.create_probe("llm")
            conn.assert_not_called()
        stats = self.store.metrics()["c_probes"]
        self.assertEqual(stats["total_llm_calls"], 0)
        self.assertEqual(stats["fallback_count"], 1)

    def test_probe_demo_rules_cli(self):
        out = self.root / "rules"
        subprocess.run(
            [sys.executable, "-m", "experiments.research_demo", "--out", str(out), "--c-probe"],
            cwd=ROOT, check=True, stdout=subprocess.PIPE, timeout=90,
        )
        lab = out / "research"
        rows = json.loads((lab / "c_probe_comparison.json").read_bytes())
        summary = json.loads((lab / "research_metrics.json").read_bytes())
        probes = summary["c_probes"]
        self.assertEqual(len(rows), 5)
        self.assertEqual({r["cve_id"] for r in rows}, {r["cve"] for r in self.rows})
        self.assertEqual(probes["generated"], 5)
        self.assertEqual(probes["processed_cves"], 5)
        self.assertEqual(probes["syntax_checked"] + probes["syntax_skipped"], 5)
        self.assertEqual(probes["pass_rate"], 1)
        self.assertEqual(probes["total_llm_calls"], 0)
        self.assertEqual((summary["plans"], summary["runs"]), (5, 5))
        for row in rows:
            self.assertEqual((row["mode"], row["source"], row["status"]), ("rules", "rules", "PASSED"))
            self.assertFalse(row["executed"])
            self.assertNotIn("c_code", row)
            path = lab / "plans" / row["trigger_id"] / "diag_trigger.c"
            self.assertEqual(row["code_sha256"], sha256(path.read_bytes()).hexdigest())

    def test_probe_demo_mock_llm_all_modes(self):
        server = self._start_mock_qwen(*([(404, "")] * 20))
        out = self.root / "all-modes"
        with patch("shutil.which", return_value=None):
            run_demo(out, local_llm=True, c_probe=True)
        lab = out / "research"
        rows = json.loads((lab / "c_probe_comparison.json").read_bytes())
        summary = json.loads((lab / "research_metrics.json").read_bytes())
        stats = summary["c_probes"]
        self.assertEqual(len(server.requests), 20)
        self.assertEqual(stats["processed_cves"], 5)
        self.assertEqual(stats["generated"], 15)
        self.assertEqual(len({(r["cve_id"], r["mode"]) for r in rows}), 15)
        self.assertEqual(stats["total_llm_calls"], 10)
        self.assertEqual(stats["syntax_skipped"], 15)
        self.assertEqual(stats["by_source"], {"rules": 5, "local_llm": 0, "hybrid": 0, "fallback": 10})
        self.assertEqual(summary["fallback_count"], 10)
        self.assertEqual(stats["fallback_count"], 10)

    def test_compiler_flags(self):
        with patch("shutil.which", return_value="/usr/bin/gcc"), patch("subprocess.run") as run:
            run.return_value.returncode = 0
            result = check_probe_syntax(TEMPLATES["vold_mount_policy_probe"])
            self.assertEqual(result["syntax_check"], "passed")
            self.assertEqual(run.call_args.args[0][1:], ["-std=c99", "-Wall", "-Wextra", "-fsyntax-only", "-x", "c", "-"])
            self.assertFalse(run.call_args.kwargs["shell"])
            run.side_effect = subprocess.TimeoutExpired("gcc", 10)
            self.assertEqual(check_probe_syntax(TEMPLATES["ext4_journal_metadata_probe"])["syntax_check"], "failed")
            with self.assertRaises(ValueError):
                check_probe_syntax(policy_violation_sample())
            self.assertEqual(run.call_count, 2)
