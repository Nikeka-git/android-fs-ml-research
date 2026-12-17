"""Static fixture tests. No source is ever linked or run."""
from hashlib import sha256
from pathlib import Path
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from research_trigger_engine.c_guardrail import check_c_guardrail
from research_trigger_engine.code_extractor import extract_c_code, LIMIT
from research_trigger_engine.llm_client import synthesize_scenario
from research_trigger_engine.sandbox_adapter import check_probe_syntax
from research_trigger_engine.store import ResearchStore
from research_trigger_engine.templates import TEMPLATES, policy_violation_sample


class GuardrailTests(unittest.TestCase):
    def test_fixed_examples(self):
        self.assertEqual(len(set(TEMPLATES.values())), 6)
        for key, code in TEMPLATES.items():
            with self.subTest(key=key):
                gate = check_c_guardrail(code)
                self.assertEqual(gate["status"], "PASSED")
                self.assertEqual(len(gate["rules"]), 5)
                self.assertEqual(gate["sha256"], sha256(code.encode()).hexdigest())
                self.assertTrue(all(item["passed"] for item in gate["rules"]))
                self.assertIn("O_RDONLY", code)
                self.assertNotIn("execve(", code)
                self.assertIn("O_NOFOLLOW", code)

    def test_diagnostics(self):
        problems = {
            "NO_NETWORK_SYSCALL": ["socket(", "connect(", "<sys/socket.h>", "curl", "wget"],
            "NO_SHELL_OR_DANGEROUS_EXEC": ["system(", "popen(", "/bin/sh", "su", "fork(",
                                           'execve(path, args, env)', '"a&&b"', "pthread_create("],
            "NO_RAW_BLOCK_WRITE": ["/dev/block", "/system/", "/vendor/", "O_RDWR", "O_WRONLY",
                                   "O_CREAT", "chmod("],
            "NO_PRIV_ESCALATION": ["setuid", "setgid", "commit_creds", "prepare_kernel_cred",
                                   "modprobe_path", "setenforce", "selinux", "ptrace"],
            "TMP_AUDIT_SCOPE_ONLY": ["#include <sys/stats.h>", "while(1)", "for(;;)", "../", "extra"],
        }
        for rule, examples in problems.items():
            for token in examples:
                with self.subTest(rule=rule, token=token):
                    report = check_c_guardrail(TEMPLATES["size"] + token)
                    self.assertIn(rule, report["violations"])
                    self.assertEqual(report["status"], "BLOCKED_BY_POLICY")

    def test_literals_and_comments(self):
        sample = policy_violation_sample()
        self.assertIn("NO_NETWORK_SYSCALL", check_c_guardrail(sample)["violations"])
        self.assertIn("NO_RAW_BLOCK_WRITE", check_c_guardrail(sample)["violations"])
        gate = check_c_guardrail('/* socket */ // socket\n"// /dev/block"')
        self.assertNotIn("NO_NETWORK_SYSCALL", gate["violations"])
        self.assertIn("NO_RAW_BLOCK_WRITE", gate["violations"])

    def test_reject_unknown_programs(self):
        original = TEMPLATES["links"]
        for code in (original.replace("fixture.txt", "../fixture.txt"),
                     original.replace("alarm(10);", ""), original.replace("MAX_ITERS 1", "MAX_ITERS 2"),
                     original + "#include <stdio.h>", "", "a" * (LIMIT + 1)):
            self.assertEqual(check_c_guardrail(code)["status"], "BLOCKED_BY_POLICY")

    def test_extractor(self):
        sample = TEMPLATES["fs_type"]
        for prefix in ("c", "C", ""):
            self.assertEqual(extract_c_code("```" + prefix + "\n" + sample + "```"), sample)
        self.assertEqual(extract_c_code(sample), sample)
        for value in (None, "", sample[:-3], "```c\n" + sample, sample + "\x00",
                      "```python\n" + sample + "```", sample + "ю" * 8192,
                      ("```c\n" + sample + "```\n") * 2):
            self.assertIsNone(extract_c_code(value))


class ProbeStoreTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.store = ResearchStore(Path(root) / "research")

    def test_readback_and_missing_compiler(self):
        plan = self.store.create_probe(template="block_size")
        folder = self.store.root / "plans" / plan["trigger_id"]
        raw = (folder / "diag_trigger.c").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), plan["guardrail"]["sha256"])
        self.assertNotIn("c_code", json.loads((folder / "probe.json").read_bytes()))
        with patch("shutil.which", return_value=None):
            result = self.store.check_probe(plan["trigger_id"])
        self.assertEqual(result["syntax_check"], "skipped_no_compiler")
        self.assertFalse(result["executed"])
        self.assertFalse(self.store.trail.exists())

    def test_previews_memory_only(self):
        with patch("http.client.HTTPConnection") as conn:
            for mode in ("policy_test", "dry-run"):
                plan = self.store.create_probe(mode)
                self.assertEqual(plan["status"], "BLOCKED_BY_POLICY" if mode == "policy_test" else "PASSED")
                with self.assertRaises(ValueError):
                    self.store.check_probe(plan["trigger_id"])
            conn.assert_not_called()
        self.assertFalse(self.store.root.exists())

    def test_disk_substitution(self):
        plan = self.store.create_probe()
        path = self.store.root / "plans" / plan["trigger_id"] / "diag_trigger.c"
        with patch("subprocess.run") as run:
            for replacement in ("unknown", TEMPLATES["links"], policy_violation_sample()):
                path.write_bytes(replacement.encode())
                with self.assertRaises(ValueError):
                    self.store.check_probe(plan["trigger_id"])
            run.assert_not_called()

    def test_compiler_flags(self):
        with patch("shutil.which", return_value="/usr/bin/gcc"), patch("subprocess.run") as run:
            run.return_value.returncode = 0
            result = check_probe_syntax(TEMPLATES["size"])
            self.assertEqual(result["syntax_check"], "passed")
            self.assertEqual(run.call_args.args[0][1:], ["-std=c99", "-fsyntax-only", "-x", "c", "-"])
            self.assertFalse(run.call_args.kwargs["shell"])
            self.assertEqual(run.call_args.kwargs["input"], TEMPLATES["size"].encode())
            run.side_effect = subprocess.TimeoutExpired("gcc", 10)
            self.assertEqual(check_probe_syntax(TEMPLATES["links"])["syntax_check"], "failed")
            with self.assertRaises(ValueError):
                check_probe_syntax(policy_violation_sample())
            self.assertEqual(run.call_count, 2)

    def test_refuse_cve_and_paths(self):
        with self.assertRaises(ValueError):
            synthesize_scenario({"cve": "CVE-2099-90001"}, {}, artifact_kind="c_probe")
        with self.assertRaises(ValueError):
            self.store.create_probe(template="../outside")
        with self.assertRaises(ValueError):
            self.store.check_probe("../outside")

    def test_model_selection(self):
        with patch.dict(os.environ, ASB_LLM_URL="http://localhost:1235/v1/chat/completions",
                        ASB_LLM_MODEL="test-local", ASB_LLM_MAX_TOKENS="1800"), \
                patch("http.client.HTTPConnection") as connection:
            conn = connection.return_value
            response = conn.getresponse.return_value
            response.status, response.length = 200, 0
            response.read.return_value = json.dumps({
                "choices": [{"message": {"content": '{"template":"links"}'}}]
            }).encode()
            plan = self.store.create_probe("llm")
            connection.assert_called_once_with("127.0.0.1", 1235, timeout=30)
            self.assertEqual(plan["source"], "local_llm")
            self.assertEqual(plan["c_code"], TEMPLATES["links"])
            body = json.loads(conn.request.call_args.args[2])
            self.assertEqual((body["max_tokens"], body["model"]), (1800, "test-local"))
            self.assertNotIn("CVE-", str(body))
            self.assertNotIn("#include", str(body))
            for status in (400, 404):
                response.status = status
                fallback = self.store.create_probe("llm")
                self.assertEqual(fallback["source"], "fallback")
                self.assertIn(str(status), fallback["reason"])

    def test_model_cannot_supply_source(self):
        with patch("research_trigger_engine.llm_client._completion",
                   return_value={"template": "links", "code": "PRIVATE_LINE"}):
            plan = self.store.create_probe("llm")
        self.assertEqual(plan["source"], "fallback")
        self.assertEqual(plan["c_code"], TEMPLATES["size"])
        self.assertNotIn("PRIVATE_LINE", repr(plan))
        for path in self.store.root.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"PRIVATE_LINE", path.read_bytes())
