"""End-to-end loopback model, journal and parser verification checks."""
import json
import os
import threading
import unittest
from datetime import date
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from asb_audit.core import analyze
from asb_audit.workflow import Store
from fs_ml.fs_ml import ROOT
from research_trigger_engine.llm_client import PATH
from research_trigger_engine.store import ResearchStore

GOOD = '{"checks":["history"],"cases":["clean"]}'


class Reply(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append((self.path, payload))
        code, content = self.server.responses.pop(0)
        self.send_response(code)
        if code == 302:
            self.send_header("Location", "/other")
        self.end_headers()
        self.wfile.write(json.dumps({"choices": [{"message": {"content": content}}]}).encode())


class EngineTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        raw = (ROOT / "data/demo.json").read_bytes()
        report = analyze(raw, date(2026, 12, 17))
        self.aid = Store(tmp.name).register(report, raw)
        self.lab = ResearchStore(Path(tmp.name) / "research")
        self.lab.bind(report)
        self.cid = report["rows"][0]["cve"]

    def server(self, *responses):
        server = HTTPServer(("127.0.0.1", 0), Reply)
        server.responses, server.requests = list(responses), []
        worker = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        self.enterContext(patch.dict(os.environ, ASB_LLM_URL=f"http://localhost:{server.server_port}{PATH}",
                                     ASB_LLM_MODEL="qa-model", ASB_LLM_MAX_TOKENS="99999"))
        return server

    def make(self, mode):
        return self.lab.create(self.aid, self.cid, mode)

    def test_retry(self):
        server = self.server((200, '{"private":"SECRET_LINE"}'), (200, GOOD))
        plan = self.make("llm")
        self.assertEqual(plan["source"], "local_llm")
        self.assertEqual(plan["iterations"], 2)
        path, body = server.requests[-1]
        self.assertEqual(path, PATH)
        self.assertEqual([body[k] for k in ("seed", "temperature", "max_tokens", "model")],
                         [42, 0, 2048, "qa-model"])
        self.assertIn("UNEXPECTED_FORMAT", str(body))
        self.assertNotIn("SECRET_LINE", str(body))
        self.assertNotIn(self.cid, str(body))
        self.assertNotIn("SECRET_LINE", self.lab.trail.read_text(encoding="utf8"))

    def test_unavailable_and_redirect(self):
        server = self.server((400, ""), (404, ""), (302, ""), (200, "a" * 65537))
        for expected in ("400", "404", "протокол", "64 КиБ"):
            t = self.make("llm")
            self.assertEqual(t["source"], "fallback")
            self.assertIn(expected, t["reason"])
        self.assertEqual(len(server.requests), 4)
        self.assertEqual(self.lab.metrics()["fallback_count"], 4)

    def test_hybrid_after_invalid(self):
        self.server((200, "[]"), (200, "untrusted"))
        plan = self.make("hybrid")
        self.assertEqual(plan["source"], "fallback")
        self.assertEqual(len(plan["attempts"]), 2)
        self.assertEqual(plan["status"], "PASSED")
        self.assertEqual(self.lab.metrics()["iterations"]["total_llm_calls"], 2)

    def test_duplicate_json_and_block(self):
        self.server((200, '{"checks":["history"],"cases":[],"cases":["clean"]}'), (200, "bad"))
        t = self.make("llm")
        self.assertEqual(t["status"], "BLOCKED_BY_POLICY")
        with self.assertRaises(ValueError):
            self.lab.check(self.cid, t["trigger_id"], "mock")
        self.assertEqual(self.lab.metrics()["guardrail_blocked"], 1)

    def test_loopback_only(self):
        with patch("http.client.HTTPConnection") as client:
            for url in ("https://localhost:1235", "http://localhost:0", "http://127.0.0.1:70000",
                        "http://localhost:1235/other", "http://localhost@other:1235"):
                with patch.dict(os.environ, ASB_LLM_URL=url + PATH):
                    self.assertEqual(self.make("llm")["source"], "fallback")
            client.assert_not_called()
        self.assertEqual(self.lab.metrics()["iterations"]["total_llm_calls"], 0)

    def test_previews(self):
        with patch("http.client.HTTPConnection") as client:
            for mode in ("policy_test", "dry-run"):
                t = self.make(mode)
                self.assertIn("policy_preview" if mode == "policy_test" else "prompt_preview", t)
                with self.assertRaises(ValueError):
                    self.lab.check(self.cid, t["trigger_id"], "mock")
            client.assert_not_called()
        self.assertFalse(list(self.lab.root.rglob("*.c")))
        self.assertFalse(list(self.lab.root.rglob("scenario.json")))
        self.assertEqual(len(list(self.lab.root.rglob("proposal.blocked.txt"))), 1)
        m = self.lab.metrics()
        self.assertIsNone(m["pass_rate"])
        self.assertEqual(m["policy_test_count"], 1)
        self.assertEqual(m["generated_triggers"], 0)

    def test_log_and_byte_limit(self):
        t = self.make("rules")
        run = self.lab.check(self.cid, t["trigger_id"], "cuttlefish", log="KFENCE PRIVATE_LINE")
        self.assertEqual(run["verdict"], "INCONCLUSIVE")
        self.assertEqual(run["kernel_signal_primary"], "KFENCE")
        self.assertEqual(run["cve_status"], "REVIEW_REQUIRED")
        with self.assertRaises(ValueError):
            self.lab.check(self.cid, t["trigger_id"], "log_import", log="ю" * 32769)
        for p in self.lab.root.rglob("*"):
            if p.is_file():
                self.assertNotIn(b"PRIVATE_LINE", p.read_bytes())

    def test_metrics_persist(self):
        t = self.make("rules")
        self.lab.check(self.cid, t["trigger_id"], "cuttlefish_stub")
        m = json.loads((self.lab.root / "research_metrics.json").read_bytes())
        self.assertEqual(m["by_trigger_class"], {"ext4_log": 1})
        self.assertEqual(m["verdicts"]["INCONCLUSIVE"], 1)
        self.assertEqual(m["guardrail_passed"], 1)
        self.assertEqual(m["executable_triggers"], 0)
        self.assertEqual(m["runs"], 1)

    def test_recheck_disk(self):
        plan = self.make("rules")
        path = self.lab.root / "plans" / plan["trigger_id"] / "trigger_result.json"
        plan["scenario"] = []
        path.write_text(json.dumps(plan))
        with self.assertRaises(ValueError):
            self.lab.check(self.cid, plan["trigger_id"], "mock")
        self.assertFalse((self.lab.root / "artifacts").exists())
