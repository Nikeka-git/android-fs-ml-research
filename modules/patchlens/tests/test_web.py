"""Интеграция HTTP с настоящим Uvicorn, без внешних серверов."""
import json
import socket
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path

try:
    import uvicorn
except ImportError:
    uvicorn = None


@unittest.skipIf(uvicorn is None, "Установите веб-зависимости")
class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import tempfile
        import asb_audit.web as web
        cls.tmp = tempfile.TemporaryDirectory()
        cls.old_root = web.store.root
        cls.old_trail = web.store.trail
        web.store.root = Path(cls.tmp.name)
        web.store.trail = web.store.root / "audit_trail.jsonl"
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        cls.port = sock.getsockname()[1]
        cls.server = uvicorn.Server(uvicorn.Config("asb_audit.web:app", log_level="error"))
        cls.thread = threading.Thread(target=cls.server.run, kwargs={"sockets": [sock]}, daemon=True)
        cls.thread.start()
        for _ in range(200):
            if cls.server.started:
                return
            time.sleep(.05)
        raise RuntimeError("Сервер не запустился.")

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(5)
        import asb_audit.web as web
        web.store.root,web.store.trail=cls.old_root,cls.old_trail
        cls.tmp.cleanup()

    def post(self, raw, **headers):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=6)
        try:
            conn.request("POST", "/audit?component=Kernel&as_of=2026-12-17", raw,
                         {"Content-Type": "application/json", **headers})
            res = conn.getresponse()
            return res.status, res.read()
        finally:
            conn.close()

    def test_json(self):
        raw = (Path(__file__).resolve().parents[1]/"data/demo.json").read_bytes()
        status, body = self.post(raw)
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["report"]["matched"], 2)
        self.assertIn("CVE-2099-90001", data["markdown"])

    def test_errors(self):
        self.assertEqual(self.post(b'[]')[0], 422)
        self.assertEqual(self.post(b'{}', Origin="http://other.invalid")[0], 403)
        self.assertEqual(self.post(b'{}', **{"Content-Type": "text/plain"})[0], 415)
        status, body = self.post(b'{}', Host="other.invalid")
        self.assertEqual(status, 400)
        self.assertIn("Host", json.loads(body)["detail"])
        self.assertEqual(self.post(b" " * (5 * 1024 * 1024 + 1))[0], 413)

    def api(self, path, data=None, status=200):
        conn=HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET" if data is None else "POST",path,
                         None if data is None else json.dumps(data),{"Content-Type":"application/json"})
            res=conn.getresponse()
            self.assertEqual(res.status,status)
            return json.loads(res.read())
        finally:
            conn.close()

    def test_review_api(self):
        _, body=self.post((Path(__file__).resolve().parents[1]/"data/demo.json").read_bytes())
        r=json.loads(body)["report"]
        cid=r["rows"][0]["cve"]
        fields={"cve_id":cid,"meta":{"audit_id":r["audit_id"]},"mode":"rules"}
        t=self.api("/trigger",fields)
        self.assertEqual(t["guardrail"]["status"],"PASSED")
        req={"trigger_id":t["trigger_id"],"cve_id":cid}
        result=self.api("/verify",req)
        self.assertTrue(result["simulated"])
        self.assertEqual(self.api("/runs/"+result["run_id"])["verification_result"],result)
        self.assertGreaterEqual(self.api("/metrics")["runs"],1)
        self.api("/trigger",{**fields,"script":"rejected"},422)
        self.api("/verify",{**req,"sandbox_mode":"cuttlefish"},422)
        self.api("/verify",{**req,"cve_id":"CVE-2099-99999"},422)
        self.api("/runs/"+"f"*32,None,404)

    def test_v3_routes(self):
        root = Path(__file__).resolve().parents[1]
        bundle = json.loads((root/"data/bundle.demo.json").read_bytes())
        report = self.api("/audit?as_of=2026-12-17",bundle)["report"]
        self.assertEqual(report["ml_covered"],5)
        self.assertTrue(self.api("/ml/status")["metrics"])
        req = dict(audit_id=report["audit_id"],cve_id=report["rows"][0]["cve"],mode="rules")
        self.api("/trigger",dict(req,max_iterations=4),422)
        plan = self.api("/trigger",dict(req,max_iterations=1))
        result = self.api("/verify",dict(cve_id=req["cve_id"],trigger_id=plan["trigger_id"],
                                          sandbox_mode="log_import",log="EXT4-fs error"))
        self.assertEqual(result["verdict"],"INCONCLUSIVE")
        self.assertEqual(self.api("/metrics")["recent"][0]["run_id"],result["run_id"])
        self.assertEqual(self.api("/audit?ml=false",bundle)["report"]["ml_covered"],0)
        self.api("/audit",dict(bundle,context=["invalid"]),422)

    def test_research_access(self):
        import asb_audit.web as web
        from research_trigger_engine.routes import mount_research
        from fastapi import FastAPI
        import tempfile
        from pathlib import Path
        import uvicorn
        import socket, threading, time
        if web.research is None:
            self.api("/research/metrics",None,404)
        with tempfile.TemporaryDirectory() as tmp:
            from asb_audit.core import analyze
            from asb_audit.workflow import Store
            from asb_audit.routes import mount
            from datetime import date
            app=FastAPI()
            public=Store(Path(tmp)/"public")
            mount(app,public)
            lab=mount_research(app,Path(tmp)/"lab")
            raw=(Path(__file__).resolve().parents[1]/"data/demo.json").read_bytes()
            report=analyze(raw,date(2026,12,17))
            aid=public.register(report,raw)
            lab.bind(report)
            sock=socket.socket()
            sock.bind(("127.0.0.1",0))
            self.port=sock.getsockname()[1]
            server=uvicorn.Server(uvicorn.Config(app,log_level="error"))
            worker=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
            worker.start()
            try:
                for _ in range(100):
                    if server.started:
                        break
                    time.sleep(.03)
                cid=report["rows"][0]["cve"]
                t=self.api("/research/trigger",dict(cve_id=cid,audit_id=aid,mode="rules"))
                self.assertEqual(t["route"]["source"],"explicit")
                v=self.api("/research/verify",dict(cve_id=cid,trigger_id=t["trigger_id"],sandbox_mode="mock"))
                self.assertEqual(self.api("/research/metrics")["runs"],1)
                self.assertEqual(self.api("/research/runs/"+v["run_id"])["verification_result"],v)
                self.api("/research/trigger",dict(cve_id=cid,audit_id=aid,code="ignored"),422)
                self.api("/runs/"+v["run_id"],None,404)
            finally:
                server.should_exit=True
                worker.join(5)
                del self.port

@unittest.skipIf(uvicorn is None, "Установите веб-зависимости")
class ResearchWebTests(unittest.TestCase):
    """Import a new application under each feature flag without changing global state."""
    api = WebTests.api

    def start(self, flag):
        import importlib.util
        import tempfile
        from unittest.mock import patch
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        module = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("asb_audit._isolated", module / "asb_audit/web.py")
        web = importlib.util.module_from_spec(spec)
        with patch.dict("os.environ", PATCHLENS_RESEARCH=flag, PATCHLENS_HOME=str(root)):
            spec.loader.exec_module(web)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(web.app, log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(setattr, server, "should_exit", True)
        for _ in range(200):
            if server.started:
                break
            time.sleep(.025)
        self.assertTrue(server.started)
        self.root = root
        self.web = web
        report = self.api("/audit?as_of=2026-12-17", json.loads((module / "data/demo.json").read_bytes()))["report"]
        self.req = dict(audit_id=report["audit_id"], cve_id=report["rows"][0]["cve"], mode="rules")
        self.assertEqual("research_route" in report["rows"][0], flag == "1")

    def test_disabled(self):
        self.start("0")
        for path in ("trigger", "verify"):
            self.api("/research/" + path, {}, 404)
        self.api("/research/metrics", None, 404)
        self.api("/research/runs/" + "a" * 32, None, 404)
        self.assertFalse((self.root / "research").exists())

    def test_previews_denied(self):
        self.start("1")
        for mode in ("policy_test", "dry-run"):
            plan = self.api("/research/trigger", dict(self.req, mode=mode))
            self.assertEqual(len(plan["policy_rules"]), 5)
            self.api("/research/verify", dict(cve_id=self.req["cve_id"], trigger_id=plan["trigger_id"]), 422)
        self.api("/trigger", dict(self.req, mode="policy_test"), 422)
        self.assertEqual(self.api("/research/metrics")["policy_test_count"], 1)
        self.assertEqual(self.api("/metrics")["plans"], 0)

    def test_namespaces(self):
        self.start("1")
        for prefix, other in (("", "/research"), ("/research", "")):
            plan = self.api(prefix + "/trigger", self.req)
            req = dict(cve_id=self.req["cve_id"], trigger_id=plan["trigger_id"])
            self.api(other + "/verify", req, 404)
            run = self.api(prefix + "/verify", req)
            self.api(other + "/runs/" + run["run_id"], None, 404)
            self.assertEqual(self.api(prefix + "/runs/" + run["run_id"])["verification_result"], run)

    def test_headers(self):
        self.start("1")
        for hdr, expected in [({"Origin": "http://other.invalid"}, 403),
                              ({"Content-Type": "text/plain"}, 415), ({"Content-Length": "420001"}, 413),
                              ({}, 200)]:
            conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
            try:
                conn.request("POST", "/research/trigger", json.dumps(self.req),
                             {"Content-Type": "application/json", **hdr})
                response = conn.getresponse()
                self.assertEqual(response.status, expected)
                self.assertEqual(response.getheader("Cache-Control"), "no-store")
                response.read()
            finally:
                conn.close()

    def test_c_probe_api(self):
        from unittest.mock import patch
        self.start("1")
        req = {"artifact_kind": "c_probe", "template": "permissions"}
        self.api("/trigger", {**self.req, **req}, 422)
        self.api("/research/trigger", {**self.req, **req}, 422)
        self.api("/research/trigger", dict(req, code="input"), 422)
        plan = self.api("/research/trigger", req)
        self.assertEqual(plan["guardrail"]["status"], "PASSED")
        self.assertIn("O_RDONLY", plan["c_code"])
        check = {"artifact_kind": "c_probe", "trigger_id": plan["trigger_id"]}
        with patch("shutil.which", return_value=None):
            result = self.api("/research/verify", check)
        self.assertEqual(result["syntax_check"], "skipped_no_compiler")
        self.assertFalse(result["executed"])
        self.api("/research/verify", dict(check, code="input"), 422)
        self.api("/research/verify", dict(trigger_id=plan["trigger_id"], cve_id=self.req["cve_id"]), 404)
        for mode in ("policy_test", "dry-run"):
            preview = self.api("/research/trigger", dict(req, mode=mode))
            self.api("/research/verify", dict(check, trigger_id=preview["trigger_id"]), 422)
        self.assertEqual(len(list(self.root.rglob("diag_trigger.c"))), 1)
        metrics = self.api("/research/metrics")
        self.assertEqual(metrics["plans"], 0)
        self.assertEqual(metrics["c_probes"]["syntax_skipped"], 1)
        self.assertEqual(metrics["c_probes"]["generated"], 1)
        self.assertEqual(metrics["c_probes"]["policy_test_count"], 1)

    def test_missing_research_and_invalid_ids(self):
        self.start("0")
        unavailable = self.api("/research/metrics", status=404)
        self.assertIn("PATCHLENS_RESEARCH=1", unavailable["detail"])
        self.api("/runs/bad-id", status=422)
        self.api("/trigger", dict(self.req, audit_id="bad-id"), 422)
        self.api("/trigger", dict(self.req, audit_id="0" * 32), 404)
        self.api("/verify", dict(cve_id=self.req["cve_id"], trigger_id="bad-id"), 422)

    def test_audit_storage_error_has_safe_json(self):
        from unittest.mock import patch
        self.start("1")
        raw = (Path(__file__).resolve().parents[1] / "data/demo.json").read_bytes()
        for target, method in ((self.web.store, "prepare"), (self.web.research, "bind")):
            with self.subTest(method=method), patch.object(target, method, side_effect=OSError("private-location")):
                error = self.api("/audit", json.loads(raw), 503)
                self.assertIn("detail", error)
                self.assertNotIn("private-location", str(error))
        with patch.object(self.web, "read_file", side_effect=FileNotFoundError("private-location")):
            self.assertNotIn("private-location", str(self.api("/demo", status=503)))

    def test_broken_metrics_journal(self):
        self.start("1")
        for prefix, store in (("", self.web.store), ("/research", self.web.research)):
            with self.subTest(prefix=prefix):
                store.trail.write_text("private-location", encoding="utf8")
                result = self.api(prefix + "/metrics", status=503)
                self.assertIn("журнал", result["detail"])
                self.assertNotIn("private-location", str(result))

    def test_research_probe_fallback_and_metrics(self):
        from unittest.mock import patch
        from jsonschema import Draft202012Validator
        self.start("1")
        self.api("/research/trigger", {"artifact_kind": "c_probe", "template": "unknown-profile"}, 422)
        req = dict(self.req, artifact_kind="c_probe", mode="llm")
        with patch.dict("os.environ", ASB_LLM_MODEL="qa-model",
                        ASB_LLM_URL="http://127.0.0.1:1235/v1/chat/completions"), \
                patch("research_trigger_engine.llm_client._completion_raw", side_effect=ConnectionRefusedError):
            plan = self.api("/research/trigger", req)
        self.assertEqual(plan["model"], "qa-model")
        self.assertEqual(plan["source"], "fallback")
        self.assertIn("недоступен", plan["reason"])
        self.assertEqual(len(plan["guardrail"]["rules"]), 5)
        metrics = self.api("/research/metrics")
        self.assertEqual(metrics["c_probes"]["fallback_count"], 1)
        schema = Path(__file__).resolve().parents[1] / "schemas/research_metrics.schema.json"
        Draft202012Validator(json.loads(schema.read_bytes())).validate(metrics)

    def test_log_import_utf8_limit(self):
        self.start("1")
        plan = self.api("/research/trigger", self.req)
        req = dict(trigger_id=plan["trigger_id"], cve_id=self.req["cve_id"], sandbox_mode="log_import")
        self.api("/research/verify", dict(req, log="я" * 32769), 422)
        self.api("/research/verify", dict(req, log="я" * 32768))

    def test_local_ui_contract(self):
        self.start("0")
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", "/")
            response = conn.getresponse()
            html = response.read().decode("utf8")
            self.assertEqual(response.status, 200)
            self.assertIn("connect-src 'self'", response.getheader("Content-Security-Policy"))
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
        finally:
            conn.close()
        for token in ("PatchLens v5.1", "Локально · v5.1", "softmax_v3", "rule-score = 0",
                      "Research Contour выключен", "PATCH_FIXTURE_ONLY", "copyCode", "copyHash",
                      "marker_confirmation_rate=null", "syntax_skipped", "c_probes", "executed_runs=0"):
            self.assertIn(token, html)
        self.assertNotIn("v3.1", html)
        self.assertNotRegex(html, r"https?://(?!127\.0\.0\.1[:/])")
