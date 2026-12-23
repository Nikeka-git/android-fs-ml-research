"""Автономные тесты ядра, экспорта, локальной модели и веб-API."""
import json
import os
import tempfile
import threading
import unittest
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from asb_audit.core import MAX_BYTES, analyze, identify, iso, parse_asb, parse_links, risk_score
from asb_audit.plans import attach_plans, generate_verification_plan
from asb_audit.reports import export

BASE = Path(__file__).resolve().parents[1]
DEMO = (BASE / "data/demo.json").read_bytes()
REF = date(2026, 12, 17)


class CoreTests(unittest.TestCase):
    def test_parse(self):
        obj = parse_asb(b'\xef\xbb\xbf' + DEMO)
        self.assertEqual(len(obj), 6)
        self.assertEqual(len(obj["CVE-2099-90001"]), 2)

    def test_reject_invalid(self):
        cases = [b'', b'[]', b'{}', b'\xff', b'x' * (MAX_BYTES+1), b'{"CVE-0000-0000":[]}',
                 b'{"bad":42}', b'{"CVE-2020-1000":[["2024-02-30","Kernel"]]}',
                 b'{"CVE-2020-1000":[["2024-02-10",42]]}',
                 b'{"CVE-2020-1000":[], "CVE-2020-1000":[["2024-02-10","System"]]}']
        for raw in cases:
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                parse_asb(raw)
        with self.assertRaises(ValueError):
            iso("20250101")
        with self.assertRaises(ValueError):
            parse_links(b'{"CVE-2020-1000":["invalid"]}')

    def test_labels(self):
        self.assertEqual(identify("Kernel components"), ("Kernel components", []))
        self.assertEqual(identify("Kernel [EXT4/F2FS]"), ("Kernel", ["ext4", "F2FS"]))
        for s in ["Kernel vendor", "System UI", "Systematic", "Framework", "Kernel ext40"]:
            self.assertEqual(identify(s), ("", []))

    def test_filter_and_map(self):
        links = (BASE / "data/fs-map.demo.json").read_bytes()
        result = analyze(DEMO, REF, ["Kernel"], links)
        self.assertEqual([r["score"] for r in result["rows"]], [100, 80])
        self.assertEqual(result["rows"][1]["map_fs"], ["EROFS"])
        self.assertEqual(analyze(DEMO, REF, ["Kernel components"])["matched"], 1)
        self.assertEqual(analyze(DEMO, date(2024, 1, 1))["future_pairs"], 7)
        with self.assertRaises(ValueError):
            analyze(DEMO, REF, ["Unknown"])

    def test_pairs_and_sort(self):
        rows = analyze(DEMO, REF)["rows"]
        self.assertEqual(len(rows), 5)
        self.assertEqual(len(rows[0]["matches"]), 2)
        self.assertEqual(rows[0]["matches"][1]["filesystems"], [])
        self.assertEqual(rows[-1]["filesystems"], [])
        self.assertEqual([r["score"] for r in rows], [100, 95, 75, 55, 55])

    def test_date_boundaries(self):
        for days, points in [(0,30), (90,30), (91,20), (365,20), (366,10), (730,10), (731,0)]:
            self.assertEqual(risk_score(REF-timedelta(days=days), "Kernel", [], REF)["score"],
                             45 + points)

    def test_reports(self):
        report = attach_plans(analyze(DEMO, REF))
        with tempfile.TemporaryDirectory() as tmp:
            export(report, Path(tmp))
            self.assertEqual(json.loads((Path(tmp)/"MVP_REPORT.json").read_bytes()), report)
            self.assertIn("CVE-2099-90003", (Path(tmp)/"MVP_REPORT.md").read_text(encoding="utf8"))

    @unittest.skipUnless((BASE / "data/asb.json").is_file(), "external ASB snapshot absent")
    def test_historical(self):
        result = analyze((BASE / "data/asb.json").read_bytes(), REF)
        self.assertEqual((result["total"], result["matched"]), (1482, 352))
        self.assertFalse(any(r["filesystems"] for r in result["rows"]))


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.server.calls += 1
        self.server.last = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(self.server.code)
        if self.server.code == 302:
            self.send_header("Location", "/other")
        self.end_headers()
        reply = {"choices": [{"message": {"content": self.server.content}}]}
        self.wfile.write(json.dumps(reply).encode())


class ModelTests(unittest.TestCase):
    def test_external_refused(self):
        with patch.dict(os.environ, ASB_LLM_URL="http://example.org:1235/v1/chat/completions"), \
                patch("http.client.HTTPConnection") as client:
            r = attach_plans(analyze(DEMO, REF), 3)
            self.assertEqual(r["rows"][0]["plan"]["source"], "fallback")
            client.assert_not_called()

    def test_server(self):
        server = HTTPServer(("127.0.0.1", 0), Stub)
        server.calls = 0
        url = f"http://localhost:{server.server_port}/v1/chat/completions"
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        row = analyze(DEMO, REF)["rows"][0]
        with patch.dict(os.environ, ASB_LLM_URL=url):
            try:
                server.code = 200
                server.content = '{"checks":["regression"]}'
                plan = generate_verification_plan(row["cve"], row, "Регрессия")
                self.assertEqual(plan["source"], "local_llm")
                self.assertIn("Регрессия", server.last["messages"][1]["content"])
                server.content = '{"checks":["other"]}'
                self.assertEqual(attach_plans(analyze(DEMO, REF), 3)["rows"][2]["plan"]["source"],
                                 "fallback")
                server.code = 302
                self.assertEqual(generate_verification_plan(row["cve"], row)["source"], "fallback")
                self.assertEqual(server.calls, 3)
            finally:
                server.shutdown()
                server.server_close()
                worker.join()
            self.assertEqual(generate_verification_plan(row["cve"], row)["source"], "fallback")


if __name__ == "__main__":
    unittest.main()
