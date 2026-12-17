"""Offline Python tests and schema checks. Run in a clean checkout or dedicated venv."""
import ipaddress
import json
import os
import socket
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def restrict(event, args):
    """Reject non-loopback sockets and DNS before the Python networking operation."""
    index = {"socket.connect": 1, "socket.bind": 1, "socket.sendto": 1,
             "socket.getaddrinfo": 0, "socket.gethostbyname": 0,
             "socket.gethostbyaddr": 0}.get(event)
    if index is None:
        return
    addr = args[index]
    host = addr[0] if isinstance(addr, tuple) else addr
    if host in ("localhost", b"localhost"):
        return
    try:
        if ipaddress.ip_address(host).is_loopback:
            return
    except (TypeError, ValueError):
        pass
    raise PermissionError("Only loopback sockets are allowed during tests")


def main():
    """Fail on any unexpected skip, invalid artifact or missing dependency."""
    if Path.cwd().resolve() != ROOT:
        raise SystemExit("Run python -m tools.check from modules/patchlens")
    sys.addaudithook(restrict)
    try:
        socket.getaddrinfo("192.0.2.1", 443)
    except PermissionError:
        pass
    else:
        raise RuntimeError("Python socket guard is inactive")
    for key in ("PATCHLENS_RESEARCH", "PATCHLENS_ML", "ASB_LLM_URL",
                "ASB_LLM_MODEL", "PATCHLENS_ACTOR"):
        os.environ.pop(key, None)
    import fastapi
    import uvicorn
    from jsonschema import Draft202012Validator

    from experiments.research_demo import run
    from experiments.validate_artifacts import validate

    from .prepare import prepare
    print("FastAPI", fastapi.__version__, "Uvicorn", uvicorn.__version__)
    prepare()
    with TemporaryDirectory() as td:
        os.environ["PATCHLENS_HOME"] = str(Path(td) / "runtime")
        suite = unittest.defaultTestLoader.discover("tests")
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        skipped = [test.id() for test, _ in res.skipped]
        expected = [] if (ROOT / "data/asb.json").exists() else ["test_audit.CoreTests.test_historical"]
        if not res.wasSuccessful() or skipped != expected or res.testsRun < 84:
            raise SystemExit("A test failed, was unexpectedly skipped, or disappeared")
        directory = Path(td) / "sample"
        run(directory, local_llm=False, c_probe=True)
        lab = directory / "research"
        if validate(lab) < 36:
            raise RuntimeError("Incomplete sample run")
        for schema in sorted((ROOT / "schemas").glob("*.schema.json")):
            obj = json.loads(schema.read_bytes())
            Draft202012Validator.check_schema(obj)
        spec = json.loads((ROOT / "schemas/research_metrics.schema.json").read_bytes())
        summary = json.loads((lab / "research_metrics.json").read_bytes())
        Draft202012Validator(spec).validate(summary)
        probes = summary["c_probes"]
        if (probes["generated"] != 5 or probes["guardrail_passed"] != 5
                or probes["syntax_checked"] + probes["syntax_skipped"] != 5):
            raise RuntimeError("Incomplete static C99 sample")
        if summary["assertions_passed"] != summary["assertions"] or not summary["assertions"]:
            raise RuntimeError("At least one parser assertion failed")
        from datetime import date

        from asb_audit.core import analyze
        from asb_audit.workflow import Store
        from research_trigger_engine.store import ResearchStore
        raw = (ROOT / "data/demo.json").read_bytes()
        report = analyze(raw, date(2026, 12, 17))
        aid = Store(Path(td) / "public").register(report, raw)
        preview = ResearchStore(Path(td) / "previews")
        preview.bind(report)
        for mode in ("policy_test", "dry-run"):
            preview.create(aid, report["rows"][0]["cve"], mode)
            preview.create_probe(mode)
        if validate(preview.root) != 7:
            raise RuntimeError("Incomplete preview sample")
        Draft202012Validator(spec).validate(preview.metrics())
        print("All schemas checked against generated samples.")


if __name__ == "__main__":
    main()
