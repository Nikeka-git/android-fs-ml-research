"""Offline CI and opt-in USB diagnostics on immutable read-only training fixtures.

Only mock takes a synthetic adapter. A confirmed signal is a marker in the
observed log interval, never proof of a CVE or of causality.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from uuid import uuid4

from jsonschema import Draft202012Validator

from asb_audit.verifier import MARKERS
from .c_guardrail import check_c_guardrail
from .llm_client import require_probe_eligibility
from .templates import TEMPLATES, VOLD_METADATA_ONLY

SCHEMA = Path(__file__).resolve().parents[1] / "schemas/device_run_result.schema.json"
VALIDATOR = Draft202012Validator(json.loads(SCHEMA.read_bytes()))
REMOTE = "/data/local/tmp/audit/"
TARGETS = {"arm64-v8a": "aarch64-linux-android24", "x86_64": "x86_64-linux-android24"}
FIXTURES = frozenset({VOLD_METADATA_ONLY} | {
    code for name, code in TEMPLATES.items() if name != "vold_mount_policy_probe"
})
# Preserve verifier order and recognize short filesystem tags in device logs.
PATTERNS = {**MARKERS, "EXT4": r"\bEXT4-fs\b", "F2FS": r"\bF2FS-fs\b",
            "EROFS": r"\bEROFS\b"}


def parse_diagnostic_markers(before, after, *, truncated=False):
    """Hash the exact appended UTF-8 text. An unaligned window is not evidence."""
    if not isinstance(before, str) or not isinstance(after, str):
        raise TypeError("Expected text snapshots")
    if not after.startswith(before):
        return {"markers": [], "kernel_signal_primary": None,
                "evidence_sha256": None, "verdict": "INCONCLUSIVE"}
    delta = after[len(before):]
    markers = [key for key, regex in PATTERNS.items() if re.search(regex, delta, re.I)]
    primary = markers[0] if markers else None
    if truncated or primary == "TRACE":
        verdict = "INCONCLUSIVE"
    elif primary:
        verdict = "CONFIRMED"
    else:
        verdict = "NO_SIGNAL"
    return {"markers": markers, "kernel_signal_primary": primary, "verdict": verdict,
            "evidence_sha256": sha256(delta.encode("utf-8")).hexdigest()}


def _permitted(flag, setting):
    return flag is True and os.environ.get(setting, "yes").strip().lower() in ("1", "true", "yes")


def _find_ndk(ndk_path):
    host = {"linux": "linux-x86_64", "win32": "windows-x86_64",
            "darwin": "darwin-x86_64"}.get(sys.platform)
    if not host:
        return None
    roots = [ndk_path] if ndk_path is not None else [
        os.getenv("ANDROID_NDK_HOME"), os.getenv("ANDROID_NDK_ROOT")]
    for root in roots:
        if not root or not Path(root).is_absolute() or str(root).replace("\\", "/").startswith("//"):
            continue
        clang = (Path(root) / "toolchains/llvm/prebuilt" / host / "bin"
                 / ("clang.exe" if os.name == "nt" else "clang"))
        if clang.is_file() and os.access(clang, os.X_OK):
            return str(clang)
    return None


def _limits(target_abi, timeout_sec):
    if target_abi not in TARGETS or type(timeout_sec) is not int or not 1 <= timeout_sec <= 30:
        raise ValueError("Unsupported ABI or timeout")


def _approved(code, card):
    if not isinstance(code, str):
        return False
    gate = check_c_guardrail(code, allow_process_example=False)
    if gate["status"] != "PASSED" or code not in FIXTURES:
        return False
    if card is not None:
        if not isinstance(card, dict) or "source_kind" in card or "diff" in card:
            return False
        if not {"verified", "generation_eligible"} <= card.keys():
            return False
        try:
            require_probe_eligibility(card, card.get("meta"), card.get("metadata"))
        except ValueError:
            return False
    return True


def _compile(code, compiler, output, abi, timeout, executor):
    args = [compiler, "--target=" + TARGETS[abi], "-std=c99", "-Wall", "-Wextra",
            "-x", "c", "-", "-o", str(output)]
    result = executor(args, input=code.encode(), shell=False, timeout=timeout,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    return "PASSED" if result.returncode == 0 else "FAILED"


def compile_android_probe(code, output, *, target_abi="arm64-v8a", timeout_sec=15,
                          allow_ndk=False, ndk_path=None, card=None):
    """Compile only an approved fixture. The caller owns a fresh temporary output."""
    _limits(target_abi, timeout_sec)
    if not _approved(code, card):
        return "not_run"
    compiler = _find_ndk(ndk_path) if _permitted(allow_ndk, "ALLOW_NDK") else None
    if not compiler:
        return "skipped_no_ndk"
    output = Path(output)
    if not output.is_absolute() or output.exists() or output.is_symlink():
        return "FAILED"
    try:
        status = _compile(code, compiler, output, target_abi, timeout_sec, subprocess.run)
        return status if output.is_file() and output.stat().st_size else "FAILED"
    except (OSError, subprocess.TimeoutExpired):
        return "FAILED"


@dataclass
class MockAdapter:
    """In-memory CI inputs. No host tool lookup, binary creation or device I/O."""
    before: str = ""
    after: str = ""
    truncated: bool = False
    timed_out: bool = False
    compile_returncode: int = 0
    calls: list = field(default_factory=list, init=False)
    compile_args: tuple = field(default=(), init=False)

    def compile(self, args, *, input, shell, timeout, **kwargs):
        self.calls.append("compile")
        self.compile_args = (tuple(args), shell, timeout)
        return subprocess.CompletedProcess(args, self.compile_returncode)

    def snapshot(self, phase):
        self.calls.append(phase)
        return self.before if phase == "before" else self.after

    def deliver(self, binary, path):
        self.calls.append("deliver")

    def run(self, path, timeout):
        self.calls.append(("timeout", timeout, path))
        return 124 if self.timed_out else 0

    def cleanup(self, path):
        self.calls.append("cleanup")


class _USB:
    """Select one authorized USB transport only, with no persistent identifiers."""
    truncated = False

    def __init__(self, adb, timeout):
        self.adb = adb
        self.timeout = timeout

    def _call(self, *args, check=True):
        return subprocess.run([self.adb, "-d", *args], shell=False, check=check,
                              timeout=self.timeout, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def available(self):
        result = self._call("get-state", check=False)
        return result.returncode == 0 and result.stdout.strip() == b"device"

    def snapshot(self, phase):
        raw = self._call("logcat", "-b", "kernel", "-b", "system",
                         "-d", "-v", "epoch", "-t", "1024").stdout
        self.truncated |= not raw or not raw.endswith(b"\n")
        return raw.decode("utf-8", errors="strict")

    def check_destination(self, path):
        # The private lab directory must already exist. Do not replace any file.
        self._call("shell", "test", "-d", REMOTE.rstrip("/"))
        self._call("shell", "test", "!", "-L", REMOTE.rstrip("/"))
        self._call("shell", "test", "!", "-e", path)
        self._call("shell", "test", "!", "-L", path)

    def deliver(self, binary, path):
        self._call("push", str(binary), path)
        self._call("shell", "chmod", "700", path)

    def run(self, path, timeout):
        return self._call("shell", "timeout", str(timeout), path, check=False).returncode

    def cleanup(self, path):
        self._call("shell", "rm", "-f", path)


def _observe(adapter, binary, path, result):
    before = adapter.snapshot("before")
    if isinstance(adapter, _USB):
        adapter.check_destination(path)
    result["remote_path"] = path
    try:
        adapter.deliver(binary, path)
        try:
            rc = adapter.run(path, result["timeout_sec"])
        except subprocess.TimeoutExpired:
            rc = 124
        after = adapter.snapshot("after")
        timed_out = rc in (124, 137)
        if rc != 0 and not timed_out:
            raise RuntimeError("Probe failed")
        result.update(parse_diagnostic_markers(before, after, truncated=adapter.truncated or timed_out))
        result.update(status="TIMEOUT" if timed_out else "COMPLETED",
                      executed=result["mode"] == "device" and rc == 0,
                      reason="Observation timed out" if timed_out else "Diagnostic interval reviewed")
    finally:
        adapter.cleanup(path)


def _finish(result, start, trail_path):
    result["duration_sec"] = round(perf_counter() - start, 6)
    VALIDATOR.validate(result)
    if trail_path is not None:
        event = {"event": "device_run", "timestamp": datetime.now(timezone.utc).isoformat(),
                 **result}
        # A caller-supplied filename is not audit metadata.
        if event["remote_path"]:
            event["remote_path"] = REMOTE + "redacted"
        with Path(trail_path).open("a", encoding="utf8") as stream:
            stream.write(json.dumps(event, separators=(",", ":")) + "\n")
    return result


def run_device_probe(code, *, mode="device", card=None, candidate=None, target_abi="arm64-v8a",
                     timeout_sec=15, remote_path=None, allow_ndk=False, ndk_path=None,
                     allow_adb=False, adapter=None, trail_path=None):
    """Review an approved fixture. No execution or compilation is enabled by default."""
    start = perf_counter()
    _limits(target_abi, timeout_sec)
    if mode not in ("device", "mock"):
        raise ValueError("Unknown runner mode")
    run_id = uuid4().hex
    path = REMOTE + "probe_" + run_id if remote_path is None else remote_path
    result = dict(run_id=run_id, mode=mode, status="BLOCKED_BY_POLICY",
                  skip_reason=None, executed=False, simulated=mode == "mock",
                  guardrail_status="BLOCKED_BY_POLICY", compile_status="not_run",
                  target_abi=target_abi, remote_path=None, timeout_sec=timeout_sec,
                  verdict="BLOCKED_BY_POLICY", markers=[], kernel_signal_primary=None,
                  evidence_sha256=None, reason="Preflight denied")

    def finish(**changes):
        result.update(changes)
        return _finish(result, start, trail_path)

    def skip(reason):
        return finish(status="SKIPPED", skip_reason=reason, verdict="SKIPPED", reason=reason)

    if (not _approved(code, card) or candidate is not None
            or not isinstance(path, str) or not re.fullmatch(r"/data/local/tmp/audit/[a-zA-Z0-9._-]{1,128}", path)
            or ".." in path or path == REMOTE + "."
            or adapter is not None and (mode != "mock" or not isinstance(adapter, MockAdapter))):
        return finish()
    result["guardrail_status"] = "PASSED"
    if mode == "device":
        if not _permitted(allow_ndk, "ALLOW_NDK") or not _find_ndk(ndk_path):
            result["compile_status"] = "skipped_no_ndk"
            return skip("skipped_no_ndk")
        adb = shutil.which("adb") if _permitted(allow_adb, "ALLOW_ADB") else None
        if not adb:
            return skip("skipped_no_adb")
        adapter = _USB(adb, timeout_sec)
        try:
            connected = adapter.available()
        except (OSError, subprocess.SubprocessError):
            connected = False
        if not connected:
            return skip("skipped_no_device")
    else:
        adapter = adapter if adapter is not None else MockAdapter()

    try:
        with TemporaryDirectory() as tmp:
            binary = Path(tmp) / "probe"
            if mode == "mock":
                status = _compile(code, "mock-clang", binary.name, target_abi, timeout_sec, adapter.compile)
            else:
                status = compile_android_probe(code, binary, target_abi=target_abi,
                                               timeout_sec=timeout_sec, allow_ndk=allow_ndk,
                                               ndk_path=ndk_path, card=card)
            result["compile_status"] = status
            if status == "PASSED":
                _observe(adapter, binary, path, result)
            elif status != "skipped_no_ndk":
                raise RuntimeError("Compilation failed")
    except (OSError, subprocess.SubprocessError, UnicodeError, RuntimeError):
        return finish(status="ERROR", verdict="ERROR", reason="Diagnostic step failed")
    if result["compile_status"] == "skipped_no_ndk":
        return skip("skipped_no_ndk")
    return finish()
