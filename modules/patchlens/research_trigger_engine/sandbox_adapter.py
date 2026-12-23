"""Replay validated parser assertions with no device or process access."""
from asb_audit.verifier import admissible, verify


def evaluate(plan, row, mode, fixture="signal", log=""):
    """Reject preview, blocked and tampered plans before collecting evidence."""
    if (plan.get("requested_mode") not in ("rules", "llm", "hybrid")
            or plan.get("source") not in ("rules", "local_llm", "hybrid", "fallback")
            or plan.get("status") != "PASSED" or not admissible(plan)):
        raise ValueError("Проверка доступна только для одобренного сценария.")
    if mode == "cuttlefish":
        mode = "log_import"
    if mode not in ("mock", "log_import", "cuttlefish_stub"):
        raise ValueError("Неизвестный источник.")
    return verify(plan, row, mode, fixture, log)


def check_probe_syntax(code: str) -> dict:
    """Lint again and submit only an immutable known sample to the compiler via stdin."""
    import os
    import shutil
    import subprocess
    from tempfile import TemporaryDirectory
    from .c_guardrail import check_c_guardrail

    gate = check_c_guardrail(code)
    if gate["status"] != "PASSED":
        raise ValueError("Исходный текст не совпадает с разрешённым шаблоном.")
    compiler = shutil.which("clang") or shutil.which("gcc")
    status = "skipped_no_compiler"
    if compiler:
        env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP") if k in os.environ}
        try:
            with TemporaryDirectory() as tmp:
                result = subprocess.run(
                    [os.path.abspath(compiler), "-std=c99", "-Wall", "-Wextra", "-fsyntax-only", "-x", "c", "-"],
                    input=code.encode("utf-8"), timeout=10, shell=False, cwd=tmp, env=env,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
                )
            status = "passed" if result.returncode == 0 else "failed"
        except (OSError, subprocess.TimeoutExpired):
            status = "failed"
    return {"guardrail": gate, "syntax_check": status, "executed": False}
