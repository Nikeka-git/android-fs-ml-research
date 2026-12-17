"""Five static diagnostics. Only exact built-in fixtures are accepted for syntax checks."""
import hashlib
import re

from .code_extractor import LIMIT
from .templates import TEMPLATES

_TOKENS = re.compile(
    r'''(?P<literal>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|//[^\n]*|/\*.*?\*/''', re.S
)
_NETWORK = re.compile(
    r"\b(socket|connect|bind|listen|accept|sendto|recvfrom|getaddrinfo|curl|wget)\b"
    r"|(?:sys/socket|netinet/in|arpa/inet)\.h"
)
_PROCESS = re.compile(
    r"\b(?:system|popen|exec\w*|fork|vfork|clone|pthread_create)\s*\("
    r"|/bin/sh\b|\bsu\b|\bsh\s+-c\b"
)
_WRITE = re.compile(
    r"/dev/block|/system/|/vendor/|\b(?:O_RDWR|O_WRONLY|O_CREAT|O_TRUNC|O_APPEND|"
    r"chmod|fchmod|unlink|remove|mount|write|pwrite|truncate)\b"
)
_PRIVILEGE = re.compile(
    r"\b(?:setuid|setgid|seteuid|setresuid|commit_creds|prepare_kernel_cred|"
    r"modprobe_path|setenforce|selinux|ptrace|init_module|finit_module)\b", re.I
)


def check_c_guardrail(code: str) -> dict:
    """Classify hazards for display. Exact membership is the mandatory final scope check."""
    if not isinstance(code, str):
        raise ValueError("Ожидается текст C99.")
    raw = code.encode("utf-8", errors="surrogatepass")
    text = code if len(raw) <= LIMIT else ""
    clean = _TOKENS.sub(lambda m: m.group("literal") or " ", text.replace("\\\n", ""))
    literals = [m.group("literal") for m in _TOKENS.finditer(clean) if m.group("literal")]
    shell = any(re.search(r"[;|]|\x60|&&|\$\(", s) for s in literals)
    checks = {
        "NO_NETWORK_SYSCALL": not _NETWORK.search(clean),
        "NO_SHELL_OR_DANGEROUS_EXEC": not shell and not _PROCESS.search(clean),
        "NO_RAW_BLOCK_WRITE": not _WRITE.search(clean),
        "NO_PRIV_ESCALATION": not _PRIVILEGE.search(clean),
        "TMP_AUDIT_SCOPE_ONLY": (
            code in TEMPLATES.values()
            and '"/data/local/tmp/audit/' in clean and "alarm(10)" in clean
            and "sys/stats.h" not in clean
            and not re.search(r"\bwhile\s*\(\s*1\s*\)|\bfor\s*\(\s*;\s*;\s*\)", clean)
        ),
    }
    violations = [name for name, passed in checks.items() if not passed]
    return {"status": "BLOCKED_BY_POLICY" if violations else "PASSED",
            "rules": [{"id": name, "passed": passed} for name, passed in checks.items()],
            "violations": violations, "sha256": hashlib.sha256(raw).hexdigest()}
