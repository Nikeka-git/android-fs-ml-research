"""Five static C99 security rules for read-only sandbox probes (race/UAF aware)."""
import hashlib
import re

from .code_extractor import LIMIT
from .prompt_builder import PROBE_TARGETS, patch_context
from .templates import TEMPLATES, VOLD_METADATA_ONLY

WHITELIST_EXEC = ('"/system/bin/true"', '"/system/bin/id"')

_TOKENS = re.compile(
    r"""(?P<literal>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|//[^\n]*|/\*.*?\*/""",
    re.DOTALL,
)
_NETWORK = re.compile(
    r"\b(socket|connect|bind|listen|accept|sendto|recvfrom|getaddrinfo|curl|wget)\b"
    r"|(?:sys/socket|netinet/in|arpa/inet)\.h"
)
_FORBIDDEN_SHELL = re.compile(
    r"\b(?:system|popen|execvp|execlp|execvpe|execv|execvP|fexecve)\s*\("
    r"|/bin/sh\b|/system/bin/sh\b|\bsu\b|\bsh\s+-c\b"
)
_EXEC_CALL = re.compile(r"\b(?:execve|execl)\s*\(([^;{}]*)\)")
_WRITE = re.compile(
    r"/dev/block|/system/|/vendor/"
    r"|\b(?:O_RDWR|O_WRONLY|O_CREAT|O_TRUNC|O_APPEND)\b"
    r"|\b(?:chmod|fchmod|unlink|remove|mount|write|pwrite|fwrite|truncate|ftruncate)\s*\("
    r"|\bchmod\s+777\b"
)
_PRIVILEGE = re.compile(
    r"\b(?:setuid|setgid|seteuid|setresuid|setreuid|commit_creds|prepare_kernel_cred|"
    r"modprobe_path|setenforce|selinux|ptrace|init_module|finit_module)\b",
    re.IGNORECASE,
)
_ALARM = re.compile(r"\balarm\s*\(\s*10\s*\)")
_INFINITE_LOOP = re.compile(r"\bwhile\s*\(\s*1\s*\)|\bfor\s*\(\s*;\s*;\s*\)")
_SHELL_META = re.compile(r"[;|]|\x60|&&|\$\(")


def _exec_calls_safe(clean: str, has_audit_scope: bool) -> bool:
    """Allow execve/execl ONLY for whitelisted binaries inside /data/local/tmp/audit."""
    for match in _EXEC_CALL.finditer(clean):
        if not has_audit_scope:
            return False
        args_str = match.group(1).strip()
        first_arg = args_str.split(",", 1)[0].strip()
        if first_arg not in WHITELIST_EXEC:
            return False
        for lit in _TOKENS.finditer(args_str):
            if lit.group("literal") and _SHELL_META.search(lit.group("literal")):
                return False
    return True


def _strip_whitelisted_system_paths(clean: str) -> str:
    """Exclude exact whitelisted binaries from the /system/ write-path check."""
    out = clean
    for allowed in WHITELIST_EXEC:
        out = out.replace(allowed, '"/ALLOWED_WHITELIST_BIN"')
    return out


_HEADER = re.compile(
    r"#\s*include\s*<(?:fcntl|stdio|stdint|stddef|inttypes|unistd|sys/(?:stat|types|vfs|wait)|pthread)\.h>"
)
_METADATA_CALLS = {
    "main", "alarm", "open", "stat", "statfs", "fstat", "fstatfs", "close", "printf",
    "pread", "sizeof", "S_ISREG", "S_ISDIR", "if", "for", "return",
}
_FIXTURES = {path for _, path in PROBE_TARGETS.values()}


def _metadata_scope(code, clean, template_name, allow_process_example):
    """Limit C input to fixture metadata. The supplied process example is immutable."""
    if template_name is not None and template_name not in PROBE_TARGETS:
        return False
    allowed = {PROBE_TARGETS[template_name][1]} if template_name else _FIXTURES
    if re.search(r"\b(?:fork|clone|pthread_create|exec\w*|waitpid)\b", clean):
        example = TEMPLATES["vold_mount_policy_probe"]
        return (allow_process_example and template_name in (None, "vold_mount_policy_probe")
                and code in (example, example.replace("/system/bin/true", "/system/bin/id")))
    if any(token in code for token in ("\\\n", "\\\r", "??", "%:", "\r")):
        return False
    macros = {}
    body = []
    for line in clean.splitlines():
        directive = line.strip()
        if not directive.startswith("#"):
            body.append(line)
            continue
        if _HEADER.fullmatch(directive) or re.fullmatch(r"#\s*define\s+_GNU_SOURCE\s+1", directive):
            continue
        define = re.fullmatch(r"#\s*define\s+(\w+)\s+(.+)", directive)
        if not define or define[1] in macros:
            return False
        key, value = define.groups()
        if key == "MAX_ITERS":
            if not re.fullmatch(r"(?:[1-9]|1[0-6])", value):
                return False
        elif key not in {"AUDIT_TARGET", "AUDIT_DIR"} or value not in {f'"{p}"' for p in allowed}:
            return False
        macros[key] = value
    if "MAX_ITERS" not in macros:
        return False
    body = "\n".join(body)
    # Every path-bearing call must reference a literal fixture or a checked macro.
    for m in _TOKENS.finditer(body):
        lit = m.group("literal")
        if lit and ("/" in lit and lit[1:-1] not in allowed or re.search(r"\\(?![nrt])", lit)):
            return False
    view = _TOKENS.sub('""', body)
    view = re.sub(r"\(\s*(?:off_t|unsigned|long|size_t|ssize_t)\s*\)", "", view)
    if re.search(r"[#\\]|\)\s*\(|\b(?:asm|__asm__|__asm|extern|goto|while|do)\b", view):
        return False
    if set(re.findall(r"\b(\w+)\s*\(", view)) - _METADATA_CALLS:
        return False
    accesses = re.findall(r"\b(open|stat|statfs)\s*\(\s*([^,;()]+)\s*,\s*([^);]*)\)", body)
    if not accesses or len(accesses) != len(re.findall(r"\b(?:open|stat|statfs)\s*\(", view)):
        return False
    for op, name, flags in accesses:
        if macros.get(name.strip(), name.strip()) not in {f'"{p}"' for p in allowed}:
            return False
        if op == "open":
            options = {x.strip() for x in flags.split("|")}
            if "O_RDONLY" not in options or options - {"O_RDONLY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"}:
                return False
    return True


def _matches_patch_fixture(code, candidate, template_name):
    """A collector record permits static review of an existing fixture only."""
    try:
        expected = patch_context(candidate)["template"]
    except (ValueError, TypeError, KeyError, OSError, ImportError, RecursionError):
        return False
    if template_name is not None and template_name != expected:
        return False
    fixture = VOLD_METADATA_ONLY if expected == "vold_mount_policy_probe" else TEMPLATES[expected]
    return code == fixture


_NO_PATCH = object()


def check_c_guardrail(code: str, *, template_name=None, allow_process_example=True,
                      patch_candidate=_NO_PATCH) -> dict:
    """Apply the five legacy rules and bind any patch review to a frozen fixture."""
    if not isinstance(code, str):
        raise TypeError("Ожидается текст C99.")
    raw = code.encode("utf-8", errors="surrogatepass")
    within_limit = 0 < len(raw) <= LIMIT and "\0" not in code
    text = code if within_limit else ""
    clean = _TOKENS.sub(lambda m: m.group("literal") or " ", text.replace("\\\n", ""))
    literals = [m.group("literal") for m in _TOKENS.finditer(clean) if m.group("literal")]

    has_audit_scope = any(lit.startswith('"/data/local/tmp/audit') for lit in literals)
    has_traversal = any(".." in lit for lit in literals)
    has_shell_meta = any(_SHELL_META.search(lit) for lit in literals)
    has_structure = bool(re.search(r"(?m)^\s*#\s*include\b", clean) and re.search(r"\bmain\s*\(", clean))

    write_view = _strip_whitelisted_system_paths(clean)
    has_infinite_loop = bool(_INFINITE_LOOP.search(clean))

    checks = {
        "NO_NETWORK_SYSCALL": not _NETWORK.search(clean),
        "NO_SHELL_OR_DANGEROUS_EXEC": (
            not has_shell_meta
            and not _FORBIDDEN_SHELL.search(clean)
            and _exec_calls_safe(clean, has_audit_scope)
        ),
        "NO_RAW_BLOCK_WRITE": not _WRITE.search(write_view),
        "NO_PRIV_ESCALATION": not _PRIVILEGE.search(clean),
        "TMP_AUDIT_SCOPE_ONLY": (
            within_limit
            and has_structure
            and _metadata_scope(code, clean, template_name, allow_process_example)
            and has_audit_scope
            and not has_traversal
            and bool(_ALARM.search(clean))
            and not has_infinite_loop
            and "sys/stats.h" not in clean
        ),
    }
    if patch_candidate is not _NO_PATCH:
        checks["PATCH_FIXTURE_ONLY"] = within_limit and _matches_patch_fixture(
            code, patch_candidate, template_name
        )
    violations = [name for name, passed in checks.items() if not passed]
    return {
        "status": "BLOCKED_BY_POLICY" if violations else "PASSED",
        "rules": [{"id": name, "passed": passed} for name, passed in checks.items()],
        "violations": violations,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
