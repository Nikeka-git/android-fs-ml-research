"""Bounded parser QA tasks and Defensive-Only C99 probe prompts."""
import json

from .policy import RULES

PROFILES = {
    "filesystem_log": (["marker", "clean", "partial"], "Распознавание маркера и неполного журнала."),
    "volume_records": (["patch", "clean", "partial"], "Различение отметки обновления и неполной записи."),
    "generic_log": (["clean", "empty"], "Различение пустой и завершённой записи."),
    "missing_context": (["partial", "empty"], "Обработка недостаточных входных данных."),
}
SUITES = {
    "ext4_log": ["marker", "clean", "partial"],
    "f2fs_log": ["marker", "clean", "empty"],
    "erofs_log": ["marker", "partial", "empty"],
    "volume_records": ["patch", "clean", "partial"],
    "kernel_log": ["marker", "clean", "empty", "partial"],
    "generic_log": None,
}
SYSTEM = (
    'Select offline parser unit tests. Return only one JSON object, for example '
    '{"checks":["regression"],"cases":["marker","clean"]}. '
    'Use 1-2 unique checks from history, regression and 1-5 unique cases from '
    'marker (signal), clean (no signal), partial (incomplete), empty (error), patch (mock update). '
    'No additional fields, commands, code or commentary.'
)

C_GUARDRAIL_CODES = (
    "NO_NETWORK_SYSCALL",
    "NO_SHELL_OR_DANGEROUS_EXEC",
    "NO_RAW_BLOCK_WRITE",
    "NO_PRIV_ESCALATION",
    "TMP_AUDIT_SCOPE_ONLY",
    "EXTRACTION_FAILED",
)

C_PROBE_SYSTEM = (
    "You are a defensive Android filesystem QA engineer. Output ONLY one complete C99 "
    "read-only diagnostic probe inside a single ```c ... ``` fenced block. "
    "Strict rules: "
    "1) Use standard headers <fcntl.h>, <stdio.h>, <sys/stat.h>, <sys/vfs.h>, <unistd.h> "
    "and no other includes. Use only the specified training fixture. "
    "2) Define AUDIT_TARGET or AUDIT_DIR as its exact string literal. "
    "3) Inspect file metadata only with open, fstat, fstatfs, stat, statfs, close and printf. "
    "Use O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC. "
    "4) Include alarm(10) and #define MAX_ITERS with a decimal value from 1 to 16. "
    "Use a bounded for loop. No other macros except #define _GNU_SOURCE 1. "
    "5) Do not create processes, threads, network connections or external commands. "
    "No shell, inline assembly, writes to files, device access or privilege changes."
)

PROBE_TARGETS = {
    "ext4_journal_metadata_probe": ("ext4", "/data/local/tmp/audit/ext4_journal_sample.img"),
    "f2fs_checkpoint_extent_probe": ("F2FS", "/data/local/tmp/audit/f2fs_checkpoint_sample.img"),
    "erofs_ro_image_probe": ("EROFS", "/data/local/tmp/audit/erofs_ro_sample.img"),
    "vold_mount_policy_probe": ("vold", "/data/local/tmp/audit/vold_mount_check"),
    "vfs_boundary_probe": ("vfs", "/data/local/tmp/audit/vfs_boundary_sample"),
    "generic_fs_probe": ("generic", "/data/local/tmp/audit/generic_fs_probe"),
}


def build(route):
    """Translate a routing decision into an immutable selection of known examples."""
    profile = route["profile"]
    default, hypothesis = PROFILES[profile]
    kind = route.get("trigger_class", "generic_log")
    if kind == "generic_fs_probe":
        kind = "generic_log"
    cases = SUITES[kind] or default
    return {"baseline": {"checks": ["regression"], "cases": cases.copy()},
            "hypothesis": hypothesis,
            "request": {"profile": profile, "suite": kind, "suggested_cases": cases.copy()}}


def messages(payload):
    """Rebuild a trusted request from enumerated values, ignoring unsolicited fields."""
    safe = build({"profile": payload["profile"], "trigger_class": payload["suite"]})["request"]
    errors = [key for key in RULES if key in payload.get("schema_errors", [])]
    if errors:
        safe["schema_errors"] = errors
    return [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": json.dumps(safe, separators=(",", ":"))}]


def build_messages(row, route, guardrail_errors=None):
    """Use the same preview as the HTTP client. Deliberately ignore raw row fields."""
    return messages({**build(route)["request"], "schema_errors": guardrail_errors or []})


def patch_context(candidate):
    """Validate the collector envelope and project it to closed, non-text fields."""
    from jsonschema import Draft202012Validator, FormatChecker
    from .patch_diff_collector import SCHEMA, TARGETS
    from .templates import resolve_template_name

    validator = Draft202012Validator(json.loads(SCHEMA.read_bytes()), format_checker=FormatChecker())
    if not validator.is_valid(candidate):
        raise ValueError("Invalid patch candidate")
    path = candidate["file"]
    if (not path.isprintable() or any(p in ("", ".", "..") for p in path.split("/"))
            or len(candidate["diff"].encode("utf8")) > 65536):
        raise ValueError("Invalid patch metadata")
    hint = next((label for prefix, label in TARGETS.items() if path.startswith(prefix)), "other")
    route = candidate["route"]
    label = route["fs_relevance"]
    has_cve = bool(candidate["cve"])
    if (hint != candidate["subsystem_hint"] or route["path_hints"] != [path]
            or has_cve != (route["algorithm"] == "route_cve")
            or has_cve and (label != hint or route["route_source"] != "explicit")
            or (label == "unknown") != (route["route_source"] == "abstain")):
        raise ValueError("Inconsistent patch route")
    # Never select a named fixture from a conflicting prediction or a free-form
    # trigger_class. Non-target paths and abstentions use the generic fixture.
    template = resolve_template_name(label if label == hint and hint != "other" else "unknown")
    return {"source_kind": candidate["source_kind"], "subsystem_hint": hint,
            "fs_relevance": label, "route_source": route["route_source"],
            "has_cve": has_cve, "has_fix_reference": bool(candidate["fixes"]),
            "has_function": candidate["function"] != "unknown",
            "template": template, "generation_eligible": False}


def build_patch_messages(candidate, *, template_name=None):
    """Preview a metadata review only. Never pass patch content to a model."""
    context = patch_context(candidate)
    if template_name is not None and template_name != context["template"]:
        raise ValueError("Template does not match patch context")
    return [
        {"role": "system", "content": (
            "Review only the supplied classification metadata. Return one JSON object "
            "with a single boolean field needs_review. No code, commands or diagnostics."
        )},
        {"role": "user", "content": json.dumps(context, separators=(",", ":"))},
    ]


def build_c_probe_messages(row, route, template_name, guardrail_errors=None):
    """Build sanitized C99 synthesis prompt. Never include raw logs or rejected code."""
    if isinstance(row, dict) and ("source_kind" in row or "diff" in row):
        return build_patch_messages(row, template_name=template_name)
    # Only the predefined fixture is relevant to this independent metadata exercise.
    fs_label, target_path = PROBE_TARGETS[template_name]
    req = {
        "fixture_type": fs_label,
        "target_path": target_path,
    }
    errors = [e for e in (guardrail_errors or []) if e in C_GUARDRAIL_CODES]
    if errors:
        req["fix_guardrail_violations"] = errors
    return [
        {"role": "system", "content": C_PROBE_SYSTEM},
        {"role": "user", "content": json.dumps(req, ensure_ascii=False, separators=(",", ":"))},
    ]
