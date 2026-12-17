"""Bounded parser QA tasks. No user text, identifiers or logs enter the prompt."""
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


def build(route):
    """Translate a routing decision into an immutable selection of known examples."""
    profile = route["profile"]
    default, hypothesis = PROFILES[profile]
    kind = route.get("trigger_class", "generic_log")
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
