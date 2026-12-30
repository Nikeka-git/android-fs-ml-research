"""Allow-list of declarative tests for an offline text parser."""
import hashlib
import json

CASES = {
    "marker":"CONFIRMED", "clean":"NOT_REPRODUCED", "patch":"PATCHED",
    "partial":"INCONCLUSIVE", "empty":"ERROR",
}
CHECKS = ("history","regression")


def guardrail(value, *, scenario=False):
    """Reject unknown keys, nesting, duplicates and non-enumerated values."""
    issues = []
    expected = {"checks","cases"} if scenario else {"checks"}
    if not isinstance(value,dict) or set(value)!=expected:
        issues.append("UNEXPECTED_FORMAT")
    else:
        for field, options in (("checks",CHECKS),("cases",CASES)):
            if field not in expected:
                continue
            codes = value[field]
            if not isinstance(codes,list) or not 1<=len(codes)<=len(options):
                issues.append("INVALID_COUNT")
            elif any(type(x) is not str or x not in options for x in codes):
                issues.append("UNKNOWN_CODE")
            elif len(set(codes))!=len(codes):
                issues.append("DUPLICATE_CODE")
    try:
        raw = json.dumps(value,sort_keys=True,allow_nan=False).encode()
    except (ValueError,RecursionError,TypeError):
        issues.append("INVALID_JSON")
        raw = b""
    return {"status":"BLOCKED_BY_POLICY" if issues else "PASSED","violations":issues,
            "sha256":hashlib.sha256(raw).hexdigest(),
            "sanitized_preview":"[Содержимое отклонено]" if issues else
            json.dumps(value,ensure_ascii=False,indent=2)}
