"""Apply NVD verification dump and manual fixes to data/annotations/*.json cards.

- Reads nvd_verification_dump.json and data/annotations/*.json (plus optional patches/cve_fixes.json).
- Cards absent from both nvd_verification_dump.json and patches/cve_fixes.json
  are unchanged, except for enforcing quarantine when verified is False.
- Updates verified, asb_date, description, path_hints, cwe, cvss, severity, patch_ref.
- Preserves verified=False, status="unverified_placeholder", generation_eligible=False
  for closed-source vendor CVEs or NVD-rejected/missing entries.
- Counts skipped_unverified and warns if any of the 5 target classes has < 8 verified cards
  (MIN_SUPPORT = 8 per class, 40 total).
"""
import argparse
import json
import re
from collections import Counter
from pathlib import Path

TARGET_CLASSES = ("ext4", "F2FS", "EROFS", "vold", "other")
MIN_PER_CLASS = 8
MIN_TOTAL = MIN_PER_CLASS * len(TARGET_CLASSES)

CLOSED_SOURCE_MARKERS = (
    "closed-source",
    "sve-",
    "samsung mobile security",
    "no public patch",
    "vendor closed",
)
PUBLIC_PATCH_HOSTS = (
    "android.googlesource.com",
    "git.kernel.org",
    "github.com/torvalds/linux",
    "source.android.com/docs/security/bulletin",
)
PATH_RE = re.compile(r"^[\w./ -]{1,96}$")


def is_closed_source(card: dict, fix: dict | None) -> bool:
    """Detect closed-source vendor cards that must stay verified=False."""
    if fix and fix.get("closed_source_vendor") is True:
        return True
    blob = " ".join(
        str(card.get(k, ""))
        for k in ("notes", "patch_ref", "subcomponent")
    ).lower()
    return any(m in blob for m in CLOSED_SOURCE_MARKERS)


def select_patch_ref(nvd_rec: dict, current_ref: str) -> str:
    """Prefer a public AOSP/kernel.org/ASB reference, else keep NVD detail URL."""
    for url in nvd_rec.get("references") or []:
        if any(host in url for host in PUBLIC_PATCH_HOSTS):
            return url[:256]
    if current_ref and current_ref != "unknown":
        return current_ref[:256]
    return str(nvd_rec.get("source_url") or "unknown")[:256]


def sanitize_paths(paths: list[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in paths:
        if not isinstance(raw, str):
            continue
        p = re.sub(r"[^\w./ -]", " ", raw.replace("\\", "/")).strip()[:96].strip()
        if p and PATH_RE.fullmatch(p) and p not in cleaned:
            cleaned.append(p)
        if len(cleaned) == 6:
            break
    return cleaned


def enforce_quarantine(card: dict, reason_note: str = "") -> dict:
    """Enforce JSON Schema conditional rule for unverified cards."""
    card["verified"] = False
    card["status"] = "unverified_placeholder"
    card["generation_eligible"] = False
    if reason_note and reason_note not in card.get("notes", ""):
        prev = card.get("notes", "").strip()
        card["notes"] = (f"{prev} {reason_note}".strip())[:512]
    return card


def update_card(card: dict, nvd_by_id: dict, fixes_by_id: dict) -> dict:
    """Merge NVD dump and explicit fixes into a single CVE card."""
    cid = card["cve_id"]
    updated = dict(card)
    fix = fixes_by_id.get(cid)
    nvd = nvd_by_id.get(cid)

    if nvd is None and fix is None:
        return enforce_quarantine(updated) if updated.get("verified") is False else updated

    if is_closed_source(updated, fix):
        return enforce_quarantine(updated, "Closed-source vendor CVE without public diff.")

    if nvd is not None:
        if nvd.get("vuln_status"):
            note = f"NVD vuln_status={nvd['vuln_status']}"
            previous = updated.get("notes", "")
            if note not in previous:
                updated["notes"] = f"{note}. {previous}".strip()[:512]
        if nvd.get("verified") is not True or nvd.get("vuln_status") == "Rejected":
            reason = nvd.get("reason", "unverified_in_nvd")
            return enforce_quarantine(updated, f"NVD status: {reason}.")
        updated["verified"] = True
        if updated.get("status") == "unverified_placeholder":
            updated["status"] = "UNKNOWN"
        if nvd.get("description"):
            updated["description"] = str(nvd["description"])[:2048]
        if nvd.get("cwe") and nvd["cwe"] != "unknown":
            updated["cwe"] = nvd["cwe"]
        if nvd.get("cvss") is not None:
            updated["cvss"] = float(nvd["cvss"])
        if nvd.get("severity") and nvd["severity"] != "unknown":
            updated["severity"] = nvd["severity"]
        if updated.get("asb_date") in (None, "", "unknown") and nvd.get("nvd_published"):
            updated["asb_date"] = nvd["nvd_published"]
        updated["patch_ref"] = select_patch_ref(nvd, updated.get("patch_ref", "unknown"))

    if fix is not None:
        updates = fix.get("updates") or {}
        if updates.get("verified") is False:
            return enforce_quarantine(updated, fix.get("reason", "Quarantined by cve_fixes.json."))
        for field in ("asb_date", "kernel_branch", "cwe", "severity", "patch_ref"):
            if field in updates:
                updated[field] = updates[field]
        if "description" in updates:
            val = str(updates["description"])
            if "requires manual confirmation" in val.lower():
                return enforce_quarantine(updated, val)
            updated["description"] = val[:2048]
        if "path_hints" in updates:
            val = updates["path_hints"]
            if isinstance(val, str) and "requires manual confirmation" in val.lower():
                return enforce_quarantine(updated, val)
            if isinstance(val, list):
                updated["path_hints"] = sanitize_paths(val)

    if not updated.get("verified", False):
        return enforce_quarantine(updated)
    return updated


def validate_cards(cards: list[dict], schema_path: Path) -> list[str]:
    """Validate cards against schemas/cve_card.schema.json when jsonschema is available."""
    if not schema_path.is_file():
        return [f"Schema not found: {schema_path}"]
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return ["jsonschema package not installed; skipped schema validation."]
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    errors: list[str] = []
    for card in cards:
        for err in validator.iter_errors(card):
            errors.append(f"{card.get('cve_id', '?')}: {err.message}")
    return errors


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Apply NVD verification dump to modules/patchlens/data/annotations/*.json."
    )
    parser.add_argument(
        "--dump",
        type=Path,
        default=Path("nvd_verification_dump.json"),
        help="Path to nvd_verification_dump.json",
    )
    parser.add_argument(
        "--annotations-dir",
        type=Path,
        default=Path("data/annotations"),
        help="Directory with CVE card JSON files",
    )
    parser.add_argument(
        "--fixes",
        type=Path,
        default=Path("patches/cve_fixes.json"),
        help="Optional path to patches/cve_fixes.json",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=Path("schemas/cve_card.schema.json"),
        help="Path to cve_card.schema.json",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Compute stats and validate without modifying files on disk",
    )
    args = parser.parse_args()

    nvd_records = json.loads(args.dump.read_text(encoding="utf-8"))
    nvd_by_id = {r["cve_id"]: r for r in nvd_records if isinstance(r, dict) and "cve_id" in r}

    fixes_by_id: dict[str, dict] = {}
    if args.fixes and args.fixes.is_file():
        fixes_raw = json.loads(args.fixes.read_text(encoding="utf-8"))
        items = fixes_raw.get("fixes", fixes_raw) if isinstance(fixes_raw, dict) else fixes_raw
        fixes_by_id = {f["cve_id"]: f for f in items if isinstance(f, dict) and "cve_id" in f}

    json_files = sorted(args.annotations_dir.glob("*.json"))
    if not json_files:
        raise SystemExit(f"No JSON files found in {args.annotations_dir}")

    all_cards: list[dict] = []
    for jf in json_files:
        payload = json.loads(jf.read_text(encoding="utf-8-sig"))
        if isinstance(payload, list):
            updated_payload = [update_card(c, nvd_by_id, fixes_by_id) for c in payload]
            all_cards.extend(updated_payload)
        elif isinstance(payload, dict) and "cve_id" in payload:
            updated_payload = update_card(payload, nvd_by_id, fixes_by_id)
            all_cards.append(updated_payload)
        else:
            raise ValueError(f"Unsupported card file structure: {jf}")
        if not args.dry_run and updated_payload != payload:
            jf.write_text(
                json.dumps(updated_payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

    verified_cards = [c for c in all_cards if c.get("verified") is True]
    skipped_unverified = len(all_cards) - len(verified_cards)
    class_counts = Counter(c.get("fs_relevance", "unknown") for c in verified_cards)

    print(
        f"Processed {len(all_cards)} cards across {len(json_files)} file(s): "
        f"verified={len(verified_cards)}, skipped_unverified={skipped_unverified}"
    )
    print("Verified counts by class:")
    shortfall = False
    for cls in TARGET_CLASSES:
        cnt = class_counts.get(cls, 0)
        mark = "OK" if cnt >= MIN_PER_CLASS else f"WARNING: need {MIN_PER_CLASS - cnt} more"
        if cnt < MIN_PER_CLASS:
            shortfall = True
        print(f"  {cls:6s}: {cnt:2d} / {MIN_PER_CLASS} ({mark})")
    if shortfall or len(verified_cards) < MIN_TOTAL:
        print(
            f"WARNING: INSUFFICIENT_CLASS_SUPPORT "
            f"(MIN_SUPPORT = {MIN_PER_CLASS} x {len(TARGET_CLASSES)} = {MIN_TOTAL}). "
            f"Do not run final eval_real_ml.py until every class has >= {MIN_PER_CLASS} verified CVEs."
        )

    errors = validate_cards(all_cards, args.schema)
    if errors:
        print(f"Schema validation notes/errors ({len(errors)}):")
        for msg in errors[:20]:
            print("  -", msg)
    else:
        print("Schema validation: OK (0 errors).")


if __name__ == "__main__":
    main()
