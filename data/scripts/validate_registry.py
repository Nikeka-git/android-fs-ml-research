"""Decode and validate registry CSV records against the JSON Schema."""

import argparse
import csv
import json
from pathlib import Path
from tempfile import NamedTemporaryFile

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "exploit_registry.csv"
SCHEMA = json.loads((ROOT / "schema.json").read_text(encoding="utf-8"))
FIELDS = SCHEMA["required"]
KEV_FIELDS = ["in_kev", "kev_source", "kev_catalog_version", "kev_date_added", "kev_ransomware_use"]
RESEARCH_DEFAULTS = {
    "poc_research_path": None,
    "exploit_status": "UNKNOWN",
    "failure_reason": None,
    "target_device": "unknown",
    "kernel_version": "unknown",
    "fs_type": "unknown",
    "userfaultfd": "unknown",
    "selinux_enforcing": "unknown",
    "cache_type": "unknown",
}
LEGACY_FIELDS = [field for field in FIELDS if field not in RESEARCH_DEFAULTS]
VALIDATOR = Draft202012Validator(
    SCHEMA, format_checker=Draft202012Validator.FORMAT_CHECKER
)
POC_VALUES = {"": None, "true": True, "false": False}


def read_registry(path, *, raw=False, allow_legacy=False):
    records = {}
    with path.open(encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file, strict=True)
        legacy = allow_legacy and reader.fieldnames in (LEGACY_FIELDS, LEGACY_FIELDS + KEV_FIELDS)
        if not legacy and reader.fieldnames not in (FIELDS, FIELDS + KEV_FIELDS):
            raise ValueError(f"{path}: unexpected columns")
        for row in reader:
            try:
                if None in row or None in row.values():
                    raise ValueError("wrong number of columns")
                if legacy:
                    columns = FIELDS + KEV_FIELDS if "in_kev" in row else FIELDS
                    row = {
                        field: row[field] if field in row else (RESEARCH_DEFAULTS[field] or "")
                        for field in columns
                    }
                record = dict(row)
                record["cvss_score"] = float(row["cvss_score"]) if row["cvss_score"] else None
                for column in ("cvss_version", "cvss_source", "poc_url"):
                    record[column] = row[column] or None
                for column in RESEARCH_DEFAULTS:
                    if column != "exploit_status":
                        record[column] = row[column] or None
                if row["has_poc"] not in POC_VALUES:
                    raise ValueError("has_poc must be empty, true, or false")
                record["has_poc"] = POC_VALUES[row["has_poc"]]
                if "in_kev" in row:
                    if row["in_kev"] not in ("true", "false"):
                        raise ValueError("in_kev must be true or false")
                    record["in_kev"] = row["in_kev"] == "true"
                    for column in ("kev_date_added", "kev_ransomware_use"):
                        record[column] = row[column] or None
                record["cwe_ids"] = row["cwe_ids"].split("|") if row["cwe_ids"] else []
                if row["cvss_score"] and not 0 <= record["cvss_score"] <= 10:
                    raise ValueError("CVSS score must be between 0 and 10")
                error = next(VALIDATOR.iter_errors(record), None)
                if error:
                    raise ValueError(error.message)
                cve_id = record["cve_id"]
                if record["nvd_url"] != f"https://nvd.nist.gov/vuln/detail/{cve_id}":
                    raise ValueError("NVD URL does not match the CVE ID")
                if cve_id in records:
                    raise ValueError(f"duplicate CVE ID {cve_id}")
                records[cve_id] = row if raw else record
            except ValueError as error:
                raise ValueError(f"{path}:{reader.line_num}: {error}") from error
    return records


def replace_csv(path, original, fieldnames, rows):
    line_ending = "\r\n" if original.split(b"\n", 1)[0].endswith(b"\r") else "\n"
    temp_path = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", dir=path.parent, delete=False
        ) as temporary:
            temp_path = Path(temporary.name)
            writer = csv.DictWriter(temporary, fieldnames, lineterminator=line_ending)
            writer.writeheader()
            writer.writerows(rows)
        read_registry(temp_path)
        if path.read_bytes() != original:
            raise ValueError(f"{path} changed during the update. Please try again.")
        temp_path.replace(path)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, nargs="?", default=REGISTRY)
    parser.add_argument("--min-rows", type=int, default=10)
    args = parser.parse_args()
    Draft202012Validator.check_schema(SCHEMA)
    try:
        records = read_registry(args.path)
        if len(records) < args.min_rows:
            raise ValueError(f"expected at least {args.min_rows} rows, found {len(records)}")
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"{error}\n")
    print(f"{len(records)} records validated against schema.json")


if __name__ == "__main__":
    main()
