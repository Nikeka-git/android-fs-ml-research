"""Refresh Android CVE metadata from the NVD API using a curated bulletin manifest."""

import argparse
import csv
from datetime import date
import json
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from validate_registry import FIELDS, REGISTRY, RESEARCH_DEFAULTS, SCHEMA, VALIDATOR, read_registry

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_MANIFEST = Path(__file__).with_name("bulletin_cves.csv")
METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
BATCH_SIZE = 100


def read_manifest(path):
    entries = {}
    with path.open(encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file, strict=True)
        if reader.fieldnames != ["cve_id", "bulletin_url"]:
            raise ValueError(f"{path}: expected cve_id and bulletin_url columns")
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"{path}:{reader.line_num}: wrong number of columns")
            for field in reader.fieldnames:
                pattern = SCHEMA["properties"][field]["pattern"]
                if not re.fullmatch(pattern, row[field]):
                    raise ValueError(f"{path}:{reader.line_num}: invalid {field}")
            if row["cve_id"] in entries:
                raise ValueError(f"{path}:{reader.line_num}: duplicate {row['cve_id']}")
            entries[row["cve_id"]] = row["bulletin_url"]
    if not entries:
        raise ValueError(f"{path}: no CVE entries")
    return entries


def fetch_batch(cve_ids, api_key):
    query = urlencode({"cveIds": ",".join(cve_ids)})
    request = Request(f"{API_URL}?{query}", headers={"Accept": "application/json"})
    if api_key:
        request.add_header("apiKey", api_key)
    for attempt in range(1, 4):
        try:
            with urlopen(request, timeout=30) as response:
                results = json.load(response)["vulnerabilities"]
            break
        except HTTPError as error:
            if error.code == 403:
                raise ValueError("NVD returned HTTP 403. Collection stopped.") from error
            if error.code != 429 or attempt == 3:
                raise
            # Allow at least a minute for the rate limit to clear before retrying.
            retry_after = error.headers.get("Retry-After", "")
            delay = max(60, int(retry_after)) if retry_after.isdecimal() else 60
            print(f"NVD returned HTTP 429, retrying in {delay}s", file=sys.stderr, flush=True)
            time.sleep(delay)
    cves = {item["cve"]["id"]: item["cve"] for item in results}
    if len(cves) != len(results) or cves.keys() - set(cve_ids):
        raise ValueError("NVD returned duplicate or unrequested CVE IDs")
    return cves


def build_record(cve, bulletin_url, date_added):
    description = next(
        (item["value"] for item in cve.get("descriptions", []) if item["lang"] == "en"),
        "",
    )
    score = version = source = None
    # Choose the newest CVSS version, then prefer NIST within that version.
    metrics = []
    for metric_type in METRICS:
        metrics = cve.get("metrics", {}).get(metric_type, [])
        if metrics:
            break
    if metrics:
        metric = min(
            metrics, key=lambda item: (
                item["source"] != "nvd@nist.gov", item.get("type") != "Primary", item["source"]
            )
        )
        score, version = metric["cvssData"]["baseScore"], metric["cvssData"]["version"]
        source = "NIST NVD" if metric["source"] == "nvd@nist.gov" else "NVD contributor"

    cwe_ids = sorted({
        item["value"]
        for weakness in cve.get("weaknesses", [])
        for item in weakness["description"]
        if re.fullmatch(r"CWE-[0-9]+", item["value"])
    })
    return {
        "cve_id": cve["id"],
        "description": " ".join(description.split()),
        "cvss_score": score,
        "cvss_version": version,
        "cvss_source": source,
        "cwe_ids": cwe_ids,
        "has_poc": None,
        "poc_url": None,
        "source": "NVD / Android Security Bulletin",
        "bulletin_url": bulletin_url,
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
        "date_added": date_added,
        **RESEARCH_DEFAULTS,
    }


def write_registry(path, records):
    # Replace the old registry only after the entire collection has been written and checked.
    temp_path = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", dir=path.parent, delete=False
        ) as temporary:
            temp_path = Path(temporary.name)
            writer = csv.DictWriter(temporary, FIELDS, lineterminator="\n")
            writer.writeheader()
            for record in records:
                row = {field: record[field] for field in FIELDS}
                row["cwe_ids"] = "|".join(record["cwe_ids"])
                if row["has_poc"] is not None:
                    row["has_poc"] = str(row["has_poc"]).lower()
                writer.writerow(row)
        read_registry(temp_path)
        temp_path.replace(path)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path, default=REGISTRY)
    parser.add_argument("--date-added", type=date.fromisoformat, default=date.today())
    parser.add_argument("--min-rows", type=int, default=10)
    args = parser.parse_args()
    api_key = os.environ.get("NVD_API_KEY")
    try:
        entries = read_manifest(args.manifest)
        existing = read_registry(args.output, allow_legacy=True) if args.output.exists() else {}
        records = []
        identifiers = sorted(entries)
        for start in range(0, len(identifiers), BATCH_SIZE):
            if start:
                # NVD allows five requests per rolling 30 seconds without an API key.
                time.sleep(6)
            batch = identifiers[start:start + BATCH_SIZE]
            cves = fetch_batch(batch, api_key)
            for cve_id in batch:
                cve = cves.get(cve_id)
                if not cve or cve.get("vulnStatus") == "Rejected":
                    print(f"{cve_id}: missing or rejected in NVD, skipped", file=sys.stderr)
                    continue
                previous = existing.get(cve_id, {})
                added = previous.get("date_added", args.date_added.isoformat())
                record = build_record(cve, entries[cve_id], added)
                if previous:
                    record.update({field: previous[field] for field in RESEARCH_DEFAULTS})
                if not record["description"]:
                    print(f"{cve_id}: English description missing, skipped", file=sys.stderr)
                    continue
                error = next(VALIDATOR.iter_errors(record), None)
                if error:
                    raise ValueError(f"{cve_id}: {error.message}")
                records.append(record)
        if len(records) < args.min_rows:
            raise ValueError(f"expected at least {args.min_rows} records, found {len(records)}")
        # Manually curated vendor records are outside the Android bulletin manifest.
        records.extend(
            record for cve_id, record in existing.items()
            if cve_id not in entries and record["source"] != "NVD / Android Security Bulletin"
        )
        write_registry(args.output, records)
    except (OSError, URLError, ValueError, KeyError, csv.Error) as error:
        parser.exit(1, f"Collection failed: {error}\n")
    print(f"{len(records)} records written to {args.output}")


if __name__ == "__main__":
    main()
