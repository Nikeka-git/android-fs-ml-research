"""Compare CVE IDs in the registry with an official CISA KEV catalog."""

import argparse
import csv
from datetime import date
import json
from pathlib import Path
import re
from urllib.request import Request, urlopen

from validate_registry import FIELDS, KEV_FIELDS, REGISTRY, ROOT, VALIDATOR, read_registry, replace_csv

FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse_catalog(payload):
    catalog = json.loads(payload)
    if not isinstance(catalog, dict):
        raise ValueError("Expected a KEV catalog JSON object")
    version = catalog["catalogVersion"]
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]{4}(?:\.[0-9]+)+", version):
        raise ValueError("Invalid KEV catalog version")
    released = catalog["dateReleased"]
    if not isinstance(released, str) or not VALIDATOR.format_checker.conforms(released, "date-time"):
        raise ValueError("Invalid KEV release timestamp")
    vulnerabilities = catalog["vulnerabilities"]
    count = catalog["count"]
    if (
        not isinstance(vulnerabilities, list)
        or type(count) is not int
        or count < 1
        or len(vulnerabilities) != count
    ):
        raise ValueError("KEV catalog count does not match its vulnerability list")
    entries = {}
    for entry in vulnerabilities:
        cve_id = entry["cveID"]
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id) or cve_id in entries:
            raise ValueError(f"Invalid or duplicate KEV identifier: {cve_id}")
        date.fromisoformat(entry["dateAdded"])
        if entry["knownRansomwareCampaignUse"] not in ("Known", "Unknown"):
            raise ValueError(f"{cve_id}: invalid ransomware indicator")
        entries[cve_id] = entry
    return version, released, entries


def save_snapshot(payload, saved_on, version):
    data_dir = ROOT / "data"
    data_dir.mkdir(exist_ok=True)
    path = data_dir / f"kev_{saved_on}.json"
    if path.exists() and path.read_bytes() != payload:
        path = data_dir / f"kev_{saved_on}_{version}.json"
    try:
        with path.open("xb") as file:
            file.write(payload)
    except FileExistsError:
        if path.read_bytes() != payload:
            raise ValueError(f"Different KEV snapshot already exists at {path}")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=REGISTRY)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--snapshot", type=Path, help="Replay a saved catalog without network access")
    source.add_argument("--snapshot-date", type=date.fromisoformat, help="Override the download date in the snapshot filename")
    args = parser.parse_args()
    try:
        original = args.registry.read_bytes()
        rows = read_registry(args.registry, raw=True, allow_legacy=True)
        if not rows:
            raise ValueError("The registry has no CVE records")
        snapshot = args.snapshot
        if snapshot is None:
            request = Request(FEED_URL, headers={"Accept": "application/json"})
            with urlopen(request, timeout=30) as response:
                payload = response.read()
        else:
            payload = snapshot.read_bytes()
        version, released, entries = parse_catalog(payload)
        if snapshot is None:
            snapshot = save_snapshot(payload, args.snapshot_date or date.today(), version)
        matches = rows.keys() & entries.keys()
        for cve_id, row in rows.items():
            entry = entries.get(cve_id, {})
            row.update(
                in_kev="true" if entry else "false",
                kev_source="CISA KEV",
                kev_catalog_version=version,
                kev_date_added=entry.get("dateAdded"),
                kev_ransomware_use=entry.get("knownRansomwareCampaignUse"),
            )
        replace_csv(args.registry, original, FIELDS + KEV_FIELDS, rows.values())
    except (OSError, TypeError, ValueError, KeyError, csv.Error) as error:
        parser.exit(1, f"KEV check failed: {error}\n")
    print(f"CISA KEV {version} ({released}), {len(entries)} catalog entries")
    print(f"Snapshot: {snapshot}")
    print(f"{len(matches)} of {len(rows)} CVEs in KEV: {', '.join(sorted(matches)) or 'none'}")


if __name__ == "__main__":
    main()
