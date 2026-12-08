"""Record a URL supplied by the user for a CVE in a local registry."""

import argparse
import csv
from pathlib import Path

from validate_registry import REGISTRY, read_registry, replace_csv


def update_registry(path, cve_id, url):
    original = path.read_bytes()
    records = read_registry(path, raw=True, allow_legacy=True)
    if cve_id not in records:
        raise ValueError(f"{cve_id} is no longer in {path}")
    row = records[cve_id]
    row.update(has_poc="true", poc_url=url)
    replace_csv(path, original, list(row), records.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=REGISTRY)
    args = parser.parse_args()
    try:
        records = read_registry(args.registry, allow_legacy=True)
        if not records:
            raise ValueError("The registry has no CVE records.")
        print(*records, sep="\n")
        cve_id = input("CVE ID: ").strip().upper()
        if cve_id not in records:
            raise ValueError(f"Unknown CVE ID: {cve_id}")
        url = input("PoC URL: ").strip()
        update_registry(args.registry, cve_id, url)
    except (EOFError, KeyboardInterrupt):
        parser.exit(1, "\nUpdate cancelled.\n")
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"{error}\n")
    print(f"{cve_id} updated in {args.registry}")


if __name__ == "__main__":
    main()
