"""Batch NVD API 2.0 verification for PatchLens CVE cards (run online outside Air-Gap).

Reads CVE IDs from a text file (one CVE per line) or JSON file (list of cards / dict /
unverified_39_cves.json with train_ids+test_ids) and writes nvd_verification_dump.json.
API key is read strictly from os.getenv("NVD_API_KEY") and never stored in code.
"""
import argparse
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
NVD_DETAIL_BASE = "https://nvd.nist.gov/vuln/detail/"
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,12}$")

SEVERITY_MAP = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Moderate",
    "MODERATE": "Moderate",
    "LOW": "Low",
}


def load_cve_ids(path: Path) -> list[str]:
    """Load unique valid CVE IDs from .txt or .json input."""
    raw = path.read_text(encoding="utf-8-sig").strip()
    cves: list[str] = []
    if path.suffix.lower() == ".json":
        data = json.loads(raw)
        if isinstance(data, list):
            for item in data:
                cid = item.get("cve_id") if isinstance(item, dict) else str(item)
                if isinstance(cid, str) and CVE_RE.fullmatch(cid.strip()):
                    cves.append(cid.strip())
        elif isinstance(data, dict):
            if "train_ids" in data or "test_ids" in data:
                for key in ("train_ids", "test_ids"):
                    for cid in data.get(key, []):
                        if isinstance(cid, str) and CVE_RE.fullmatch(cid.strip()):
                            cves.append(cid.strip())
            else:
                for cid in data.keys():
                    if isinstance(cid, str) and CVE_RE.fullmatch(cid.strip()):
                        cves.append(cid.strip())
        else:
            raise ValueError("Unsupported JSON input format for CVE list.")
    else:
        for line in raw.splitlines():
            token = line.strip().split()[0] if line.strip() else ""
            if CVE_RE.fullmatch(token):
                cves.append(token)
    seen: set[str] = set()
    unique: list[str] = []
    for cid in cves:
        if cid not in seen:
            seen.add(cid)
            unique.append(cid)
    return unique


def extract_cvss(metrics: dict) -> tuple[float | None, str, str]:
    """Extract (baseScore, normalized_severity, cvss_version) with V3.1 -> V3.0 -> V2 fallback."""
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData") or {}
            score = data.get("baseScore")
            sev_raw = str(data.get("baseSeverity") or "").upper()
            return score, SEVERITY_MAP.get(sev_raw, "unknown"), version
    v2_entries = metrics.get("cvssMetricV2") or []
    if v2_entries:
        entry = v2_entries[0]
        data = entry.get("cvssData") or {}
        score = data.get("baseScore")
        sev_raw = str(entry.get("baseSeverity") or data.get("baseSeverity") or "").upper()
        return score, SEVERITY_MAP.get(sev_raw, "unknown"), "2.0"
    return None, "unknown", "none"


def parse_nvd_payload(cid: str, payload: dict) -> dict:
    """Normalize a single NVD API 2.0 response payload into a verification record."""
    source_url = NVD_DETAIL_BASE + cid
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return {
            "cve_id": cid,
            "verified": False,
            "status": "unverified_placeholder",
            "generation_eligible": False,
            "reason": "not_found_in_nvd",
            "vuln_status": None,
            "notes": "NVD status unavailable (not found).",
            "nvd_last_modified": None,
            "source_url": source_url,
        }

    vuln = vulns[0]
    cve = vuln.get("cve") or {}
    vuln_status = cve.get("vulnStatus") or vuln.get("vulnStatus") or "Received"
    last_modified = cve.get("lastModified") or ""

    if vuln_status == "Rejected":
        return {
            "cve_id": cid,
            "verified": False,
            "status": "unverified_placeholder",
            "generation_eligible": False,
            "reason": "nvd_rejected",
            "vuln_status": vuln_status,
            "notes": f"NVD vuln_status={vuln_status}.",
            "nvd_last_modified": last_modified,
            "source_url": source_url,
        }

    descriptions = cve.get("descriptions") or []
    en_desc = next(
        (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
        "",
    ).strip()

    weaknesses = [
        d.get("value", "")
        for w in (cve.get("weaknesses") or [])
        for d in (w.get("description") or [])
        if str(d.get("value", "")).startswith("CWE-")
    ]
    cwe = weaknesses[0] if weaknesses else "unknown"

    cvss_score, severity, cvss_version = extract_cvss(cve.get("metrics") or {})
    published = str(cve.get("published") or "")[:10] or "unknown"
    references = [
        r["url"]
        for r in (cve.get("references") or [])
        if isinstance(r, dict) and isinstance(r.get("url"), str)
    ][:15]

    return {
        "cve_id": cid,
        "verified": True,
        "status": "UNKNOWN",
        "vuln_status": vuln_status,
        "notes": f"NVD vuln_status={vuln_status}.",
        "nvd_published": published,
        "nvd_last_modified": last_modified,
        "source_url": source_url,
        "description": en_desc[:2048],
        "cwe": cwe,
        "cvss": cvss_score,
        "cvss_version": cvss_version,
        "severity": severity,
        "references": references,
    }


def fetch_nvd(cid: str, api_key: str) -> dict:
    """Perform one GET request to NVD API 2.0 and parse the response."""
    headers = {"User-Agent": "PatchLens-Defensive-Verifier/1.0"}
    if api_key:
        headers["apiKey"] = api_key
    req = urllib.request.Request(API_BASE + cid, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        return parse_nvd_payload(cid, payload)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return {
            "cve_id": cid,
            "verified": False,
            "status": "unverified_placeholder",
            "generation_eligible": False,
            "reason": f"fetch_error: {type(exc).__name__}",
            "vuln_status": None,
            "notes": "NVD status unavailable (fetch error).",
            "nvd_last_modified": None,
            "source_url": NVD_DETAIL_BASE + cid,
        }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Batch verify PatchLens CVE list against NVD API 2.0."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("patches/unverified_cves.txt"),
        help="Input .txt (one CVE per line) or .json file",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("nvd_verification_dump.json"),
        help="Output JSON dump path (default: nvd_verification_dump.json)",
    )
    args = parser.parse_args()

    api_key = (os.getenv("NVD_API_KEY") or "").strip()
    delay = 0.7 if api_key else 6.5

    cve_ids = load_cve_ids(args.input)
    if not cve_ids:
        raise SystemExit(f"No valid CVE IDs found in {args.input}")

    print(
        f"Verifying {len(cve_ids)} CVEs via NVD API 2.0 "
        f"(rate limit delay={delay}s, api_key={'set' if api_key else 'not set'})"
    )
    results = []
    for idx, cid in enumerate(cve_ids, 1):
        rec = fetch_nvd(cid, api_key)
        results.append(rec)
        tag = rec.get("nvd_published") if rec.get("verified") else rec.get("reason")
        print(f"[{idx}/{len(cve_ids)}] {cid}: verified={rec['verified']} ({tag})")
        if idx < len(cve_ids):
            time.sleep(delay)

    args.output.write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    verified_cnt = sum(1 for r in results if r.get("verified"))
    print(
        f"Done. Saved {len(results)} records to {args.output} "
        f"(verified={verified_cnt}, unverified={len(results) - verified_cnt})"
    )


if __name__ == "__main__":
    main()
