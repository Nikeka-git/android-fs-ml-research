"""Read actual Git blobs, including forced additions. Never print matched payloads."""
import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

MODULE = "modules/patchlens"
AUX = {".github/workflows/patchlens.yml", ".github/PULL_REQUEST_TEMPLATE/patchlens.md",
       ".github/ISSUE_TEMPLATE/patchlens.md", "modules/catalog.json", "modules/README.md",
       "README.md"}
ROOT = Path(__file__).resolve().parents[3]
MAX_BYTES = 512 * 1024
RULES = {
    "local path": r"(?i)(?:[a-z]:[\\/](?:users|documents and settings|windows|temp)[\\/]|(?<![\w./-])/(?:home|Users)/[^/\s]+/|\\\\[^\\\s]+\\Users\\)",
    "private key": r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    "credential": r"(?i)(?:github_pat_[\w]{22,}|gh[opusr]_[A-Za-z0-9]{25,}|AKIA[0-9A-Z]{16}|sk-[a-z0-9_-]{20,}|Bearer\s+[a-z0-9._+/=-]{14,})",
    "embedded password": r"(?i)(?:https?://[^/\s:@]+:[^/\s@]+@|(?:token|password|api[_-]?key|secret)\s*['\"]?\s*[:=]\s*['\"]?[a-z0-9+/_=-]{10,})",
    "email": r"(?i)\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b",
    "device identifier": r"(?i)\b(?:imei|imsi|serialno|android_id)\b\s*[:=]\s*[a-z0-9-]{6,}",
}
DENY_DIRS = {".git", ".venv", "venv", "runtime", "logs", "results", "artifacts",
             "__pycache__", ".pytest_cache", "wheels", "win-wheels", "private",
             "secrets", ".ssh", "checkpoints", "build", "dist", ".idea", ".vscode",
             "tmp", "output", "outputs", "wheelhouse"}
DATA = {"README.md", "demo.json", "bundle.demo.json", "context.demo.json",
        "fs-map.demo.json", "annotations.example.json", "asb-fields.json", "training.json"}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def allowed(path):
    """Small textual sources only. New data paths need an explicit policy review."""
    if path in AUX:
        return True
    if path.startswith("docs/patchlens/"):
        return path.endswith(".md") and len(PurePosixPath(path).parts) == 3
    if not path.startswith(MODULE + "/"):
        return False
    p = PurePosixPath(path[len(MODULE)+1:])
    low = p.as_posix().lower()
    if p.parts[0] in {"models", "reports", "screenshots"}:
        return len(p.parts) == 2 and p.name == "README.md"
    if p.parts[0] == "data":
        if p.as_posix() == "data/annotations_v6/real_ml_06_cards.json":
            return True
        if len(p.parts) == 2:
            return p.name in DATA
        if len(p.parts) != 3 or p.parts[1] != "annotations" or p.suffix != ".json":
            return False
    if p.as_posix() in {"patches/cve_fixes.json", "patches/unverified_cves.txt"}:
        return True
    if set(low.split("/")) & DENY_DIRS:
        return False
    if p.name == ".gitignore" and len(p.parts) == 1:
        return True
    if re.search(r"(?i)(?:^|/)(?:\.|credentials|secrets?|local[._-]|token|id_rsa|id_ed25519|adbkey|dmesg|logcat|bugreport|tombstone|audit_trail\.json|verification_results|asb\.json|.*\.real\.json)", low):
        return False
    if p.suffix == ".json":
        if p.parts[:2] == ("data", "annotations"):
            return p.name.lower() != "nvd_verification_dump.json"
        return low == "module.json" or (p.parts[0] == "schemas" and low.endswith(".schema.json"))
    return p.suffix in {".py", ".md", ".html", ".toml"} or low in {
        "requirements.txt", "requirements-ci.txt"}


def inspect(path, mode, oid):
    if not allowed(path) or mode not in ("100644", "100755"):
        return ["forbidden path/type"]
    if int(git("cat-file", "-s", oid)) > MAX_BYTES:
        return ["file exceeds 512 KiB"]
    raw = git("cat-file", "blob", oid)
    if b"\x00" in raw or raw.startswith(b"version https://git-lfs.github.com/spec/"):
        return ["binary or LFS pointer"]
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return ["not UTF-8"]
    return [name for name, pattern in RULES.items() if re.search(pattern, content)]


def entries(revision):
    args = ["ls-tree", "-r", "-z", revision] if revision else ["ls-files", "--stage", "-z"]
    for raw in git(*args, "--", MODULE, "docs/patchlens", *sorted(AUX)).split(b"\x00"):
        if not raw:
            continue
        meta, name = raw.split(b"\t", 1)
        fields = meta.decode("ascii").split()
        name = name.decode("utf-8")
        yield name, fields[0], fields[2 if revision else 1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", help="Also scan every unpublished commit in BASE..HEAD")
    parser.add_argument("--first-import", action="store_true",
                        help="Fail if an unrelated file is also staged")
    options = parser.parse_args()
    if options.first_import:
        paths = git("diff", "--cached", "--name-only", "-z", "--no-renames")
        if any(not allowed(p.decode()) for p in paths.split(b"\x00") if p):
            sys.exit("Unexpected staged paths. Review git diff --cached --name-status.")
    revisions = [None]
    if options.base:
        base = git("rev-parse", "--verify", options.base+"^{commit}").decode().strip()
        revisions.extend(git("rev-list", base+"..HEAD").decode().splitlines())
    errors = 0
    seen = set()
    for rev in revisions:
        for path, mode, oid in entries(rev):
            if (path, mode, oid) in seen:
                continue
            seen.add((path, mode, oid))
            issues = inspect(path, mode, oid)
            if issues:
                print(f"{(rev or 'index')[:12]} {ascii(path)}: {', '.join(issues)}")
                errors += 1
    required = {MODULE + "/schemas/" + name + ".schema.json"
                for name in ("trigger_result", "audit_trail", "verification_result", "research_metrics")}
    current = {path for path, _, _ in entries(None)}
    if not required.issubset(current):
        sys.exit("One or more required JSON schemas are absent from Git.")
    if not seen or errors:
        sys.exit(f"Rejected. Findings: {errors}")
    if os.getenv("GITHUB_EVENT_NAME") == "pull_request":
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
        body = event["pull_request"].get("body") or ""
        if not re.search(r"(?im)^\s*(?:refs|closes|fixes|resolves)\s+#[1-9]\d*\b", body):
            sys.exit("Add a line such as Refs #123 with an actual issue number.")
    print(f"Scanned {len(seen)} unique path/blob pairs. Manual review is still required.")


if __name__ == "__main__":
    main()
