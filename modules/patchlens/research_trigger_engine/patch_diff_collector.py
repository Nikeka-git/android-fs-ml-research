"""Offline inventory of already supplied changes. No Git or device commands.

Run from modules/patchlens with --input INPUT --out runtime/candidates.json.
Accept UTF-8 unified diffs, plain git show text, or a JSON object/list of
objects with diff and optional commit_id, description, date, fixes and cve.
For a hunk-only JSON diff, also provide file. Routes are always recomputed.
One record per file section, retaining all hunks and the first named context.
"""
import argparse
from datetime import date, datetime
from email.utils import parsedate_to_datetime
import json
from pathlib import Path
import re

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from fs_ml import fs_ml, router

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas/patch_candidate.schema.json"
MAX_INPUT = 4 * 1024 * 1024
MAX_DIFF = 65536
TARGETS = {"fs/ext4/": "ext4", "fs/f2fs/": "F2FS",
           "fs/erofs/": "EROFS", "system/vold/": "vold"}
COMMIT = re.compile(r"(?m)^commit ([a-fA-F0-9]{7,64})(?:[ \t].*)?$")
PAIR = re.compile(r"(?m)^--- ([^\n]+)\n\+\+\+ ([^\n]+)$")
HUNK = re.compile(r"(?m)^@@ -[0-9]+(?:,[0-9]+)? \+[0-9]+(?:,[0-9]+)? @@[ \t]*(.*)$")
CVE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,12}\b")
REFERENCES = re.compile(r"(?im)^[ \t]*(?:Fixes|Bug):[ \t]*([^\n]+)|\bA-[0-9]+\b")


def _day(value):
    if not value or value == "unknown":
        return "unknown"
    try:
        return datetime.fromisoformat(value).date().isoformat()
    except ValueError:
        try:
            return parsedate_to_datetime(value).date().isoformat()
        except (ValueError, TypeError, OverflowError) as exc:
            raise ValueError("Invalid patch date") from exc


def _metadata(header):
    commit = COMMIT.match(header)
    when = re.search(r"(?m)^Date:[ \t]*(.+)$", header)
    subject = re.search(r"(?mi)^Subject:[ \t]*(.+)$", header)
    lines = [line.strip() for line in header.splitlines() if line.strip()]
    if subject:
        description = subject[1].strip()
    elif commit:
        description = next((s.strip() for s in header.splitlines()
                            if s.startswith("    ") and s.strip()), "")
    else:
        description = next((line for line in lines if not re.match(
            r"(?i)^(?:Author|Date|Bug|Fixes|From):", line)), "")
    return {"commit_id": commit[1] if commit else "unknown",
            "date": _day(when[1].strip()) if when else "unknown",
            "description": description}


def _path(pair):
    paths = [v.split("\t", 1)[0].strip() for v in pair.groups()]
    index = 0 if paths[1] == "/dev/null" else 1
    return paths[index].removeprefix(("a/", "b/")[index])


def _sections(text, marker):
    starts = []
    for match in marker.finditer(text):
        # Changed content can itself start with "-- " and "++ ". A plain
        # header pair must lead into a hunk, never ordinary context lines.
        if marker is PAIR and not HUNK.match(text, match.end() + 1):
            continue
        starts.append(match.start())
    if not starts:
        raise ValueError("Missing unified hunk")
    for start, stop in zip(starts, starts[1:] + [len(text)]):
        yield text[start:stop]


def _files(text, supplied):
    """Prefer Git file boundaries, then plain unified header pairs."""
    git_file = re.compile(r"(?m)^diff --git ")
    marker = git_file if git_file.search(text) else PAIR
    first = marker.search(text)
    if not first:
        if supplied and HUNK.match(text):
            yield "", supplied, text
            return
        raise ValueError("Expected unified file headers or a JSON file with hunks")
    if first.start() > MAX_DIFF:
        raise ValueError("Patch header exceeds 64 KiB")
    header = text[:first.start()]
    for part in _sections(text, marker):
        pair = PAIR.search(part)
        if not pair or not HUNK.search(part, pair.end()):
            if marker is git_file and not HUNK.search(part):
                continue  # No textual change, e.g. mode-only Git metadata.
            raise ValueError("Missing unified hunk")
        path = _path(pair)
        if supplied and supplied != path:
            raise ValueError("Snapshot path disagrees with diff")
        yield header, path, part


def _snapshots(text):
    if text.lstrip().startswith("{") or re.match(r"\s*\[\s*(?:[{\]]|$)", text):
        data = json.loads(text)
        if isinstance(data, dict) and "commits" in data:
            data = data["commits"]
        for row in data if isinstance(data, list) else [data]:
            if not isinstance(row, dict) or not isinstance(row.get("diff"), str):
                raise ValueError("Expected a JSON record with a string diff")
            if any(not isinstance(row[k], str) for k in
                   ("file", "date", "description", "commit_id") if k in row):
                raise ValueError("Invalid snapshot metadata")
            if any(not isinstance(row[k], list) or not all(isinstance(v, str) for v in row[k])
                   for k in ("fixes", "cve") if k in row):
                raise ValueError("Expected string lists")
            fields = [row.get(k, "") for k in ("file", "diff", "description", "date", "commit_id")]
            if any("\x00" in v for v in fields + row.get("fixes", []) + row.get("cve", [])):
                raise ValueError("NUL in snapshot")
            yield row, row["diff"].replace("\r\n", "\n"), "json_snapshot"
    elif COMMIT.search(text):
        for block in _sections(text, COMMIT):
            yield {}, block, "local_git"
    else:
        yield {}, text, "unified_diff"


def _topic(model, path, description):
    """Use the frozen topic head only. No priority prediction or scoring."""
    hints = [path] if re.fullmatch(r"[\w./ -]{1,96}", path) else []
    component = "Kernel" if path.startswith("fs/") else "System" if path.startswith("system/") else "unknown"
    _, vector = fs_ml.features({"description": description, "path_hints": hints},
                               component, 0, False)
    probabilities = fs_ml.predict(model, vector)
    label = fs_ml.decision(probabilities)
    return {"algorithm": "softmax_v3", "fs_relevance": label,
            "route_source": "abstain" if label == "unknown" else "ml",
            "confidence": probabilities.get(label), "path_hints": [path]}


def _route(record, model):
    path = record["file"]
    if record["cve"]:
        row = {"cve": record["cve"][0], "fs_relevance": record["subsystem_hint"],
               "path_hints": [path], "description": record["description"],
               "component": "System" if path.startswith("system/") else "Kernel"}
        route = {"algorithm": "route_cve", **router.route_cve(row)}
    else:
        route = _topic(model, path, record["description"])
    return {**route, "rule_score_contribution": 0}


def _record(row, header, path, diff, kind, hint):
    if len(diff.encode("utf-8")) > MAX_DIFF:
        raise ValueError("File diff exceeds 64 KiB")
    meta = _metadata(header)
    meta.update({k: row[k] for k in meta if k in row})
    if len(meta["description"]) > 2048 or len(meta["commit_id"]) > 64:
        raise ValueError("Oversized metadata")
    if meta["date"] != "unknown":
        date.fromisoformat(meta["date"])
    function = next((h[1].strip() for h in HUNK.finditer(diff) if h[1].strip()), "unknown")
    text = "\n".join((header, meta["description"], diff))
    fixes = list(row.get("fixes", []))
    for ref in REFERENCES.finditer(text):
        fixes.append((ref[1] or ref[0]).strip())
        if ref[1]:
            fixes.extend(re.findall(r"\bA-[0-9]+\b", ref[1]))
    cves = row.get("cve", [])
    if not all(CVE.fullmatch(cid) for cid in cves):
        raise ValueError("Invalid snapshot CVE")
    return {**meta, "file": path, "function": function, "diff": diff,
            "fixes": list(dict.fromkeys(fixes)), "cve": list(dict.fromkeys(cves + CVE.findall(text))),
            "subsystem_hint": hint, "generation_eligible": False, "source_kind": kind}


def collect(text, *, include_other=False):
    """Parse an in-memory source. Reject invalid records before any export."""
    if "\x00" in text or len(text.encode("utf-8")) > MAX_INPUT:
        raise ValueError("NUL or oversized input")
    validator = Draft202012Validator(json.loads(SCHEMA.read_bytes()), format_checker=FormatChecker())
    model = fs_ml.read_model()
    result = []
    for row, block, kind in _snapshots(text.replace("\r\n", "\n")):
        for header, path, part in _files(block, row.get("file")):
            if (len(path) > 512 or any(token in path for token in ("\\", ":"))
                    or any(s in {"", ".", ".."} for s in path.split("/"))
                    or not path.isprintable()):
                raise ValueError("Expected a repository-relative file name")
            hint = next((label for prefix, label in TARGETS.items() if path.startswith(prefix)), "other")
            if hint == "other" and not include_other:
                continue
            if len(result) >= 512:
                raise ValueError("Too many file sections")
            record = _record(row, header, path, part, kind, hint)
            record["route"] = _route(record, model)
            validator.validate(record)
            result.append(record)
    return result


def _local(name):
    """Reject network paths and links before opening the input or output."""
    if name.replace("\\", "/").startswith("//") or "://" in name or "\x00" in name:
        raise ValueError("Local paths only")
    path = Path(name)
    if ".." in path.parts or ":" in name[len(path.drive):]:
        raise ValueError("Invalid local path")
    path = path.absolute()
    if path.drive.startswith("\\\\"):
        raise ValueError("Local paths only")
    for entry in [*reversed(path.parents), path]:
        if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
            raise ValueError("Links are not accepted")
    return path


def _destination(name):
    path = _local(name)
    parts = path.relative_to(ROOT).parts
    if (len(parts) < 2 or parts[0] not in {"runtime", "results"}
            or path.suffix != ".json" or any(
                not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9._-]*", s)
                or s.endswith(".") or s.lower().startswith(
                    ("real-ml-", "dmesg", "logcat", "bugreport", "tombstone", "adbkey"))
                for s in parts[1:])):
        raise ValueError("Use a new JSON file under runtime/ or results/")
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--include-other", action="store_true")
    args = parser.parse_args(argv)
    try:
        dest = _destination(args.out)
        src = _local(args.input)
        if not src.is_file():
            raise ValueError("Expected a regular input file")
        with src.open("rb") as stream:
            raw = stream.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("Input exceeds 4 MiB")
        records = collect(raw.decode("utf-8-sig"), include_other=args.include_other)
        payload = json.dumps(records, ensure_ascii=False, indent=2).encode("utf-8")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as stream:
            stream.write(payload + b"\n")
    except (ValueError, OSError, RecursionError, ValidationError) as exc:
        parser.error(exc.message if isinstance(exc, ValidationError) else str(exc))


if __name__ == "__main__":
    main()
