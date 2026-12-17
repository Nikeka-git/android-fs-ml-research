"""Select a parser regression profile using explicit tags or existing ML output."""
from asb_audit.core import CVE, FS


def route_cve(cve, meta):
    """Keep the original score intact. Unknown topics require missing-data tests."""
    if not CVE.fullmatch(cve) or meta.get("cve") != cve:
        raise ValueError("Запись не соответствует CVE.")
    topic=meta["fs_relevance"]
    tags=meta["filesystems"]
    source="explicit" if tags else "ml" if topic["prediction"]!="unknown" else "heuristic"
    label=", ".join(tags) if tags else topic["prediction"]
    profile=("filesystem_log" if tags or label in FS else "volume_records" if label=="vold"
             else "generic_log" if label=="other" else "missing_context")
    return {"fs":label, "profile":profile, "source":source,
            "confidence":topic["probabilities"].get(label) if source=="ml" else None,
            "path_hints":meta["features"]["path_hints"]}
