"""Map an already scored row to a regression suite for text parsing only."""
from asb_audit.core import CVE, FS

CLASSES = {
    "ext4": "ext4_log",
    "F2FS": "f2fs_log",
    "EROFS": "erofs_log",
    "vold": "volume_records",
    "other": "kernel_log",
    "unknown": "generic_log",
}


def route_cve(row: dict | str, meta: dict | None = None) -> dict:
    """Prefer explicit evidence in the winning pair. Retain v3.1's two-argument API."""
    if meta is not None:
        if row != meta.get("cve"):
            raise ValueError("Запись не соответствует CVE.")
        row = meta
    if not isinstance(row, dict) or not CVE.fullmatch(row.get("cve") or ""):
        raise ValueError("Некорректная запись CVE.")
    pair = (row.get("matches") or [{}])[0]
    tags = row.get("filesystems", pair.get("filesystems", []))
    explicit = [name for name in (*FS, "vold") if name in tags]
    topic = row.get("fs_relevance") or {}
    prediction = topic.get("prediction", topic.get("label"))
    label, source, confidence = "unknown", "abstain", None
    if explicit:
        label, source = explicit[0], "explicit"
    elif (prediction in CLASSES and prediction != "unknown"
          and topic.get("source", "ml") == "ml" and row.get("ml_mode") != "heuristics_only"):
        label, source = prediction, "ml"
        p = (topic.get("probabilities") or {}).get(label)
        if type(p) in (float, int) and 0 <= p <= 1:
            confidence = float(p)

    kind = CLASSES[label]
    if label == "other" and row.get("component", pair.get("component")) not in ("Kernel", "Kernel components"):
        kind = CLASSES["unknown"]
    profile = ("filesystem_log" if label in FS else "volume_records" if label == "vold"
               else "generic_log" if label == "other" else "missing_context")
    return {"fs": ", ".join(explicit) or label, "profile": profile,
            "source": "heuristic" if source == "abstain" else source,
            "fs_relevance": label, "fs_source": source, "confidence": confidence,
            "trigger_class": kind, "race_capable": False,
            "path_hints": (row.get("features") or {}).get("path_hints", [])}
