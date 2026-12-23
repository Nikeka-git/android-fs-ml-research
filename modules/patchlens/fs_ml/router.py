"""Route scored audit rows and annotated cards without modifying risk scores."""
import re

from asb_audit.core import CVE, FS

CLASSES = {
    "ext4": "ext4_log",
    "F2FS": "f2fs_log",
    "EROFS": "erofs_log",
    "vold": "volume_records",
    "other": "kernel_log",
    "unknown": "generic_log",
}


_NON_VFS = re.compile(r"(?:^|/)(?:net|drivers/media)(?:/|$)", re.I)
_RACE = re.compile(r"\b(?:race|toctou|concurrent)\b", re.I)


def _race_hint(row, features, paths):
    """An explicit boolean takes precedence over textual metadata."""
    if type(row.get("race_capable")) is bool:
        return row["race_capable"]
    terms = [row.get("description", ""), row.get("vulnerability_class", ""),
             *features.get("keywords", []), *features.get("recognized_terms", []), *paths]
    return any(_RACE.search(str(term).replace("_", " ")) for term in terms)


def route_cve(row: dict | str, meta: dict | None = None) -> dict:
    """Prefer explicit evidence in the winning pair. Retain v3.1's two-argument API."""
    if meta is not None:
        if row != meta.get("cve", meta.get("cve_id")):
            raise ValueError("Запись не соответствует CVE.")
        row = meta
    if not isinstance(row, dict) or not CVE.fullmatch(row.get("cve", row.get("cve_id")) or ""):
        raise ValueError("Некорректная запись CVE.")
    pair = (row.get("matches") or [{}])[0]
    tags = row.get("filesystems", pair.get("filesystems", []))
    explicit = [name for name in (*FS, "vold") if name in tags]
    topic = row.get("fs_relevance") or {}
    if isinstance(topic, str):
        if topic in (*FS, "vold", "other") and not explicit:
            explicit = [topic]
        topic = {}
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
    features = row.get("features") or {}
    paths = row.get("path_hints", features.get("path_hints", [])) or []
    if isinstance(paths, str):
        paths = [paths]
    if label == "other":
        kernel = row.get("component", pair.get("component")) in ("Kernel", "Kernel components")
        sub = row.get("subcomponent") or features.get("subcomponent") or pair.get("subcomponent", "")
        non_vfs = any(
            value.strip().lower() in {"network", "bluetooth", "media"}
            or _NON_VFS.search(value.replace("\\", "/"))
            for value in (sub, *paths) if isinstance(value, str)
        )
        if not kernel:
            kind = CLASSES["unknown"]
        elif non_vfs:
            kind = "generic_fs_probe"
    profile = ("filesystem_log" if label in FS else "volume_records" if label == "vold"
               else "generic_log" if label == "other" else "missing_context")
    return {"fs": ", ".join(explicit) or label, "profile": profile,
            "source": "heuristic" if source == "abstain" else source,
            "fs_relevance": label, "route_source": source, "fs_source": source, "confidence": confidence,
            "trigger_class": kind, "race_capable": _race_hint(row, features, paths),
            "path_hints": paths}
