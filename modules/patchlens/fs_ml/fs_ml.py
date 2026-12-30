"""Sparse multinomial logistic regression with deterministic SGD and JSON weights."""
import math
import os
import json
import random
import re
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "models/fs.json"
SEED = 42
LABELS = ["ext4", "F2FS", "EROFS", "vold", "other"]
TIERS = ["P1", "P2", "P3"]
WORDS = set("ext4 f2fs erofs vold race toctou concurrent uaf oob slab ioctl mount parser".split())
FIELDS = {"description", "path_hints", "kernel_branch", "cwe_class_guess"}


def context(meta):
    """Accept bounded annotations. Paths are strings, never opened."""
    if not isinstance(meta, dict) or set(meta) - FIELDS:
        raise ValueError("Неизвестные поля контекста.")
    paths = meta.get("path_hints", [])
    desc = meta.get("description", "")
    branch = meta.get("kernel_branch", "unknown")
    cwe = meta.get("cwe_class_guess", "unknown")
    if not isinstance(paths, list) or len(paths) > 6 or any(
        not isinstance(s, str) or not re.fullmatch(r"[\w./ -]{1,96}", s) for s in paths
    ):
        raise ValueError("Ожидается до шести коротких названий модулей.")
    for s, pattern in [(branch, r"[A-Za-z0-9._-]{1,40}"), (cwe, r"CWE-[0-9]{1,6}|unknown")]:
        if not isinstance(s, str) or not re.fullmatch(pattern, s):
            raise ValueError("Проверьте метки ветки и CWE.")
    if not isinstance(desc, str) or len(desc) > 2048:
        raise ValueError("Описание должно содержать до 2048 символов.")
    return paths, desc, branch, cwe


_IDENTIFIER_BOUNDARY = re.compile(r"_+|(?<=[a-z])(?=[A-Z])|(?<=[A-Z0-9])(?=[A-Z][a-z])")


def identifier_parts(text):
    """Keep digits inside acronyms (F2FSNode -> F2FS, Node)."""
    return _IDENTIFIER_BOUNDARY.split(text)


def features(meta, component, age, tagged, *, split_identifiers=False):
    """Extract observable facts, never adding predicted tags to the risk score."""
    paths, desc, branch, cwe = context(meta)
    source = " ".join(paths) + " " + desc
    if split_identifiers:
        # Augment the original vocabulary. The legacy tokenizer already separates underscores.
        source += " " + " ".join(identifier_parts(source))
    words = sorted(set(re.findall(r"[a-zа-яё][a-zа-яё0-9]{1,31}",
                                 source.lower())) - {"kernel","android","fs"})
    f = dict(component=component, age_days=age, has_fs_tag=tagged, path_hints=paths,
             kernel_branch=branch, cwe_class_guess=cwe, description_length=len(desc),
             keywords=sorted(WORDS.intersection(words)))
    text = {"word:"+w: 1.0 for w in words}
    text.update({"component:"+component: .25, "age": min(age/730, 1)*.2,
                 "tag": .2*tagged, "length": min(len(desc)/512, 1)*.2})
    if branch != "unknown":
        text["branch:"+branch] = .2
    if cwe != "unknown":
        text["cwe:"+cwe] = .2
    return f, text


def priority_vector(component, age, tagged):
    """Keep the priority predictor independent of topic inference."""
    return {"component:"+component: 1., "age:"+str(sum(age > t for t in (90,365,730))): 1.,
            "tag:"+str(int(tagged)): 1.}


def distribution(weights, x, labels):
    """Stable softmax over the frozen sparse coefficient matrix."""
    z = [0.] * len(labels)
    for k, v in x.items():
        if k in weights:
            for i, w in enumerate(weights[k]):
                z[i] += w*v
    best = max(z)
    scores = [math.exp(y-best) for y in z]
    total = sum(scores)
    return {label: v/total for label, v in zip(labels, scores)}


def train_head(examples, labels):
    """Train from scratch with a local PRNG. No pickles or network access."""
    if any(sum(y == c for _,y in examples) < 4 for c in labels):
        raise ValueError("Для каждого класса нужны минимум четыре примера.")
    rng = random.Random(SEED)
    weights = {}
    batch = examples.copy()
    for epoch in range(100):
        rng.shuffle(batch)
        rate = .45 / (1 + .025*epoch)
        for x, y in batch:
            p = distribution(weights, x, labels)
            for name, value in x.items():
                w = weights.setdefault(name, [0.]*len(labels))
                for i, label in enumerate(labels):
                    w[i] += rate*((float(y == label)-p[label])*value - .002*w[i])
    return weights


def vector(row, *, split_identifiers=False):
    """Transform either the legacy hint or a richer manually annotated record."""
    meta = {k:row[k] for k in FIELDS if k in row}
    if "hint" in row:
        meta.setdefault("description",row["hint"])
    age = row.get("age_days", 0)
    tag = row.get("has_fs_tag", False)
    comp = row.get("component", "unknown")
    if type(age) is not int or age < 0 or type(tag) is not bool or not isinstance(comp,str):
        raise ValueError("Проверьте поля age_days, component, has_fs_tag.")
    return features(meta, comp, age, tag, split_identifiers=split_identifiers)[1]


def predict(model, x):
    """Abstain outside the vocabulary. Metadata alone cannot establish FS relevance."""
    if not model:
        return {}
    if isinstance(x,str):
        x = vector({"hint":x})
    if not any(k.startswith("word:") and k in model["topic"] for k in x):
        return {}
    return {k:round(v,6) for k,v in distribution(model["topic"],x,LABELS).items()}


def decision(probs):
    """Require both a minimum probability and separation from the runner-up."""
    if not probs:
        return "unknown"
    best, second = sorted(probs.values(),reverse=True)[:2]
    return max(probs,key=probs.get) if best >= .5 and best-second >= .15 else "unknown"


def read_model():
    """Fail back to deterministic rules on missing or malformed weights."""
    if os.getenv("PATCHLENS_ML","").lower() == "off":
        return None
    try:
        m = json.loads(MODEL.read_text(encoding="utf8"))
        if m["version"] != 3 or m["labels"] != LABELS or m["tiers"] != TIERS:
            return None
        for key, classes in [("topic",LABELS), ("priority",TIERS)]:
            if not m[key] or not isinstance(m[key],dict):
                return None
            for w in m[key].values():
                if not isinstance(w,list) or len(w)!=len(classes) or any(
                    type(v) not in (float,int) or not -1000 < v < 1000 for v in w
                ):
                    return None
        return m
    except (OSError, TypeError, KeyError, ValueError, RecursionError):
        return None


def status():
    """Expose the current model state and the most recent holdout report."""
    model = read_model()
    metrics = None
    if model:
        try:
            import hashlib
            r = json.loads((ROOT/"reports/ml_metrics.json").read_text(encoding="utf8"))
            if r["model_sha256"] == hashlib.sha256(MODEL.read_bytes()).hexdigest():
                metrics = {k:r[k] for k in ("accuracy","macro_f1","coverage","test_size",
                                            "training_size","confusion_matrix","labels","priority","dataset")}
        except (OSError, KeyError, ValueError, TypeError):
            pass
    return {"enabled": bool(model), "algorithm": "softmax_v3" if model else "heuristics_only",
            "metrics": metrics}


def enrich(report, hints=None, enabled=True):
    """Report explicit tags, ML hypotheses and document priority separately."""
    model = read_model() if enabled else None
    hints = {} if hints is None else hints
    if not isinstance(hints,dict):
        raise ValueError("Контекст должен быть объектом.")
    for cid,meta in hints.items():
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,12}",cid):
            raise ValueError("Проверьте CVE в контексте.")
        context(meta)
    report["ml_mode"] = "softmax_v3" if model else "heuristics_only"
    report["ml_covered"] = 0
    for row in report["rows"]:
        tags = row["filesystems"]
        age = (date.fromisoformat(report["as_of"])-date.fromisoformat(row["date"])).days
        comp = row["component"]
        f,x = features(hints.get(row["cve"],{}),comp,age,bool(tags))
        scores = predict(model,x)
        topic = decision(scores)
        report["ml_covered"] += int(topic != "unknown")
        evidence = sorted(k[5:] for k in x if k.startswith("word:") and model and k in model["topic"])
        p = distribution(model["priority"],priority_vector(comp,age,bool(tags)),TIERS) if model else {}
        row.update(features={**f,"recognized_terms":evidence},
                   tier="P1" if row["score"]>=75 else "P2" if row["score"]>=50 else "P3",
                   priority_ml={"label":max(p,key=p.get) if p else "unknown",
                                "probabilities":{k:round(v,6) for k,v in p.items()}},
                   fs_relevance={"label":", ".join(tags) if tags else topic, "prediction":topic,
                                 "probabilities":scores, "source":"explicit" if tags else
                                 "ml" if topic!="unknown" else "abstain"},
                   review_class="fs_inventory" if tags else "bulletin_review")
    return report
