"""Offline evaluation of softmax_v3 on explicitly annotated CVEs.

--extra-json accepts one card, a CVE map, a list or a directory of JSON cards.
Directories, *.real.json and records with card markers require verified=true.
Legacy standalone labels and registry-only fixtures remain supported.
Use label (ext4, F2FS, EROFS, vold or other) and optional context fields.
A registry fs_type of unknown never implies other. Sources are metadata only.
"""

import argparse
import csv
import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

from asb_audit.core import CVE, _unique
from asb_audit.workflow import save
from experiments.train import evaluate
from fs_ml.fs_ml import LABELS, ROOT, SEED, decision, identifier_parts, predict, train_head, vector

REGISTRY = ROOT.parents[1] / "data/exploit_registry.csv"
MIN_SUPPORT = 8
NAMES = re.compile(r"\b(ext4|f2fs|erofs|vold)\b", re.IGNORECASE)
CANONICAL = {label.lower(): label for label in LABELS}


def _annotations(path):
    if path is None:
        return []
    path = Path(path)
    if path.is_dir():
        return [row for child in sorted(path.glob("*.json")) if child.is_file()
                for row in _annotations(child)]
    data = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique)
    if isinstance(data, dict) and "cve_id" in data:
        return [data]
    if isinstance(data, dict):
        rows = []
        for cid, item in data.items():
            if not isinstance(item, dict) or item.get("cve_id", cid) != cid:
                raise ValueError(f"Некорректная аннотация {cid}.")
            rows.append({**item, "cve_id": cid})
        return rows
    if isinstance(data, list) and all(isinstance(row, dict) for row in data):
        return data
    raise ValueError("Ожидается JSON-объект по CVE или массив записей с cve_id.")


def _annotation_hash(path):
    """Hash a single file as before, or an ordered manifest of names and hashes."""
    if path is None:
        return None
    path = Path(path)
    if not path.is_dir():
        return hashlib.sha256(path.read_bytes()).hexdigest()
    manifest = [(p.name, hashlib.sha256(p.read_bytes()).hexdigest())
                for p in sorted(path.glob("*.json")) if p.is_file()]
    return hashlib.sha256(json.dumps(manifest, separators=(",", ":")).encode()).hexdigest()


def _labels(row):
    values = [row.get("label"), row.get("fs_type"), row.get("fs_relevance")]
    tags = row.get("filesystems", [])
    values.extend(tags if isinstance(tags, list) else [tags])
    return {
        str(v).strip().lower()
        for v in values
        if v is not None and str(v).strip().lower() not in ("", "unknown", "null")
    }


def _paths(raw):
    if isinstance(raw, str):
        raw = json.loads(raw) if raw.lstrip().startswith("[") else re.split(r"[,;|]", raw)
    if not isinstance(raw, list):
        raise TypeError("Поле path_hints должно содержать список путей.")
    paths = []
    for item in raw:
        if isinstance(item, str):
            path = re.sub(r"[^\w./ -]", " ", item.replace("\\", "/")).strip()[:96].strip()
            if path and path not in paths:
                paths.append(path)
                if len(paths) == 6:
                    break
    return paths


def _date(row, cid):
    # date_added tracks ingestion, not publication.
    value = row.get("date") or row.get("published")
    if not value:
        match = re.search(r"/(\d{4}-\d{2}-\d{2})$", str(row.get("bulletin_url", "")))
        value = match[1] if match else cid[4:8]
    value = str(value).strip()
    if re.fullmatch(r"\d{4}", value):
        value += "-01-01"
    return date.fromisoformat(value.split("T")[0]).isoformat()


def _normalize(cid, records):
    labels = set()
    fields = {}
    for record in records:
        labels.update(_labels(record))
        record = dict(record)
        if record.get("asb_date") not in (None, "", "unknown"):
            record.setdefault("date", record["asb_date"])
        if record.get("cwe"):
            record.setdefault("cwe_class_guess", record["cwe"])
        context = record.get("context", {})
        if not isinstance(context, dict):
            raise TypeError(f"{cid} — неверное поле context.")
        for key, value in {**context, **record}.items():
            if value is not None and value != "":
                fields[key] = value
    if len(labels) != 1 or not labels.issubset(CANONICAL):
        return None
    desc = fields.get("description", "")
    if not isinstance(desc, str) or not desc.strip():
        return None
    branch = str(fields.get("kernel_branch") or fields.get("kernel_version") or "unknown")
    cwes = re.findall(
        r"\bCWE-\d{1,6}\b", str(fields.get("cwe_class_guess") or fields.get("cwe_ids", "")).upper()
    )
    source = (
        fields.get("source_url")
        or fields.get("nvd_url")
        or fields.get("bulletin_url")
        or fields.get("source", "")
    )
    row = {
        "cve_id": cid,
        "date": _date(fields, cid),
        "label": CANONICAL[labels.pop()],
        "description": desc.strip()[:2048],
        "component": str(fields.get("component", "unknown")).strip(),
        "path_hints": _paths(fields.get("path_hints", [])),
        "kernel_branch": branch if re.fullmatch(r"[a-zA-Z0-9._-]{1,40}", branch) else "unknown",
        "cwe_class_guess": cwes[0] if len(set(cwes)) == 1 else "unknown",
        "source_url": source
        if isinstance(source, str) and source.startswith(("https://", "http://"))
        else "",
    }
    return row if _words(row) else None


def load_dataset(registry=REGISTRY, extra_json=None, *, require_verified=False):
    """Merge explicit annotations by ID before filtering conflicting or missing labels."""
    with Path(registry).open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if "cve_id" not in (reader.fieldnames or []):
            raise ValueError("В CSV отсутствует столбец cve_id.")
        records = list(reader)
    notes = _annotations(extra_json)
    markers = {"verified", "status", "asb_date", "fs_relevance", "fs_label_source", "generation_eligible"}
    path = Path(extra_json) if extra_json else None
    strict = (require_verified
              or (path is not None and (path.is_dir() or path.name.lower().endswith(".real.json")))
              or any(markers.intersection(r) for r in notes))
    groups = defaultdict(list)
    quarantined = set()
    skipped = 0
    # CSV is provenance only in card mode. It cannot supply training labels or text.
    for record in (notes if strict else records + notes):
        cid = str(record.get("cve_id", "")).strip().upper()
        if not CVE.fullmatch(cid):
            raise ValueError("Неверный cve_id в реестре или аннотациях.")
        # A rejected card cannot re-enter through a duplicate annotation or a CSV label.
        if (record.get("status") == "unverified_placeholder"
                or ((strict or "verified" in record) and record.get("verified") is not True)):
            quarantined.add(cid)
            skipped += 1
            continue
        groups[cid].append(record)
    for cid in quarantined:
        skipped += len(groups.pop(cid, []))
    rows = []
    for cid in sorted(groups):
        row = _normalize(cid, groups[cid])
        if row:
            rows.append(row)
    return rows, {
        "registry_rows": len(records),
        "verification_mode": "verified_only" if strict else "legacy",
        "skipped_unverified": skipped,
        "unique_cves": len(groups),
        "skipped_unlabeled": len(groups) - len(rows),
    }


def ablation_names_removed(row, *, split_identifiers=False):
    """Remove literal topic names from text and path hints on a copy."""
    def strip_identifier(match):
        # Remove the name from the whole identifier too, without breaking unrelated words.
        return "".join(" " if NAMES.fullmatch(part) else part
                       for part in identifier_parts(match[0]))

    # The feature tokenizer splits identifiers on underscores, whereas regex \b does not.
    def strip_names(text):
        text = NAMES.sub(" ", text.replace("_", " "))
        if split_identifiers:
            text = re.sub(r"[a-zA-Z0-9]+", strip_identifier, text)
        return text.strip()

    paths = [strip_names(path) for path in row.get("path_hints", [])]
    return {
        **row,
        "description": strip_names(row["description"]),
        "path_hints": [p for p in paths if p],
    }


def regex_baseline(row):
    """Abstain when the text contains zero or several distinct topic names."""
    text = " ".join([row["description"], *row.get("path_hints", [])])
    names = {CANONICAL[name.lower()] for name in NAMES.findall(text)}
    return names.pop() if len(names) == 1 else "unknown"


def _words(row, *, split_identifiers=False):
    return frozenset(k for k in vector(row, split_identifiers=split_identifiers) if k.startswith("word:"))


def _counts(rows):
    counts = Counter(r["label"] for r in rows)
    return {label: counts[label] for label in LABELS}


def _check_split(train, test, *, split_identifiers=False):
    """Check all three train/test transformations before fitting any weights."""
    if {r["cve_id"] for r in train}.intersection(r["cve_id"] for r in test):
        raise ValueError("Одинаковые CVE в train и test.")

    def words(row, ablate=False):
        if ablate:
            row = ablation_names_removed(row, split_identifiers=split_identifiers)
        tokens = _words(row, split_identifiers=split_identifiers)
        if ablate and split_identifiers and any(NAMES.fullmatch(t[5:]) for t in tokens):
            raise ValueError("В признаках после абляции осталось название класса.")
        return tokens

    original = {words(r) for r in train}
    stripped = {words(r, True) for r in train}
    for row in test:
        reduced = words(row, True)
        if words(row) in original or reduced in original or reduced in stripped:
            raise ValueError("Совпадение полных наборов word:* между train и test.")


def split_dataset(rows, seed=SEED, *, min_test_per_class=2, stratified=False):
    """Prefer one global time boundary. Keep tied dates together when possible."""
    if min_test_per_class not in (1, 2):
        raise ValueError("Минимум тестовых примеров на класс должен быть 1 или 2.")
    unique = {}
    for row in rows:
        cid = row["cve_id"]
        if cid in unique and row != unique[cid]:
            raise ValueError(f"Противоречивые данные для {cid}.")
        unique[cid] = row
    ordered = sorted(unique.values(), key=lambda r: (r["date"], r["cve_id"]))
    remaining = _counts(ordered)
    if min(remaining.values()) < MIN_SUPPORT:
        raise ValueError("Для разбиения требуется минимум 8 уникальных CVE каждого класса.")
    early = Counter()
    cuts = []
    for i, row in enumerate(ordered[:-1], 1):
        early[row["label"]] += 1
        remaining[row["label"]] -= 1
        if (
            row["date"] < ordered[i]["date"]
            and min(remaining.values()) >= min_test_per_class
            and all(early[label] >= 4 for label in LABELS)
            and 0.25 <= (len(ordered) - i) / len(ordered) <= 0.30
        ):
            cuts.append(i)
    if cuts and not stratified:
        cut = min(cuts, key=lambda i: abs(i - len(ordered) * 0.725))
        train, test = ordered[:cut], ordered[cut:]
        strategy = "chronological"
    else:
        rng = random.Random(seed)
        train, test = [], []
        # Distribute rounding remainders across classes to preserve the overall ratio.
        counts = _counts(ordered)
        sizes = {label: int(n * 0.275) for label, n in counts.items()}
        left = round(len(ordered) * 0.275) - sum(sizes.values())
        fractions = sorted(LABELS, key=lambda k: counts[k] * 0.275 - sizes[k], reverse=True)
        for label in fractions[:left]:
            sizes[label] += 1
        for label in LABELS:
            group = [r for r in ordered if r["label"] == label]
            rng.shuffle(group)
            size = sizes[label]
            train.extend(group[size:])
            test.extend(group[:size])
        strategy = "stratified"
    _check_split(train, test)
    return train, test, strategy


def _measure(rows, classify):
    predictions = [{"cve_id": r["cve_id"], "label": r["label"], "prediction": classify(r)} for r in rows]
    report = evaluate(LABELS, predictions)
    matrix = report["confusion_matrix"]
    counts = {}
    for i, (label, row) in enumerate(zip(LABELS, matrix, strict=True)):
        tp = row[i]
        support = sum(row)
        predicted = sum(line[i] for line in matrix)
        counts[label] = {
            "support": support,
            "tp": tp,
            "abstain": row[-1],
            "precision": round(tp / predicted, 5) if predicted else 0.0,
            "recall": round(tp / support, 5),
            "f1": round(2 * tp / (support + predicted), 5),
        }
    covered = sum(sum(row[:-1]) for row in matrix)
    hits = sum(item["tp"] for item in counts.values())
    report["per_class"] = counts
    report["selective_accuracy"] = round(hits / covered, 5) if covered else None
    return report


def _top_features(weights):
    result = {}
    for i, label in enumerate(LABELS):
        terms = [(key, values[i]) for key, values in weights.items() if key.startswith("word:")]
        ranked = sorted(terms, key=lambda item: (-item[1], item[0]))
        result[label] = [{"feature": key, "weight": round(value, 6)} for key, value in ranked[:8]]
    return result


def _fit(rows, *, split_identifiers=False):
    def encode(row):
        return vector(row, split_identifiers=split_identifiers)

    weights = train_head([(encode(r), r["label"]) for r in rows], LABELS)
    model = {"topic": weights}

    def classify(row):
        return decision(predict(model, encode(row)))

    return classify, _top_features(weights)


def _experiment(rows, report, *, extended_eval=False):
    train, test, strategy = split_dataset(
        rows, min_test_per_class=report["min_test_per_class"], stratified=report["force_stratified"]
    )
    if strategy == "stratified" and not report["force_stratified"]:
        report["split_fallback_reason"] = (
            f"Нет общей границы дат для {len(LABELS)} классов при доле теста 25–30%, "
            f"минимуме 4 обучающих и {report['min_test_per_class']} тестовых CVE на класс."
        )
    if extended_eval:
        _check_split(train, test, split_identifiers=True)
    stripped_test = [ablation_names_removed(r) for r in test]
    original, features = _fit(train)
    ablated, reduced_features = _fit([ablation_names_removed(r) for r in train])
    report.update(
        status="OK",
        split_strategy=strategy,
        train_size=len(train),
        test_size=len(test),
        train_last_date=max(row["date"] for row in train),
        test_first_date=min(row["date"] for row in test),
        train_distribution=_counts(train),
        test_distribution=_counts(test),
        train_ids=[r["cve_id"] for r in train],
        test_ids=[r["cve_id"] for r in test],
        results={
            "original": _measure(test, original),
            "ablation_names_removed": _measure(stripped_test, original),
            "ablation_train_and_test": _measure(stripped_test, ablated),
            "regex_baseline": {
                "original": _measure(test, regex_baseline),
                "ablation_names_removed": _measure(stripped_test, regex_baseline),
            },
        },
        top_features=features,
        top_features_ablated=reduced_features,
    )
    if extended_eval:
        report["extended_eval"] = _extended_eval(train, test, original, ablated)


_MODES = ("original", "ablation_names_removed", "ablation_train_and_test")


def _regex_first(fallback):
    """Consult the fallback only on an abstention, never on an explicit regex result."""
    def classify(row):
        label = regex_baseline(row)
        return fallback(row) if label == "unknown" else label

    return classify


def _comparison(rows, classify):
    result = _measure(rows, classify)
    result["vold_recall"] = result["per_class"]["vold"]["recall"]
    result["profile_to_other"] = sum(e["prediction"] == "other" for e in result["errors"])
    return result


def _pa1_checks(result, reference):
    """Compare to regex in the same mode. A new time slice is still required."""
    return {
        "accuracy_higher": result["accuracy"] > reference["accuracy"],
        "macro_f1_higher": result["macro_f1"] > reference["macro_f1"],
        "vold_recall_preserved": result["vold_recall"] >= reference["vold_recall"],
        "profile_to_other_not_increased": result["profile_to_other"] <= reference["profile_to_other"],
    }


def _extended_eval(train, test, original, ablated):
    """Use a shared, identifier-aware ablation across all six methods."""
    majority = max(LABELS, key=_counts(train).get)  # LABELS order breaks ties.
    stripped_train = [ablation_names_removed(r, split_identifiers=True) for r in train]
    stripped_test = [ablation_names_removed(r, split_identifiers=True) for r in test]
    if stripped_train != [ablation_names_removed(r) for r in train]:
        ablated, _ = _fit(stripped_train)
    split, _ = _fit(train, split_identifiers=True)
    split_ablated, _ = _fit(stripped_train, split_identifiers=True)
    methods = {}
    for mode in _MODES:
        rows = test if mode == "original" else stripped_test
        base_ml, split_ml = ((ablated, split_ablated) if mode == "ablation_train_and_test"
                             else (original, split))
        classifiers = {
            "regex_baseline": regex_baseline,
            "softmax_v3": base_ml,
            "softmax_v3_split_identifiers": split_ml,
            "regex_plus_majority": _regex_first(lambda row: majority),
            "hybrid_regex_ml": _regex_first(base_ml),
            "hybrid_regex_ml_split_identifiers": _regex_first(split_ml),
        }
        scores = {name: _comparison(rows, classify) for name, classify in classifiers.items()}
        for name, result in scores.items():
            if name != "regex_baseline":
                result["pa1_vs_regex"] = _pa1_checks(result, scores["regex_baseline"])
            methods.setdefault(name, {})[mode] = result
    return {"version": "5.2", "majority_train": majority, "methods": methods}


def _extended_markdown(lines, extended, baseline):
    lines.extend([
        "## v5.2 · Сравнение на одном разбиении",
        "",
        f"Самый частый класс обучения — {extended['majority_train']}. При равенстве частот "
        "используется порядок LABELS. Резервный прогноз применяется только при отказе Regex.",
        "Для всех методов при абляции удалены также имена внутри составных идентификаторов. "
        "У Regex и контроля по частоте обе абляции совпадают, поскольку метки обучения не меняются.",
        "",
        "A1 сравнивает метод с Regex в том же режиме. Требуются рост Accuracy и Macro-F1, "
        "сохранение полноты vold и отсутствие роста числа профильных записей, отнесённых к other. "
        "Это проверка на текущей выборке. Для решения о замене правил нужен новый временной срез.",
    ])
    for mode, title in zip(_MODES, ("Original", "Ablation test", "Ablation train+test"), strict=True):
        lines.append("\n### " + title)
        runs = [(name, variants[mode]) for name, variants in extended["methods"].items()]
        summary = []
        for name, result in runs:
            checks = result.get("pa1_vs_regex")
            verdict = "база" if not checks else ("да" if all(checks.values()) else "нет")
            summary.append((name, result["accuracy"], result["macro_f1"], result["coverage"],
                            result["selective_accuracy"], result["vold_recall"],
                            result["profile_to_other"], verdict))
        _table(lines, ["Метод", "Accuracy", "Macro-F1", "Coverage", "Selective accuracy",
                       "**Recall vold**", "Профиль → other", "A1"], summary)
        _table(lines, ["Метод", *("Recall " + label for label in LABELS), "Ошибки и отказы"],
               [(name, *(result["per_class"][label]["recall"] for label in LABELS),
                 ", ".join(f"{e['cve_id']} ({e['label']} → {e['prediction']})"
                           for e in result["errors"]) or "—") for name, result in runs])
        lines.append("Изменения относительно исходного softmax_v3 в том же режиме. "
                     "Прочерк означает совпадение с исходным прогнозом.")
        changes = []
        for i, old in enumerate(baseline[mode]["predictions"]):
            previous = old["prediction"]
            predictions = [r["predictions"][i]["prediction"] for _, r in runs]
            if any(p != previous for p in predictions):
                changes.append([old["cve_id"], old["label"], previous,
                                *(p if p != previous else None for p in predictions)])
        _table(lines, ["CVE", "Метка", "Исходный прогноз", *(name for name, _ in runs)], changes)


def _table(lines, headers, rows):
    lines.extend(["", "| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)])
    for row in rows:
        lines.append("| " + " | ".join("—" if x is None else str(x) for x in row) + " |")
    lines.append("")


def _markdown(report):
    lines = [
        "# Оценка softmax_v3 на аннотированных CVE",
        "",
        (
            f"Статус **{report['status']}**. В CSV {report['registry_rows']} строк. "
            + ("В строгом режиме CSV служит только для учёта источника. "
               if report["verification_mode"] == "verified_only" else "")
            + f"Режим верификации — {report['verification_mode']}. "
            f"Исключено при проверке (skipped_unverified) — {report['skipped_unverified']}. "
            f"После фильтра получено {report['unique_cves']} уникальных CVE. "
            f"Из-за отсутствия текста или однозначного класса исключено {report['skipped_unlabeled']}."
        ),
        "",
        ("Запрошена стратификация." if report["force_stratified"] else
         f"Приоритет хронологии, минимум тестовых CVE на класс — {report['min_test_per_class']}."),
        "",
        f"SHA-256 нормализованной выборки — «{report['dataset_sha256']}».",
        "",
        "## Распределение классов",
    ]
    _table(
        lines,
        ["Класс", "Всего", "Обучение", "Тест", "До минимума 8"],
        [
            (
                label,
                report["class_distribution"][label],
                report.get("train_distribution", {}).get(label),
                report.get("test_distribution", {}).get(label),
                report["class_shortfall"][label],
            )
            for label in LABELS
        ],
    )
    if report["status"] != "OK":
        lines.append(report["recommendation"])
        return "\n".join(lines) + "\n"

    if "split_fallback_reason" in report:
        lines.extend([f"Причина перехода к стратификации — {report['split_fallback_reason']}", ""])
    results = report["results"]
    runs = [
        ("ML · исходный текст", results["original"]),
        ("ML · удаление имён в тесте", results["ablation_names_removed"]),
        ("ML · удаление имён в обеих частях", results["ablation_train_and_test"]),
        ("Regex · исходный текст", results["regex_baseline"]["original"]),
        ("Regex · удаление имён в тесте", results["regex_baseline"]["ablation_names_removed"]),
    ]
    lines.extend(
        [
            (
                f"Разбиение {report['split_strategy']}, seed {SEED}. Обучение на {report['train_size']} CVE, "
                f"общий тест на {report['test_size']} CVE."
            ),
            "",
            (
                f"Минимум тестовых CVE на класс для хронологического разбиения — {report['min_test_per_class']}. "
                f"Последняя дата обучения — {report['train_last_date']}, первая дата теста — {report['test_first_date']}. "
                "При отсутствии подходящей границы дат для 25–30% тестовых CVE применяется стратификация."
            ),
            "",
            "При абляции имена ФС удаляются из описаний и путей с учётом разделителей внутри идентификаторов.",
            "",
            "## Сравнение методов",
            "",
            (
                "Accuracy и полнота учитывают отказы как ошибки. Selective accuracy рассчитана только "
                "по выданным ответам. Прочерк означает отсутствие таких ответов. "
                "Regex выдаёт класс при единственном уникальном имени и воздерживается в остальных случаях."
            ),
        ]
    )
    _table(
        lines,
        ["Метод", "Accuracy", "Selective accuracy", "Coverage", "Macro-F1"],
        [(name, r["accuracy"], r["selective_accuracy"], r["coverage"], r["macro_f1"]) for name, r in runs],
    )
    for name, result in runs:
        lines.append("### " + name)
        _table(
            lines,
            ["Истинный класс / прогноз", *result["columns"]],
            [[label, *row] for label, row in zip(LABELS, result["confusion_matrix"], strict=True)],
        )
        _table(
            lines,
            ["Класс", "Примеров", "TP", "Precision", "Recall", "F1", "Отказов"],
            [
                [label, *[s[k] for k in ("support", "tp", "precision", "recall", "f1", "abstain")]]
                for label, s in result["per_class"].items()
            ],
        )
    lines.append("## Восемь признаков с наибольшими коэффициентами")
    for key, title in (("top_features", "Исходная модель"), ("top_features_ablated", "Обучение без имён")):
        lines.append("\n### " + title)
        _table(
            lines,
            ["Класс", "Признак (вес)"],
            [
                (label, ", ".join(f"{v['feature']} ({v['weight']})" for v in terms))
                for label, terms in report[key].items()
            ],
        )
    if "extended_eval" in report:
        _extended_markdown(lines, report["extended_eval"], results)
    return "\n".join(lines) + "\n"


def run(out, registry=REGISTRY, extra_json=None, *, min_test_per_class=2,
        stratified=False, require_verified=False, extended_eval=False):
    """Train in memory only and write the same two reports for all support levels."""
    rows, stats = load_dataset(registry, extra_json, require_verified=require_verified)
    canonical = json.dumps(rows, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    distribution = _counts(rows)
    missing = {label: max(0, MIN_SUPPORT - n) for label, n in distribution.items()}
    report = {
        **stats,
        "dataset_sha256": hashlib.sha256(canonical).hexdigest(),
        "registry_sha256": hashlib.sha256(Path(registry).read_bytes()).hexdigest(),
        "annotations_sha256": _annotation_hash(extra_json),
        "force_stratified": stratified,
        "algorithm": "softmax_v3",
        "seed": SEED,
        "class_distribution": distribution,
        "minimum_per_class": MIN_SUPPORT,
        "min_test_per_class": min_test_per_class,
        "class_shortfall": missing,
        "split_strategy": None,
        "train_size": 0,
        "test_size": 0,
        "results": {},
        "top_features": {},
    }
    if any(missing.values()):
        report["status"] = "INSUFFICIENT_CLASS_SUPPORT"
        report["recommendation"] = (
            f"Для оценки требуется дополнительно разметить {sum(missing.values())} уникальных CVE. "
            "Количество по каждому классу приведено в таблице. Используйте явные метки и описания. "
            "До достижения минимума обучение и оценка пропущены."
        )
    else:
        _experiment(rows, report, extended_eval=extended_eval)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    save(out / "real_ml_eval.json", report)
    save(out / "real_ml_eval.md", _markdown(report))
    return report


def main():
    """Run the offline evaluation from the PatchLens module directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=REGISTRY)
    parser.add_argument("--extra-json", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--extended-eval", action="store_true",
                        help="Сравнить шесть методов v5.2 на том же разбиении, включая абляции.")
    parser.add_argument("--require-verified", action="store_true",
                        help="Требовать verified=true даже для одиночного legacy-файла.")
    parser.add_argument("--stratified", action="store_true",
                        help="Использовать стратификацию независимо от дат.")
    parser.add_argument(
        "--min-test-per-class", type=int, choices=(1, 2), default=2,
        help="Минимум тестовых CVE каждого класса для хронологического разбиения (по умолчанию 2).",
    )
    try:
        report = run(**vars(parser.parse_args()))
    except (TypeError, ValueError, OSError, csv.Error) as exc:
        parser.error(str(exc))
    print(report["status"], report["class_distribution"])
    if report["status"] == "OK":
        print(report["split_strategy"], "train", report["train_size"], "test", report["test_size"])
    if "recommendation" in report:
        print(report["recommendation"])


if __name__ == "__main__":
    main()
