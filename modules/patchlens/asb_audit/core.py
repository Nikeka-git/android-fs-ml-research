"""Строгий импорт бюллетеней и воспроизводимый приоритет проверки."""
import json
import re
from datetime import date
from pathlib import Path
from .ml import enrich

MAX_BYTES = 5 * 1024 * 1024
MAX_RECORDS = 25_000
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
WEIGHTS = {"Kernel": 45, "Kernel components": 40, "System": 30, "Media Framework": 25}
FS = ("ext4", "F2FS", "EROFS")
FS_PATTERN = re.compile(r"(?<![a-z0-9])(ext4|f2fs|erofs)(?![a-z0-9])", re.I)
COMPONENT = re.compile(r"^(Kernel components|Media Framework|System|Kernel)(?=$|[\s:/(\[–—-])", re.I)


def read_file(path: Path) -> bytes:
    """Ограничить чтение файла до разбора JSON."""
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Файл больше 5 МиБ.")
    return raw


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Повтор ключа в JSON. Объедините записи CVE в один массив.")
        obj[key] = value
    return obj


def parse_json(raw: bytes) -> dict:
    """Принять только непустой объект UTF-8 без повторных ключей."""
    if len(raw) > MAX_BYTES:
        raise ValueError("Файл больше 5 МиБ.")
    try:
        obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Ожидается корректный JSON в UTF-8.") from exc
    if not isinstance(obj, dict) or not obj or len(obj) > MAX_RECORDS:
        raise ValueError("Нужен объект с 1–25 000 ключей.")
    if any(not CVE.fullmatch(k) for k in obj):
        raise ValueError("Некорректный ключ. Ожидается CVE-YYYY-NNNN.")
    return obj


def iso(value: str) -> date:
    """Разобрать календарную дату строго в формате YYYY-MM-DD."""
    if isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        try:
            return date.fromisoformat(value)
        except ValueError:
            pass
    raise ValueError("Ожидается существующая дата YYYY-MM-DD.")


def parse_asb(raw: bytes) -> dict:
    """Проверить все пары до фильтрации, убрать точные повторы."""
    obj = parse_json(raw)
    count = 0
    result = {}
    for key, entries in obj.items():
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"{key} — нужен непустой массив пар.")
        count += len(entries)
        if count > MAX_RECORDS:
            raise ValueError("Превышен лимит в 25 000 пар.")
        pairs = set()
        for pair in entries:
            if not isinstance(pair, list) or len(pair) != 2:
                raise ValueError(f"{key} — ожидается пара [дата, компонент].")
            day, label = pair
            if not isinstance(label, str) or not label.strip() or len(label) > 180:
                raise ValueError(f"{key} — некорректный компонент.")
            try:
                parsed = iso(day)
            except ValueError as exc:
                raise ValueError(f"{key} — {exc}") from exc
            pairs.add((parsed, " ".join(label.split())))
        result[key] = sorted(pairs)
    return result


def parse_links(raw: bytes) -> dict:
    """Проверить необязательную карту связей CVE с файловыми системами."""
    obj = parse_json(raw)
    for key, values in obj.items():
        if not isinstance(values, list) or not values or any(v not in FS for v in values):
            raise ValueError(f"{key} — допустимы массивы из ext4, F2FS, EROFS.")
    return obj


def identify(label: str) -> tuple[str, list[str]]:
    """Принять точную категорию или категорию с явной пометкой ФС."""
    match = COMPONENT.match(label)
    if not match:
        return "", []
    tail = label[match.end():]
    found = {x.lower() for x in FS_PATTERN.findall(tail)}
    rest = FS_PATTERN.sub("", tail)
    if tail and (not found or re.search(r"[^\s,;:/()\[\]–—_-]", rest)):
        return "", []
    component = next(k for k in WEIGHTS if k.lower() == match[1].lower())
    return component, [f for f in FS if f.lower() in found]


def risk_score(day: date, component: str, filesystems: list[str], as_of: date) -> dict:
    """Вернуть баллы очереди аудита с раскладкой, без оценки эксплуатируемости."""
    age = (as_of - day).days
    if age < 0:
        raise ValueError("Дата записи позже даты среза.")
    freshness = 30 if age <= 90 else 20 if age <= 365 else 10 if age <= 730 else 0
    parts = {"component": WEIGHTS[component], "date": freshness,
             "filesystem": 25 if filesystems else 0}
    return {"score": sum(parts.values()), "parts": parts}


def analyze(raw: bytes, as_of: date, components=None, links_raw: bytes | None = None,
            hints=None, enabled=True) -> dict:
    """Выбрать максимум по реальным парам каждой CVE, сохранив все совпадения."""
    selected = set(WEIGHTS if components is None else components)
    if not selected or not selected.issubset(WEIGHTS):
        raise ValueError("Выберите хотя бы один допустимый компонент.")
    source = parse_asb(raw)
    links = parse_links(links_raw) if links_raw is not None else {}
    future = 0
    rows = []
    for cve, entries in source.items():
        matches = []
        for day, label in entries:
            if day > as_of:
                future += 1
                continue
            component, explicit = identify(label)
            if component not in selected:
                continue
            extra = links.get(cve, [])
            fs = [f for f in FS if f in explicit or f in extra]
            matches.append({"date": day.isoformat(), "component": component,
                            "filesystems": fs, "inline_fs": explicit, "map_fs": sorted(set(extra)),
                            **risk_score(day, component, fs, as_of)})
        if matches:
            matches.sort(key=lambda m: (-m["score"], -date.fromisoformat(m["date"]).toordinal(),
                                       m["component"]))
            rows.append({"cve": cve, **matches[0], "matches": matches})
    rows.sort(key=lambda r: (-r["score"], r["cve"]))
    return enrich({"as_of": as_of.isoformat(), "components": [k for k in WEIGHTS if k in selected],
            "total": len(source), "matched": len(rows), "future_pairs": future,
            "unused_link_ids": len(links.keys() - source.keys()), "rows": rows}, hints, enabled)
