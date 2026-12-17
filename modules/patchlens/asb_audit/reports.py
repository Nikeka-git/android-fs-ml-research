"""Единый экспорт CLI и веб-интерфейса."""
import json
from pathlib import Path
from tempfile import NamedTemporaryFile


def markdown(report: dict) -> str:
    """Сформировать читаемую таблицу и справочник уникальных планов."""
    lines = ["# ASB · Очередь проверки", "",
             f"Срез {report['as_of']}. Отобрано {report['matched']} из {report['total']} CVE.",
             "Компоненты — " + ", ".join(report["components"]) + ".",
             f"Пар после даты среза — {report['future_pairs']}. "
             f"Отсутствующих в источнике ключей карты ФС — {report['unused_link_ids']}.", "",
             "Баллы показывают приоритет проверки. Статус всех записей — требуется проверка.",
             "При нескольких совпадениях приведена пара с наибольшим баллом. Все пары есть в JSON.",
             "Прочерк в столбце ФС означает отсутствие данных. Вклад факторов указан в порядке "
             "компонент, дата, ФС.", "",
             "Режим тематической классификации — " + report.get("ml_mode","off") + ". Предположение не меняет метки ФС.", "",
             "| CVE | Tier | Тема | Дата ASB | Компонент | ФС | Балл | Вклад | План | Источник |",
             "|---|---|---|---|---|---|---:|---|---|---|"]
    unique = {}
    for row in report["rows"]:
        p = row["plan"]
        key = (tuple(p["steps"]), p["reason"])
        idx = unique.setdefault(key, len(unique) + 1)
        parts = " + ".join(str(n) for n in row["parts"].values())
        lines.append(f"| {row['cve']} | {row['tier']} | {row['fs_relevance']['label']} | {row['date']} | {row['component']} | "
                     f"{', '.join(row['filesystems']) or '—'} | {row['score']} | "
                     f"{parts} | {idx} | {p['source']} |")
    for (steps, reason), i in unique.items():
        lines.extend(["", f"## План {i}", ""])
        if reason:
            lines.extend([reason, ""])
        lines.extend(f"{j}. {step}" for j, step in enumerate(steps, 1))
    for row in report["rows"]:
        if "base_scenario" in row:
            scenario = row["base_scenario"]
            lines.extend(["",f"## {row['cve']} · сценарий", "",
                          f"{scenario['source']} · {scenario['status']}",
                          "Тесты парсера · " + (", ".join(t["case"] for t in scenario["scenario"]) or "—")])
            if "verification" in row:
                v = row["verification"]
                lines.append(f"{v['sandbox_mode']} · {v['verdict']} · {v['reason']}")
    return "\n".join(lines) + "\n"


def export(report: dict, folder: Path) -> None:
    """Заменять каждый файл только после полной записи временной копии."""
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in [("MVP_REPORT.md", markdown(report)),
                       ("MVP_REPORT.json", json.dumps(report, ensure_ascii=False, indent=2) + "\n")]:
        with NamedTemporaryFile(dir=folder, delete=False, mode="w", encoding="utf-8") as tmp:
            path = Path(tmp.name)
            try:
                tmp.write(text)
                tmp.close()
                path.replace(folder / name)
            finally:
                tmp.close()
                path.unlink(missing_ok=True)
