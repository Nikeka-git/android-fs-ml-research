"""CLI — запуск через python -m asb_audit."""
from argparse import ArgumentParser
from datetime import date
from pathlib import Path

from .core import WEIGHTS, analyze, iso, read_file
from .reports import export
from .workflow import Store
from .core import parse_json
from .sandbox_runner import FIXTURES
from experiments.eval_report import write_summary


def main() -> None:
    """Разобрать аргументы, собрать отчёт и напечатать сводку."""
    parser = ArgumentParser(description="Локальный аудит Android Security Bulletin")
    parser.add_argument("asb", type=Path, help="Входной JSON")
    parser.add_argument("--out", type=Path, default=Path("reports"), help="Каталог отчётов")
    parser.add_argument("--component", action="append", choices=WEIGHTS, help="Повторяемый фильтр")
    parser.add_argument("--as-of", default=date.today().isoformat(), help="Дата среза YYYY-MM-DD")
    parser.add_argument("--fs-map", type=Path, help="JSON со связями CVE и ФС")
    parser.add_argument("--llm-top", type=int, choices=range(11), default=0,
                        help="Запросить LLM для первых N результатов, по умолчанию 0")
    parser.add_argument("--prompt", default="", help="Пожелание к выбору шагов, до 300 символов")
    parser.add_argument("--context", type=Path, help="Локальные тематические метаданные")
    parser.add_argument("--no-ml", action="store_true")
    parser.add_argument("--cve", help="Выбрать одну CVE для документальной проверки")
    parser.add_argument("--mode", choices=["rules","dry-run","llm","hybrid"], default="rules")
    parser.add_argument("--dry-run", action="store_true", help="План без вызова модели и проверки")
    parser.add_argument("--sandbox", choices=["mock","cuttlefish","cuttlefish_stub","log_import"])
    parser.add_argument("--fixture", choices=FIXTURES, default="signal")
    parser.add_argument("--log", type=Path, help="Обезличенный импорт, не более 64 КиБ")
    parser.add_argument("--max-iterations",type=int,choices=[1,2,3],default=2)
    args = parser.parse_args()
    try:
        if len(args.prompt) > 300:
            raise ValueError("Ограничьте пожелание 300 символами.")
        if any((args.out / name).resolve() in {p.resolve() for p in (args.asb, args.fs_map, args.context, args.log) if p}
               for name in ("MVP_REPORT.json", "MVP_REPORT.md")):
            raise ValueError("Входной файл совпадает с выходным.")
        if args.mode == "dry-run":
            args.dry_run = True
        if (args.sandbox or args.log) and not args.cve:
            raise ValueError("Нужен --cve для выбора строки.")
        if args.log and args.sandbox not in ("log_import","cuttlefish"):
            raise ValueError("Для импорта нужен --sandbox log_import.")
        hints = parse_json(read_file(args.context)) if args.context else {}
        if any(not isinstance(v,dict) or set(v)-{"description","path_hints","kernel_branch","cwe_class_guess"} for v in hints.values()):
            raise ValueError("Некорректная структура файла --context.")
        raw = read_file(args.asb)
        result = analyze(raw, iso(args.as_of), args.component,
                         read_file(args.fs_map) if args.fs_map else None, hints, not args.no_ml)
        if args.cve and not any(row["cve"] == args.cve for row in result["rows"]):
            raise ValueError("CVE отсутствует в очереди.")
        store = Store(args.out)
        top = 0 if args.dry_run else args.llm_top
        aid = store.prepare(result, raw, top, args.prompt)
        if args.cve:
            plan = store.create(aid, args.cve, "dry-run" if args.dry_run else args.mode, args.prompt, args.max_iterations)
            row = next(r for r in result["rows"] if r["cve"] == args.cve)
            row.update(plan=plan["plan"],base_scenario=plan,base_plan_id=plan["trigger_id"])
            print(plan["guardrail"]["status"], plan["source"], plan["trigger_id"])
            if args.sandbox and not args.dry_run:
                log = read_file(args.log).decode("utf-8-sig") if args.log else ""
                r = store.check(args.cve, plan["trigger_id"], args.sandbox, args.fixture, log)
                row["verification"] = r
                print(r["sandbox_mode"], r["verdict"], r["reason"])
        export(result, args.out)
        write_summary(args.out)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(f"{result['matched']}/{result['total']} CVE. Отчёты в {args.out}")
    fallback = sum(row["plan"]["source"] == "fallback" for row in result["rows"])
    if fallback:
        print(f"Модель не ответила корректно. Резервных планов — {fallback}.")


if __name__ == "__main__":
    main()
