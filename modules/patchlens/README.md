# PatchLens для Android Security Bulletin

[Каталог модулей](../README.md) / [Порядок работы с веткой](../../docs/patchlens/BRANCH.md) / [Архитектура](docs/architecture.md) / [Версии](CHANGELOG.md) / [Проверки](docs/verification.md)

Модуль `patchlens` формирует очередь документальной проверки ASB. Балл складывается из веса компонента, давности и явной метки файловой системы. Классификатор предлагает тему ext4, F2FS, EROFS, vold или other. В [real-ml-05](README_package.md) метка vold охватывает подсистему управления томами Android, включая профильные операции StorageManagerService. При недостатке текста он возвращает unknown. Прогноз не меняет очередность.

## Связь с темой ВКР

PatchLens — основной стенд Defensive-Only и ядро ВКР. Публичный контур `asb_audit` разбирает бюллетени, ранжирует CVE и проверяет JSON-сценарии на учебных строках или обезличенных журналах. По умолчанию FastAPI хранит события и результаты в `runtime/`.

**Research Contour** подключается при старте сервера с `PATCHLENS_RESEARCH=1` и ведёт свой журнал в `runtime/research/`. Для выбранной CVE [маршрутизатор](fs_ml/router.py) использует явную метку или прогноз `softmax_v3`. Маршрут определяет набор проверок парсера и профиль read-only пробы C99. Исследовательский API позволяет выбрать профиль C99 и вручную.

В режиме `mock` вердикт `CONFIRMED` означает распознавание маркера в учебном тексте. При импорте журнала результат — `INCONCLUSIVE`. Режим `cuttlefish_stub` обозначает отсутствие подключения. Статус CVE остаётся `REVIEW_REQUIRED`. В этом маршруте API проверка C99 заканчивается анализом исходного текста без линковки, исполнения и подключения к устройству.

## Офлайн-метрики v5

| Компонент | Назначение |
|---|---|
| [patch_diff_collector.py](research_trigger_engine/patch_diff_collector.py) | Разбирает локальные изменения и выдаёт записи по [patch_candidate.schema.json](schemas/patch_candidate.schema.json) с `generation_eligible=false`. |
| [build_patch_messages](research_trigger_engine/prompt_builder.py) и [PATCH_FIXTURE_ONLY](research_trigger_engine/c_guardrail.py) | Проверяют контекст и соответствие фиксированному шаблону. В предварительный просмотр попадают только разрешённые признаки. Ошибки контекста блокируют проверку. |
| [device_runner.py](research_trigger_engine/device_runner.py) | Возвращает [device_run_result.schema.json](schemas/device_run_result.schema.json). В `device` возможны `skipped_no_ndk`, `skipped_no_adb` и `skipped_no_device`. В `mock` всегда `simulated=true` и `executed=false`. |
| [v5_metrics.py](research_trigger_engine/v5_metrics.py) | Считает качество отбора кандидатов, доли допуска и успешных попыток сборки, отдельно считает маркеры для `device` и `mock`. Формат задан [v5_metrics.schema.json](schemas/v5_metrics.schema.json). |

Для расчёта нужны зависимости из `requirements-ci.txt`. Пример из каталога `modules/patchlens/` показывает, как интерпретировать отсутствие наблюдений.

~~~python
from research_trigger_engine.v5_metrics import summarize_v5

report = summarize_v5()
assert report["device_runs"]["device"]["marker_confirmation_rate"] is None
~~~

При наличии данных передайте `candidates`, эталонные пары `gold_relevant_keys`, `guardrail_results` и `device_results`. Пропущенные сборки исключаются из знаменателя. В `notes` указано, сколько попыток симулировалось. [Правила подсчёта](docs/architecture.md#как-читать-показатели-v5) описывают также отказ от классификации и отсутствие разметки.

На этом этапе действовали `ALLOW_NDK=no` и `ALLOW_ADB=no`. В CI для раннера проверены только контракт `mock`, блокировки и статусы `skipped_*`. Кросс-сборка NDK и исполнение на устройстве Android не проводились. Маркеры `mock` относятся к учебным данным.

## Быстрый запуск в Windows

Начните в корне монорепозитория. Команды рассчитаны на PowerShell и Python 3.11 или 3.13. В наборе нет виртуального окружения, весов и полного снимка ASB.

~~~powershell
Set-Location modules/patchlens
python -m venv .venv
$python = ".\.venv\Scripts\python.exe"
& $python -m pip install --only-binary=:all: -r requirements-ci.txt
& $python -m tools.prepare
& $python -m asb_audit data/demo.json --context data/context.demo.json --as-of 2026-12-17 --out results/demo
& $python -m uvicorn asb_audit.web:app --host 127.0.0.1 --port 8000 --no-access-log --no-proxy-headers
~~~

Откройте [локальное приложение](http://127.0.0.1:8000). На демо в очередь попадают пять из шести записей. Для остановки нажмите Ctrl+C. Автономный [HTML](asb_audit/index.html) без сервера поддерживает только базовый аудит. Сервер рассчитан на одного локального оператора, авторизации нет.

## Linux и изолированная установка

~~~sh
cd modules/patchlens
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --only-binary=:all: -r requirements-ci.txt
python -m tools.prepare
python -m asb_audit data/demo.json --as-of 2026-12-17 --no-ml --out results/rules
python -m uvicorn asb_audit.web:app --host 127.0.0.1 --port 8000 --no-access-log --no-proxy-headers
~~~

Для установки без сети на доверенной машине с той же ОС, архитектурой и версией Python заранее выполните `python -m pip download --only-binary=:all: -r requirements-ci.txt -d wheelhouse`. Перенесите проверенный каталог отдельно от Git. В целевой среде вместо установки по сети выполните `python -m pip install --no-index --find-links=wheelhouse -r requirements-ci.txt`. Для обычного сервера достаточно requirements.txt. CLI и подготовка демо используют стандартную библиотеку Python.

## Что создаётся при запуске

- `python -m tools.prepare` читает `data/asb-fields.json`, строит индекс в `build/` и готовит справочную выборку из 60 записей. Команда заново создаёт производные файлы ASB, веса `models/fs.json` и отчёт `reports/ml_metrics.json` по синтетической выборке `data/training.json`.
- Для JSON с контекстом откройте data/bundle.demo.json или локально созданный data/bundle.real.json. Форматы и происхождение описаны в [паспорте данных](data/README.md).
- CLI записывает MVP_REPORT.md и MVP_REPORT.json в --out. Для собственных запусков задавайте отдельный каталог results/. Веб-журнал по умолчанию лежит в runtime/, исследовательский журнал в runtime/research/. Запрещено добавлять эти материалы в Git.
- Договорённости о форматах хранятся в [schemas](schemas/). Итоги тестов фиксируются в PR без исходных журналов. [Результаты и ограничения](docs/verification.md).

## Режимы и тесты

Ветка содержит **151 тест**, включая 10 тестов метрик v5. Для полного прогона подготовьте демо через `python -m tools.prepare` и поместите локальный исторический снимок в `data/asb.json`. При его отсутствии `tools.check` допускает пропуск одного теста исторических данных.

Выполняйте команды проверки из папки модуля после активации окружения. В Windows без активации замените python на `& $python` из первого блока.

~~~sh
python -m pip check
python -m unittest discover -s tests -v
python -m ruff check --no-cache --target-version py311 --select E9,F .
python -m tools.check
~~~

`tools.check` проверяет карточки, карантин, тесты и схемы Draft 2020-12. При наличии `models/fs.json` повторное обучение пишет веса и метрики во временную папку. В чистой копии команда создаёт модель для тестов.

## Офлайн-оценка на размеченных CVE

**Итоговый real-ml-05.** Из 52 проверенных CVE в тест вошли 14. Модель верно классифицировала 12 из 14 (85,71%, Macro-F1 0.83111), Regex — 10 из 14 (71,43%). После удаления имён классов точность ML составила 57,14% только при изменении теста и 50,00% при изменении обучения и теста. Точность Regex после удаления имён равна 0%. Отчёты актуального прогона сохранены без изменений. В real-ml-04 три обучающие карточки содержали пересказы. После замены их текстами NVD при удалении имён классов в тесте число верных ответов снизилось с 10 до 8, при удалении в обучении и тесте — с 10 до 7. В `fs_ml/fs_ml.py` нет разбивки CamelCase, поэтому отдельные слова пересказа могут давать другие признаки. Оба запуска каждой версии используют одно стратифицированное разбиение 38/14 с seed 42 без независимой временной проверки.

Для `description` используем дословное английское значение `value` из `descriptions` при `lang="en"` в NVD API 2.0. Обоснования метки и поясняющие ссылки на код и операции с томами записываем только в `notes`. Снимок от 2026-12-18 применён к CVE-2022-20219, CVE-2022-20457 и CVE-2026-45521. Остальные 52 описания сохранены.

`dataset_sha256` для real-ml-05 — `4e3b353f4ec22d41ba9d8c004d75180e842aab2f0559a01336494966b13f032e`.

Для CVE-2024-20847 (SVE-2023-2389) ссылки ведут на [бюллетень Samsung](https://security.samsungmobile.com/securityUpdate.smsb?year=2024&month=04) и [запись NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-20847). Открытый код исправления по этим ссылкам не подтверждён.

[experiments/eval_real_ml.py](experiments/eval_real_ml.py) обучает тематический классификатор в памяти. Для запуска из `modules/patchlens/` нужны корневой реестр `../../data/exploit_registry.csv` и каталог `data/annotations/`. Поддерживаются одна карточка, массив, словарь по CVE и каталог `data/annotations/`. Для каталога, файлов `*.real.json` и карточек с полями верификации действует строгий режим. Допускаются только `verified: true` со статусом, отличным от `unverified_placeholder`. Канонические JSON-карточки можно хранить в Git после ревью. Локальные дампы и результаты исключены.

У старых аннотаций без этих полей можно явно потребовать проверку флагом `--require-verified`. Для принудительной стратификации есть `--stratified`. В отчёте проверьте `verification_mode`, `skipped_unverified` и `class_shortfall`. Подробности приведены в [описании пакета](README_package.md).

~~~sh
python -m experiments.eval_real_ml --registry ../../data/exploit_registry.csv --extra-json data/annotations --require-verified --stratified --out results/eval-stratified
python -m experiments.eval_real_ml --registry ../../data/exploit_registry.csv --extra-json data/annotations --require-verified --min-test-per-class 1 --out results/eval-time
~~~

Для каждого из пяти классов нужны минимум восемь размеченных CVE с текстом. При нехватке данных отчёт содержит `INSUFFICIENT_CLASS_SUPPORT` и дефицит по классам. При достаточной разметке скрипт ищет общую границу дат, затем при необходимости применяет стратификацию с `seed=42`. Вторая команда допускает один тестовый пример класса при выборе границы. Фактический метод указан в `split_strategy`.

В `real_ml_eval.md` и `real_ml_eval.json` сравните исходную модель, абляцию только теста, абляцию обучения и теста, а также regex до и после абляции. Имена ФС удаляются из описаний и путей, включая части идентификаторов с подчёркиваниями. [Методика и интерпретация](docs/architecture.md#офлайн-оценка-классификатора).

## Research Contour и Qwen

Автор реализовал и обучил `softmax_v3`, разреженную мультиномиальную логистическую регрессию на чистом Python. Веса находятся в `models/fs.json`, вклад ML в `rule-score` равен `0`. `Qwen2.5-Coder-7B-Instruct-abliterated` на `127.0.0.1:1235` — готовая локальная inference-LLM. Автор её не обучал.

Выполните блок в PowerShell из modules/patchlens после установки зависимостей. Пример рассчитан на локальный сервер, который уже загрузил модель. Если в LM Studio модель зарегистрирована под другим именем, подставьте её идентификатор в ASB_LLM_MODEL. Для правил и предпросмотра сервер модели не нужен.

~~~powershell
$env:PATCHLENS_RESEARCH = "1"
$env:ASB_LLM_URL = "http://127.0.0.1:1235/v1/chat/completions"
$env:ASB_LLM_MODEL = "qwen2.5-coder-abliterated"
$env:ASB_LLM_MAX_TOKENS = "1800"
$python = ".\.venv\Scripts\python.exe"
& $python -m uvicorn asb_audit.web:app --host 127.0.0.1 --port 8000 --no-proxy-headers --no-access-log
~~~

Откройте локальную страницу и отметьте Research Contour в инспекторе. Выберите «Правила», сформируйте тесты и запустите проверку. Для демонстрации отказа выберите «Контроль блокировки». Кнопка проверки останется недоступна. В режиме «Предпросмотр» можно прочитать запрос без обращения к модели. После остановки приложения отключите флаг командой `Remove-Item Env:PATCHLENS_RESEARCH`.

Флаг `PATCHLENS_RESEARCH` управляет маршрутами FastAPI. Пакетный эксперимент запускается отдельно. Команда `python -m experiments.research_demo --out results/lab-01` создаёт новый каталог с результатами проверки парсера по правилам. В `<out>/research/comparison.json` записаны режим, фактический источник и результат для каждой пары CVE и учебного журнала.

## Статическая проверка C99

В интерфейсе откройте Research Contour → «Метаданные файла · C99». Выберите автоматический профиль по текущей CVE или один из шести ручных профилей. Панель показывает источник результата, число обращений к модели, пять индикаторов C-Guardrail и SHA-256. Обработку ведёт только исследовательский контур.

Для запроса `artifact_kind="c_probe"` в режиме `rules` стенд берёт встроенный текст. В `llm` и `hybrid` локальная Qwen синтезирует исходный текст для заданного учебного объекта. Модуль `code_extractor.py` извлекает C99, затем `c_guardrail.py` проверяет пять правил. При повторе клиент передаёт коды нарушений. Если попытки исчерпаны, `llm` возвращает блокировку, а `hybrid` использует резервный шаблон. При недоступности сервера оба режима могут дать `fallback`.

Для пакетного сравнения запустите из `modules/patchlens` одну из команд с новым каталогом вывода. Второй вариант использует локальный сервер из раздела выше.

~~~sh
python -m experiments.research_demo --out results/c99-rules-01 --c-probe
python -m experiments.research_demo --out results/c99-qwen-01 --c-probe --local-llm
~~~

Флаг `--c-probe` добавляет к проверкам парсера пять учебных CVE из `data/bundle.demo.json`. С флагом `--local-llm` каждый пример проходит через `rules`, `llm` и `hybrid`. Сравните запрошенный `mode` и фактический `source` в `<out>/research/c_probe_comparison.json`. Строки `fallback` показывают использование резервного шаблона. Для оценки ответов модели отбирайте `local_llm` и `hybrid` и проверяйте `status` и `syntax_check`. Сводка находится в блоке `c_probes` файла `<out>/research/research_metrics.json`.

После допуска компилятор Clang или GCC проверяет текст с `-std=c99 -Wall -Wextra -fsyntax-only`. Для этого нужны совместимые заголовки Linux и компилятор в PATH процесса Python. При отсутствии компилятора результат — `skipped_no_compiler`. В Windows приложение не подключается к WSL автоматически.

В `audit_trail.jsonl` события `c_probe` и `c_probe_verify` связаны по `trigger_id`. Для `dry-run` и `policy_test` сохраняются только метаданные создания. [Пять правил C-Guardrail, исключение для vold и метрики](docs/architecture.md#статические-примеры-c99).

Перед отправкой изменений откройте [CONTRIBUTING](CONTRIBUTING.md).
