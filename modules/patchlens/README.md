# PatchLens для Android Security Bulletin

[Каталог модулей](../README.md) / [Порядок работы с веткой](../../docs/patchlens/BRANCH.md) / [Версии](CHANGELOG.md) / [Проверки](docs/verification.md)

Модуль `patchlens` формирует очередь документальной проверки ASB. Балл складывается из веса компонента, давности и явной метки файловой системы. Классификатор предлагает тему ext4, F2FS, EROFS, vold или other. При недостатке текста он возвращает unknown. Прогноз не меняет очередность.

## Связь с темой ВКР

PatchLens служит инфраструктурным стендом для исследования Android и ML. В публичном режиме доступны разбор ASB, объяснимый скоринг, JSON-сценарии и анализ обезличенных журналов. Исследовательское ядро Research Contour в данной поставке сравнивает маршрутизацию тестов парсера по теме документа. Сценарии выбирают только готовые случаи. Для проверки используются учебные строки или вручную импортированный текст. Подключения к устройствам, исполнения C-кода и воспроизведения уязвимостей нет.

Сохранённый режим `cuttlefish_stub` сообщает об отсутствии подключения. Вердикт `CONFIRMED` относится к маркеру в учебном тексте, статус самой CVE остаётся `REVIEW_REQUIRED`. Принятый импорт даёт `INCONCLUSIVE`. Результат не подтверждает уязвимость или установку патча. Отдельный проект Research Review и его заявленные 11 тестов в этот импорт не входят.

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

- `python -m tools.prepare` читает 100 строк публичных полей из data/asb-fields.json. Он строит индекс в build/, создаёт производные файлы data/*.real.json для 60 записей и обучает классификаторы по data/training.json. Текущие производные файлы заменяются. Сохраните собственные эксперименты отдельно.
- Для JSON с контекстом откройте data/bundle.demo.json или локально созданный data/bundle.real.json. Форматы и происхождение описаны в [паспорте данных](data/README.md).
- CLI записывает MVP_REPORT.md и MVP_REPORT.json в --out. Для собственных запусков задавайте отдельный каталог results/. Веб-журнал по умолчанию лежит в runtime/, исследовательский журнал в runtime/research/. Запрещено добавлять эти материалы в Git.
- Договорённости о форматах хранятся в [schemas](schemas/). Итоги тестов фиксируются в PR без исходных журналов. [Результаты и ограничения](docs/verification.md).

## Режимы и тесты

По умолчанию Qwen не вызывается. Для локальных испытаний с JSON можно задать ASB_LLM_URL на http://127.0.0.1:1235/v1/chat/completions и ASB_LLM_MODEL с именем зарегистрированной модели. При недоступном сервере проверяйте признак fallback. Для отдельного интерфейса исследования задайте PATCHLENS_RESEARCH=1 до запуска Uvicorn, затем отметьте Research Contour в инспекторе. Удалите переменную и перезапустите процесс для публичного показа. Раздельные каталоги не создают сетевой изоляции.

Выполняйте команды проверки из папки модуля после активации окружения. В Windows без активации замените python на `& $python` из первого блока.

~~~sh
python -m pip check
python -m ruff check --no-cache --target-version py311 --select E9,F .
python -m tools.check
~~~

Последняя команда заново готовит веса и выборку, выполняет unittest и валидирует артефакты для четырёх схем Draft 2020-12. Единственный разрешённый пропуск связан с отсутствием data/asb.json. Для отдельного запуска тестов после подготовки выполните `python -m unittest discover -s tests -v`. Команда `python -m experiments.research_demo --out results/lab-01` создаёт воспроизводимый опыт по правилам в новом каталоге без обращения к модели.

Перед отправкой изменений откройте [CONTRIBUTING](CONTRIBUTING.md).
