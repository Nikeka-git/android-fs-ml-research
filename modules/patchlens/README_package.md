# PatchLens v4 · комплект воспроизводимости

В релизном ZIP сохранена структура репозитория. Реестр лежит в `data/exploit_registry.csv` на верхнем уровне. Пути ниже отсчитываются от `modules/patchlens/`. Архив содержит текущие отчёты 03. Отчёты 01 и 02 остаются локальными историческими источниками. В корне архива находится `SHA256SUMS.txt`.

## Состав проверенной выборки

В `data/annotations/real_50_cards.json` после пополнения 52 уникальные карточки. Из них 49 отмечены `verified=true`. В карантине три ID со статусом `unverified_placeholder` — CVE-2023-52497, CVE-2023-42535 и CVE-2026-45531. У всех 52 записей `generation_eligible=false`. Верификация для классификации не даёт разрешения на генерацию.

| Класс | Всего | verified=true | Карантин | Не хватает до 8 |
|---|---:|---:|---:|---:|
| ext4 | 10 | 10 | 0 | 0 |
| F2FS | 10 | 10 | 0 | 0 |
| EROFS | 10 | 9 | 1 | 0 |
| vold | 6 | 4 | 2 | 4 |
| other | 16 | 16 | 0 | 0 |

Класс vold требует прямого указания на демон Android в описании или подтверждения компонента `platform/system/vold` по источнику исправления. Упоминание внешнего накопителя и унаследованные пути сами по себе недостаточны.

[CVE-2021-0487](https://nvd.nist.gov/vuln/detail/CVE-2021-0487) относится к CalendarDebugActivity.java и наложению интерфейса при экспорте календаря (CWE-1021). Карточка перенесена в `other`, обе старые подсказки путей удалены, `trigger_class` заменён на `generic_fs_probe`. По описаниям из кэша NVD в `other` перенесены также CVE-2022-39883, CVE-2024-20847 и CVE-2026-45528 (StorageManagerService), CVE-2024-43089 (MediaProvider), CVE-2024-43093 (ExternalStorageProvider). Это решения по тематике классификации. Прямое участие демона в этих записях не подтверждено.

После пересмотра остались [CVE-2011-1823](https://nvd.nist.gov/vuln/detail/CVE-2011-1823) и [CVE-2018-9559](https://source.android.com/docs/security/bulletin/2018-12-01). Добавлены [CVE-2018-9445](https://nvd.nist.gov/vuln/detail/CVE-2018-9445) по [бюллетеню Android](https://source.android.com/docs/security/bulletin/2018-08-01) и [CVE-2023-21178](https://nvd.nist.gov/vuln/detail/CVE-2023-21178) по [записи Android OSV](https://osv.dev/vulnerability/PUB-A-140762419). В трёх описаниях ext4 оставлены заголовки исправлений без команд воспроизведения (CVE-2023-53101, CVE-2024-40955, CVE-2024-49880).

## Результаты по версиям

### Учебная проверка synthetic_demo

В `reports/ml_metrics.json` для softmax_v3 при обучении на 60 и проверке на 20 учебных примерах получены Accuracy 0.85, Macro-F1 0.89286, Coverage 0.90. Эти показатели относятся к искусственным данным.

### Архивный real-ml-01

В `results/real-ml-01/chronological/real_ml_eval.json` на первоначальных метках зафиксирована Accuracy 0.92857 (13 из 14), Macro-F1 0.97778. Эти показатели предшествуют пересмотру меток.

### Предварительный real-ml-02

В обоих отчётах `results/real-ml-02/{chronological,stratified}/real_ml_eval.json` фактическая стратегия — `stratified`, 34 примера для обучения и 13 для теста. Получены Accuracy 0.61538 (8 из 13), Macro-F1 0.54333 и Coverage 0.92308. Разбиения совпали. Независимого хронологического результата в этой версии нет. CVE-2021-0487 входила в тест со старой меткой vold.

### Текущий real-ml-03

Оба отчёта `results/real-ml-03/{chronological,stratified}/real_ml_eval.json` имеют статус **INSUFFICIENT_CLASS_SUPPORT**. При `--require-verified` осталось четыре записи vold при минимуме восемь. Указан seed 42. Разбиение не выполнялось, `split_strategy=null`, train/test 0/0, результаты пусты. Причины отката нет, поскольку выбор стратегии ещё не начался. Для исходной модели, двух абляций и двух вариантов regex метрики не вычислялись. Нули размеров выборок не означают нулевую точность.

SHA-256 нормализованных данных — `f7468f644f29dc3d714f6b7dfd8fa7a1253d33acf24a483c479d6ba87eb702d1`. Для итоговой оценки нужны ещё четыре уникальных подтверждённых примера vold. После дополнения следует повторить оба режима с тем же порогом и проверить фактическую стратегию.

## Как повторить проверку

В распакованной копии установите зависимости из `requirements-ci.txt`, включая `requirements.txt`. Из каталога `modules/patchlens/` выполните команды ниже. Они сохранят новые результаты отдельно от отчётов релиза.

~~~sh
python -m experiments.eval_real_ml --registry ../../data/exploit_registry.csv --extra-json data/annotations --require-verified --min-test-per-class 1 --out results/repeat/chronological
python -m experiments.eval_real_ml --registry ../../data/exploit_registry.csv --extra-json data/annotations --require-verified --stratified --out results/repeat/stratified
python -m tools.check
python -m unittest discover -s tests -v
python -m ruff check --no-cache --target-version py311 --select E9,F .
~~~

Если хронология недостижима при достаточном числе примеров, `split_fallback_reason` попадёт в JSON и объяснение появится в Markdown. При явном запросе стратификации такого поля нет. Для полного исторического теста нужен внешний `data/asb.json` с SHA-256 из `data/README.md`. При его отсутствии допускается один пропуск. В репозитории дополнительно выполните из корня `python -I modules/patchlens/tools/check_git.py`. Эта команда требует Git и индекса.

В `reports/` лежат отдельные протоколы полного запуска, запуска без внешнего снимка и проверки синтаксиса в WSL. Модель `models/fs.json` и исходный `data/training.json` сверены по SHA-256. Исторический `patches/unverified_cves.txt` относится к ранней ревизии. Текущий карантин определяют поля карточек. Скрипт `scripts/make_package.py` собирает отдельный пакет инструментов верификации.
