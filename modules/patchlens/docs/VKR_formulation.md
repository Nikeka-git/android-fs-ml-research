# Оценка тематического классификатора PatchLens

Эксперимент оценивает отнесение текста к одному из пяти классов. При оценке softmax_v3 обучается в памяти. Модель Qwen используется отдельно для инференса. Проверка синтаксиса C99 не подтверждает выполнение программы на Android.

## Состав выборки real-ml-04

В `data/annotations/real_50_cards.json` 55 уникальных карточек, из них 52 с `verified=true`. Имя файла сохранено для совместимости. В карантине (`unverified_placeholder`) три ID — CVE-2023-52497, CVE-2023-42535 и CVE-2026-45531. Во всех 55 карточках `generation_eligible=false`. Набор предназначен для классификации.

| Класс | Всего | Проверено | Карантин | Обучение | Тест |
|---|---:|---:|---:|---:|---:|
| ext4 | 10 | 10 | 0 | 7 | 3 |
| F2FS | 10 | 10 | 0 | 7 | 3 |
| EROFS | 10 | 9 | 1 | 7 | 2 |
| vold | 10 | 8 | 2 | 6 | 2 |
| other | 15 | 15 | 0 | 11 | 4 |
| Итого | 55 | 52 | 3 | 38 | 14 |

### Как определён класс vold

Строка `"vold"` в JSON и интерфейс модели сохранены. В этой версии класс обозначает **подсистему управления томами Android (vold + StorageManagerService)**. [Android описывает совместную роль этих сервисов](https://source.android.com/docs/core/storage/config). Критерий включения — прямое отнесение к демону либо конкретная функция службы управления хранилищем, связанная с томом, режимом монтирования, сведениями о носителе или работой с точкой монтирования через IVold. Одного упоминания службы, каталога или файлов недостаточно.

Прямой POST к `https://api.osv.dev/v1/query` для Android, `platform/system/vold`, вернул одну запись без следующей страницы. Полный список уникальных CVE — [CVE-2023-21178](https://osv.dev/vulnerability/PUB-A-140762419). Этот ID уже был в наборе. Запрос отражает покрытие конкретного пакета в OSV. Он не определяет число исторических CVE Android.

**Сохранены четыре записи демона.** [CVE-2011-1823](https://nvd.nist.gov/vuln/detail/CVE-2011-1823) прямо называет демон. Для [CVE-2018-9445](https://source.android.com/docs/security/bulletin/2018-08-01) и [CVE-2018-9559](https://source.android.com/docs/security/bulletin/2018-12-01) бюллетени Android ссылаются на system/vold. Для CVE-2023-21178 принадлежность KeyUtil.cpp подтверждает Android OSV.

**Возвращена одна запись из other.** [Samsung SVE-2023-2389, CVE-2024-20847](https://security.samsungmobile.com/securityUpdate.smsb?year=2024&month=04) и [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-20847) указывают на чтение сведений о самой SD-карте через StorageManagerService. Это соответствует функциональному критерию учёта носителей. Конкретный метод Samsung, использование DiskInfo, VolumeInfo или IVold в исправлении не подтверждены. Поле path_hints пустое. Унаследованная CWE-284 заменена на unknown, поскольку NVD указывает NVD-CWE-noinfo. Дата этой записи соответствует публикации NVD.

**Добавлены три записи из Android OSV и бюллетеней Android.** В [коде StorageManagerService](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/services/core/java/com/android/server/StorageManagerService.java) проверялась роль функций. Участие файлов в конкретных исправлениях установлено по данным Android OSV.

| ID и источник | Основание для включения |
|---|---|
| [CVE-2022-20219](https://osv.dev/vulnerability/ASB-A-224585613) · [ASB](https://source.android.com/docs/security/bulletin/2022-07-01) | Подготовка пользовательского хранилища для заданного volumeUuid, prepareUserStorage и вызов службы vold. |
| [CVE-2022-20457](https://osv.dev/vulnerability/ASB-A-243924784) · [ASB](https://source.android.com/docs/security/bulletin/2022-11-01) | getMountModeInternal выбирает режим монтирования. Сбой установки приложения является последствием. |
| [CVE-2026-45521](https://osv.dev/vulnerability/ASB-A-491748298) · [ASB](https://source.android.com/docs/security/bulletin/2026/2026-09-01) | OSV называет openProxyFileDescriptor и AppFuseBridge.openFile. Служба обращается к AppFuse по mountId, а доступ к смонтированному AppFuse обслуживает vold. |

**В other оставлены** [CVE-2022-39883](https://security.samsungmobile.com/securityUpdate.smsb?year=2022&month=11) (неуточнённый привилегированный вызов), [CVE-2026-45528](https://osv.dev/vulnerability/ASB-A-504573577) (PendingIntent), [CVE-2024-43089](https://nvd.nist.gov/vuln/detail/CVE-2024-43089) (доступ к файлам в MediaProvider), [CVE-2024-43093](https://nvd.nist.gov/vuln/detail/CVE-2024-43093) (фильтрация путей в ExternalStorageProvider). [CVE-2021-0487](https://osv.dev/vulnerability/ASB-A-174046397) относится к CalendarDebugActivity.java и наложению интерфейса при экспорте календаря (CWE-1021). Удалённые ранее пути vold для неё не восстановлены.

### Текущий real-ml-04

Оба запуска с `--require-verified`, `MIN_SUPPORT=8` и seed 42 завершились с `OK`. Хэш `dataset_sha256` нормализованных данных — `51ca1921e99be12c4324516a3bc95736e2e6ebbfe8c43f5bac245d761c6a8389`.

| Каталог в results/real-ml-04 | Запрос | Фактическая стратегия | Обучение / тест |
|---|---|---|---|
| chronological | --min-test-per-class 1 | stratified, автоматический переход | 38 / 14 |
| stratified | --stratified | stratified, явный запрос | 38 / 14 |

В первом отчёте записано `split_fallback_reason` — «Нет общей границы дат для 5 классов при доле теста 25–30%, минимуме 4 обучающих и 1 тестовых CVE на класс.» Во втором поле отсутствует. ID обучения и теста не пересекаются. Состав разбиения и прогнозы совпадают между запусками. Это один эксперимент, независимой оценки по времени нет.

| Метод | Accuracy | Selective Accuracy | Coverage | Macro-F1 |
|---|---:|---:|---:|---:|
| ML, исходный текст | 0.85714 | 0.85714 | 1.00000 | 0.83111 |
| ML, имена удалены в тесте | 0.71429 | 0.76923 | 0.92857 | 0.71111 |
| ML, имена удалены в обучении и тесте | 0.71429 | 0.76923 | 0.92857 | 0.70444 |
| Regex, исходный текст | 0.71429 | 1.00000 | 0.71429 | 0.80000 |
| Regex, имена удалены в тесте | 0 | не определена | 0 | 0 |

ML дал 12 верных ответов из 14. У regex 10 правильных ответов и 4 отказа. После удаления имён regex не выдал ни одного ответа, поэтому Selective Accuracy не определена. В классе vold модель правильно классифицировала 1 из 2 тестовых записей. Небольшая выборка ограничивает обобщение результата. Прямое сравнение точности с 02 не измеряет улучшение алгоритма, поскольку изменились разметка и состав теста.

**Зависимость от определения класса.** CVE-2024-20847 вошла в обучение. При контрольном возврате только этой метки в other в отдельной копии остаётся 7 проверенных примеров vold и оценщик выдаёт `INSUFFICIENT_CLASS_SUPPORT`. Для четырёх записей непосредственно демона самостоятельных метрик с порогом 8 нет.

## Результаты по версиям

### Учебная проверка synthetic_demo

В `reports/ml_metrics.json` для softmax_v3 при обучении на 60 и проверке на 20 учебных примерах получены Accuracy 0.85, Macro-F1 0.89286, Coverage 0.90. Эти показатели относятся к искусственным данным.

### Архивный real-ml-01

В `results/real-ml-01/chronological/real_ml_eval.json` на первоначальных метках зафиксирована Accuracy 0.92857 (13 из 14), Macro-F1 0.97778. Эти показатели предшествуют пересмотру меток.

### Предварительный real-ml-02

В обоих отчётах `results/real-ml-02/{chronological,stratified}/real_ml_eval.json` фактическая стратегия — `stratified`, 34 примера для обучения и 13 для теста. Получены Accuracy 0.61538 (8 из 13), Macro-F1 0.54333 и Coverage 0.92308. Разбиения совпали. Независимого хронологического результата в этой версии нет. CVE-2021-0487 входила в тест со старой меткой vold.

### Архивный real-ml-03

Оба отчёта `results/real-ml-03/{chronological,stratified}/real_ml_eval.json` имеют статус **INSUFFICIENT_CLASS_SUPPORT**. В режиме `--require-verified` по строгому критерию в класс vold вошли четыре записи демона из требуемых восьми. Указан seed 42. Разбиение не выполнялось, `split_strategy=null`, train/test 0/0, результаты пусты. Причины отката нет, поскольку выбор стратегии ещё не начался. Для исходной модели, двух абляций и двух вариантов regex метрики не вычислялись. Нули размеров выборок не означают нулевую точность.

SHA-256 нормализованных данных — `f7468f644f29dc3d714f6b7dfd8fa7a1253d33acf24a483c479d6ba87eb702d1`.
