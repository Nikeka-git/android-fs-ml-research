# Алия — аудит vold и StorageManagerService

Дата проверки источников: 2026-12-30. Основа — 15 записей из второго этапа; первые три отклонённые MediaProvider/PhotoPicker записи из первого этапа не переносились. Изменялись только документы аудита, не JSON-датасет, модель, обучающие данные, результаты `real-ml-01…05` или quarantine cards.

## Итог

В исходных 15 кандидатах 13 записей относятся к Linux ext4/F2FS, одна — к Samsung StorageManagerService (CVE-2022-27836), одна — к libsysutils. Строка 2 таблицы B исправлена: CVE-2022-1184 относится к ext4. Stable-ссылки в строках 7 и 9 перепроверены по CVE record: указанные в отчёте commits присутствуют в опубликованных fix references; альтернативные стабильные backports также доступны. CWE заполнены по проверенным CVE/NVD records, а `NVD-CWE-noinfo` сохранено там, где NVD не классифицирует слабость. Для CVE-2024-42304 отдельно отмечено, что CWE-392 дано Red Hat, тогда как NVD указывает noinfo. Для CVE-2024-47689 в таблице указана CWE-362 по замечанию ревьюера; NVD классифицирует запись как NVD-CWE-noinfo.

## Поиск замены CVE-2024-20847

Для целевого контура требовались явная связь с vold или StorageManagerService, публичный source-level fix с путём и отсутствие CVE в текущем наборе из 55 карточек.

| Запрос / источник | Подтверждённые результаты | Почему не замена |
|---|---|---|
| OSV: `site:osv.dev/vulnerability "StorageManagerService.java" "CVE-2024"`; повторено для 2023 и 2022 | Android OSV: CVE-2022-20219 (A-224585613); также найдены CVE-2026-45528 (A-504573577) и CVE-2026-45521 (A-491748298, AppFuseBridge/StorageManagerService). | Все найденные Android OSV records уже есть в текущем 55-card dataset; записи 2026 года также вне окна. |
| OSV: `site:osv.dev/vulnerability "platform/system/vold" "2024"`; повторено для 2022/2023. Дополнительно поиск по `"vold"` и CVE years 2022–2024 | CVE-2023-21178 (PUB-A-140762419), с AOSP fix `KeyUtil.cpp`. | Уже в 55-card dataset. Другого подходящего Android OSV result с публичным path-level fix не подтверждено. |
| NVD / Samsung Security Updates: `StorageManagerService`, `Storage Manager Service`, `vold`, 2022–2024; проверены годовые страницы Samsung и совпадения CVE | [CVE-2022-27836](https://nvd.nist.gov/vuln/detail/CVE-2022-27836) (Storage Manager/Service; validation patch), [CVE-2022-39883](https://nvd.nist.gov/vuln/detail/CVE-2022-39883) (StorageManagerService), [CVE-2023-42535](https://nvd.nist.gov/vuln/detail/CVE-2023-42535) (`vold`, OOB write), [CVE-2024-20847](https://nvd.nist.gov/vuln/detail/CVE-2024-20847) (StorageManagerService). Samsung primaries: [2022 archive](https://security.samsungmobile.com/securityUpdate.smsb?year=2022), [November 2023 bulletin](https://security.samsungmobile.com/securityUpdate.smsb?year=2023&month=11), [April 2024 bulletin](https://security.samsungmobile.com/securityUpdate.smsb?year=2024&month=04). | CVE-2022-27836 не найдена в наборе, но у Samsung нет публичного diff/пути. CVE-2022-39883 и CVE-2023-42535 уже есть в 55 карточках. CVE-2024-20847 — исходная карточка; Samsung не публикует source diff/path. |
| Android Security Bulletins: поиск StorageManagerService, vold, IVold, VolumeManager с ограничением по годам 2022–2024; проверка связанных OSV records | Подтверждены Android OSV/CVE CVE-2022-20219 (SMS) и CVE-2023-21178 (vold). | Обе записи уже присутствуют в текущем наборе из 55 карточек. |
| Samsung бюллетень April 2024 + NVD: CVE-2024-20847 | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-20847) прямо указывает StorageManagerService; [Samsung SMR April 2024](https://security.samsungmobile.com/securityUpdate.smsb?year=2024&month=04) — первичный бюллетень; CWE в NVD — NVD-CWE-noinfo. | Исправление заявлено, но публичный source diff/path не обнаружен. |
| Samsung/NVD: CVE-2022-27836 | Прямой Samsung StorageManagerService lead; Samsung сообщает, что patch добавляет validation logic. | Нет публичного diff и изменённого пути, поэтому это не подтверждённая замена с path-level fix. |

Вывод: подтверждённой замены CVE-2024-20847 на дату проверки нет. CVE-2022-27836 — тематически близкий lead, но не проходит критерий публичного исправления с путём. Остальные прямые совпадения либо уже учтены в 55 карточках, либо не имеют публичного path-level fix. Поиск выполнен по указанным запросам и официальным годовым/месячным бюллетеням; это воспроизводимый поиск по индексируемым записям и первоисточникам, а не выгрузка полного API-реестра NVD/OSV. Поэтому вывод ограничен найденными и сверенными публичными записями.

## Карантин

В [tables.md](tables.md) для трёх quarantine CVE добавлены кликабельные ссылки на CVE/OSV, Android/Samsung первоисточники и fixes, где доступны, плюс дата проверки. Содержимое карточек quarantine не менялось.

## Файлы

- [tables.md](tables.md) — таблицы A/B, исправления CWE/path/patch и карантинные источники.
- Исходный `review.docx` в Downloads оставлен без изменений; правки оформлены в Markdown для включения в репозиторий.

