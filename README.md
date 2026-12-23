<p align="center"><img src="docs/assets/research-banner.svg" width="100%" alt="Android FS · ML Research — дипломный проект Astana IT University"></p>

<p align="center">
  <a href="docs/project-scope.md"><b>О проекте</b></a> ·
  <a href="ROADMAP.md"><b>Дорожная карта</b></a> ·
  <a href="#результаты-patchlens"><b>Результаты</b></a> ·
  <a href="docs/architecture.md"><b>Архитектура</b></a> ·
  <a href="docs/README.md#материалы-для-защиты"><b>Отчёты</b></a> ·
  <a href="#команда"><b>Команда</b></a>
</p>

**Разработка модуля генерации эксплойтов для различных файловых систем ОС Android с применением методов машинного обучения**

*Development of a Machine Learning-Based Exploit Generation Module for Various Android OS File Systems*

В исследовательской ветке команда разрабатывает [PatchLens](https://github.com/Nikeka-git/android-fs-ml-research/tree/patchlens/research-contour/modules/patchlens). Прототип обрабатывает бюллетени безопасности Android, классифицирует описания уязвимостей и проверяет учебные диагностические примеры.

## Результаты PatchLens

Можно ли по описанию опубликованной уязвимости (CVE) определить, к какой файловой системе или подсистеме хранения она относится? В эксперименте [`real-ml-05`](https://github.com/Nikeka-git/android-fs-ml-research/blob/c2ecc965d11e5dd47b459c20b88a37d38d86f05f/modules/patchlens/docs/VKR_formulation.md) команда сравнила классификатор `softmax_v3` с поиском по регулярным выражениям (Regex).

Из [55 карточек](https://github.com/Nikeka-git/android-fs-ml-research/blob/c2ecc965d11e5dd47b459c20b88a37d38d86f05f/modules/patchlens/data/annotations/real_50_cards.json) в эксперимент вошли **52 проверенные записи**. Для обучения использовали **38** описаний, для теста — **14**. Модель выбирала одну из пяти меток — `ext4`, `F2FS`, `EROFS`, `vold` или `other`.

| Метод | Верных ответов | Точность | Macro-F1 |
|:---|---:|---:|---:|
| **Классификатор** | **12 из 14** | **85,71 %** | **0,831** |
| Регулярные выражения | 10 из 14 | 71,43 % | 0,800 |

Без названий классов в тестовых описаниях модель дала **8 верных ответов из 14**. После удаления названий из обеих выборок осталось **7 верных ответов из 14**. Все сравнения проведены на одном разбиении данных.

> [!IMPORTANT]
> Точность показывает, как часто модель верно определяет тему текста. По этому эксперименту нельзя судить об уязвимости конкретного устройства или об успешности генерации и выполнения эксплойтов.

[Методика и результаты](https://github.com/Nikeka-git/android-fs-ml-research/blob/c2ecc965d11e5dd47b459c20b88a37d38d86f05f/modules/patchlens/docs/VKR_formulation.md) · [Состав выборки](https://github.com/Nikeka-git/android-fs-ml-research/blob/c2ecc965d11e5dd47b459c20b88a37d38d86f05f/modules/patchlens/README_package.md) · [Изменения в PR №27](https://github.com/Nikeka-git/android-fs-ml-research/pull/27)

## Материалы проекта

| Раздел | Содержание |
|:---|:---|
| [**PatchLens · журнал изменений**](https://github.com/Nikeka-git/android-fs-ml-research/blob/c2ecc965d11e5dd47b459c20b88a37d38d86f05f/modules/patchlens/CHANGELOG.md) | Этапы разработки и ограничения проверок в версии v5 |
| [**Binder Diagnostics**](modules/binder-diagnostics/README.md) | Прототип Android на Kotlin и C++ с локальной симуляцией работы Binder |
| [**Архив исследования**](modules/android-poc-research/README.md) | [Индекс 204 исходных текстов](evidence/imports/android-poc-research/FILE_INDEX.csv) с указанием происхождения и контрольных сумм |
| [**Данные первой апробации**](data/README.md) | [12 диагностических текстов](data/diagnostic-texts/manifest.json) и [методика оценки](docs/research/evaluation-methodology.md) |
| [**Отчёт первого периода · PDF**](docs/report/SE-2421_Tsybus_ProbPeriod1.pdf) | [Комплект от 24 октября 2026 года](docs/submission.md) и [исходный текст отчёта](docs/report/sources/consolidated-report-content.json) |

<details>
<summary><b>Как проверить происхождение материалов</b></summary>

Из корня полной копии репозитория запустите проверку на Python 3.12 или новее. Дополнительные пакеты не требуются.

```bash
python tools/verify_research_sources.py
```

Для сверки 12 публичных текстов по HTTPS добавьте флаг `--fetch`. Скрипт сравнивает размеры файлов и контрольные суммы SHA-256 без исполнения исходных текстов. [Реестр подтверждений](evidence/README.md) описывает границы проверки.

</details>

## Команда

Научный руководитель — **Zhaksylyk Kozhakhmet**.

| Участник | Группа | Вклад |
|:---|:---|:---|
| [Tsybus Nikita Valentinovich](https://github.com/Nikeka-git) | SE-2421 | Техническое руководство, архитектура и [прототип](https://github.com/Nikeka-git/android-fs-ml-research/commit/b23517afda69fdb3d9a937e5c2eb024060d95202) |
| [Kassymgali Bakytzhan Zhenisuly](https://github.com/Kerey404) | SE-2421 | [Подготовка данных и методика оценки](https://github.com/Nikeka-git/android-fs-ml-research/pull/21), [оформление репозитория](https://github.com/Nikeka-git/android-fs-ml-research/pull/22) |
| [Galidullaeva Aliya Khantanirovna](https://github.com/aliiyaaa) | SE-2407 | [Аналитический обзор](docs/analytics.pdf) и оформление результатов |

[Подтверждения вклада](docs/team.md) · [Документация](docs/README.md) · [Каталог модулей](modules/README.md) · [Задачи](https://github.com/Nikeka-git/android-fs-ml-research/issues) · [Правила участия](CONTRIBUTING.md)
