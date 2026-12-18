# Чек-лист перед финальным прогоном `experiments/eval_real_ml.py`

- [ ] **Все 39 CVE прогнаны через NVD API 2.0 и ASB:** получен `nvd_verification_dump.json` (с `cvssMetricV31 -> cvssMetricV30 -> cvssMetricV2`, проверкой `vulnStatus == "Rejected"`, `nvd_last_modified` и `source_url`), Android CVE сверены с Android Security Bulletin (`asb_date`, `component`, `severity`).
- [ ] **7 правок из `patches/cve_fixes.json` внесены:** `CVE-2023-53838` (`2025-12-09`), `CVE-2023-52497` (`2024-03-01` + ручное подтверждение описания и `path_hints` по коммиту kernel.org), `CVE-2023-42535` (закрытый Samsung SVE -> `verified: false`, `unverified_placeholder`), `CVE-2026-45531` (`2026-09-01` + ручное подтверждение `path_hints` по AOSP `A-508645975`), `CVE-2026-74358` (`kernel_branch: "unknown"`), `CVE-2024-0023` (`2024-01-01`), `CVE-2024-36971` (`2024-08-05`).
- [ ] **Все карточки проходят `Draft202012Validator`** по `schemas/cve_card.schema.json` (включая правило `verified: false -> status: "unverified_placeholder", generation_eligible: false`).
- [ ] **По каждому из 5 классов (`ext4`, `F2FS`, `EROFS`, `vold`, `other`) набрано >= 8 записей с `verified: true`** (`MIN_SUPPORT = 8 x 5 = 40` уникальных верифицированных CVE).
- [ ] **Нет пересечений `cve_id` и полных наборов `word:*` между `train` и `test`**, а при абляции имена ФС удаляются с учётом разделителей внутри составных идентификаторов.
- [ ] **Файлы `models/fs.json` и `data/training.json` не изменились** (контрольные суммы SHA-256 совпадают с базовой веткой, вклад ML в `rule-score` равен 0).
- [ ] **Все проверки пройдены с `OK`:** `python -m unittest discover -s tests -v`, `python -m tools.check`, `python -I modules/patchlens/tools/check_git.py` и `ruff`. Проверку Git выполняйте из корня репозитория.
