# Правки pipeline для интеграции верифицированных карточек CVE

Ниже перечислены точечные изменения в `modules/patchlens/` для устранения конфликта имён (`fs_label_source` vs `route_source`), согласования `trigger_class`/`race_capable`, фильтрации `verified: false` и включения валидации JSON Schema в CI.

---

## 1. `modules/patchlens/fs_ml/router.py`
- **Что изменить:**
  1. Добавить поле `route_source` (`explicit | ml | abstain`) в возвращаемый словарь `route_cve()` (сохранить `fs_source` только как временный алиас для обратной совместимости схем v3.2).
  2. Для ветки `label == "other"` и `component in ("Kernel", "Kernel components")` добавить исключение по не-VFS `subcomponent`/`path_hints` (`Network`, `Bluetooth`, `Media`, `net/`, `drivers/media/`): направлять такие CVE в `generic_log` (`generic_fs_probe`), а `kernel_log` (`vfs_boundary_probe`) оставлять для VFS/procfs/LSM.
  3. Вычислять `race_capable` из флага карточки или признаков гонки (`race`, `toctou`, `concurrent`) вместо константы `False`.
- **Зачем:** Устраняет конфликт имён `fs_source` с карточкой, исправляет маршрутизацию сетевых/медиа CVE ядра (например, `CVE-2024-36971`) и включает выбор race/non-race шаблона для `vold`.
- **Команда проверки `grep`:**
  ```bash
  grep -nE "def route_cve|fs_source|route_source|race_capable|CLASSES" modules/patchlens/fs_ml/router.py
  ```

## 2. `modules/patchlens/research_trigger_engine/templates.py` и `llm_client.py`
- **Что изменить:**
  1. В `templates.py` добавить non-race read-only шаблон для `vold` (без `fork()`/`execve()`, только `open(..., O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` + `fstat`/`fstatfs` в `/data/local/tmp/audit/vold_mount_check`).
  2. В `llm_client.py` выбирать между конкурентным шаблоном `vold` (`fork`/`execve("/system/bin/true")`/`waitpid`) и non-race read-only шаблоном строго по `route.get("race_capable")`.
- **Зачем:** Согласует карточки `vold` с `race_capable: false`, не допуская лишнего порождения процессов там, где гонка не требуется.
- **Команда проверки `grep`:**
  ```bash
  grep -nE "vold_mount_policy_probe|resolve_template_name|race_capable" modules/patchlens/research_trigger_engine/templates.py modules/patchlens/research_trigger_engine/llm_client.py
  ```

## 3. `modules/patchlens/experiments/eval_real_ml.py`
- **Что изменить:**
  1. Расширить `_annotations()` поддержкой каталога `data/annotations/*.json` (помимо одного файла `--extra-json`).
  2. Добавить алиасы полей карточки: `asb_date` -> `date`, `fs_relevance` -> `label`, `cwe` -> `cwe_class_guess`.
  3. Ввести жёсткий фильтр: пропускать в `train`/`test` только карточки с `verified is True` и `status != "unverified_placeholder"`; остальные учитывать в `skipped_unverified`.
- **Зачем:** Гарантирует, что карантинные и неверифицированные карточки никогда не попадут в обучение, тестирование и ablation-эксперимент.
- **Команда проверки `grep`:**
  ```bash
  grep -nE "def _annotations|def _normalize|verified|skipped_unverified" modules/patchlens/experiments/eval_real_ml.py
  ```

## 4. `modules/patchlens/.gitignore`
- **Что изменить:** После правила `/data/*` добавить явные исключения:
  ```gitignore
  !/data/annotations/
  !/data/annotations/*.json
  ```
- **Зачем:** Разрешает версионировать верифицированные карточки в Git, сохраняя игнорирование локальных дампов и сырых файлов (`asb.json`, `*.real.json`).
- **Команда проверки `grep`:**
  ```bash
  grep -nE "/data/\*|annotations" modules/patchlens/.gitignore
  ```

## 5. `modules/patchlens/tools/check_git.py`
- **Что изменить:** В функции `allowed()` разрешить отслеживаемые файлы вида `data/annotations/*.json` при сохранении всех проверок безопасности `RULES` (отсутствие секретов, токенов, e-mail и локальных путей).
- **Зачем:** Без этой правки CI-джоба `policy` в `.github/workflows/patchlens.yml` отклонит коммит с карточками в `data/annotations/`.
- **Команда проверки `grep`:**
  ```bash
  grep -nE "def allowed|DATA =|annotations" modules/patchlens/tools/check_git.py
  ```

## 6. `modules/patchlens/tools/check.py` (и CI `.github/workflows/patchlens.yml`)
- **Что изменить:**
  1. Подключить `schemas/cve_card.schema.json` и прогонять все карточки из `data/annotations/*.json` через `Draft202012Validator`.
  2. Добавить проверку-утверждение, что `eval_real_ml.py` исключает карточки с `verified: false` из `train`/`test`.
- **Зачем:** Автоматически гарантирует валидность датасета и соблюдение правила карантина на каждом PR в матрице CI (Ubuntu/Windows, Python 3.11/3.13).
- **Команда проверки `grep`:**
  ```bash
  grep -nE "Draft202012Validator|cve_card\.schema\.json|tools\.check" modules/patchlens/tools/check.py .github/workflows/patchlens.yml
  ```
