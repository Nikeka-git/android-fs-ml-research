# PatchLens Dataset Verification Package (`patchlens_dataset_pkg.zip`)

Пакет предназначен для ветки `patchlens/research-contour` репозитория `android-fs-ml-research` (Defensive-Only / Air-Gap). Он не меняет `models/fs.json` и `data/training.json` и не содержит ключей API или секретов.

## Состав пакета (`modules/patchlens/`)
- `schemas/cve_card.schema.json` — полная JSON Schema Draft 2020-12 для карточек CVE.
- `scripts/verify_nvd_batch.py` — пакетная онлайн-верификация CVE через NVD API 2.0 (запускать вне Air-Gap).
- `scripts/apply_verification.py` — офлайн-применение `nvd_verification_dump.json` и `patches/cve_fixes.json` к `data/annotations/*.json` с проверкой `MIN_SUPPORT = 8 x 5 = 40`.
- `scripts/make_package.py` — повторная локальная сборка `patchlens_dataset_pkg.zip` с выводом SHA-256.
- `patches/cve_fixes.json` — 7 правок по итогам ревизии 11 CVE.
- `patches/unverified_cves.txt` — список 39 неверифицированных CVE (`28` train + `11` test из `real-ml-01`).
- `patches/pipeline_changes.md` — инструкции и `grep`-проверки для правок `router.py`, `templates.py`, `eval_real_ml.py`, `.gitignore`, `check_git.py`, `check.py`.
- `CHECKLIST.md` — контрольный список перед финальным `eval_real_ml.py`.
- `docs/VKR_formulation.md` — готовая формулировка для Главы 4 ВКР.

## Как распаковать
Из корня репозитория `android-fs-ml-research`:

```powershell
Expand-Archive -Path .\patchlens_dataset_pkg.zip -DestinationPath . -Force
```

Файлы разложатся напрямую в `modules/patchlens/...`.

Архив содержит инструменты и список ID. Файлы карточек и дамп NVD поставляются отдельно. Повторная сборка через `python scripts/make_package.py` из каталога модуля создаёт ZIP в корне репозитория.

## Порядок запуска

### 1. Онлайн-этап (вне Air-Gap)
```powershell
cd modules\patchlens
$env:NVD_API_KEY = "<ваш-ключ-NVD-или-оставьте-пустым>"
python scripts/verify_nvd_batch.py --input patches/unverified_cves.txt --output nvd_verification_dump.json
```

### 2. Офлайн-этап (в контуре Air-Gap)
Перенесите `nvd_verification_dump.json` в `modules/patchlens/`, примените правки к карточкам в `data/annotations/`:

```powershell
cd modules\patchlens
python scripts/apply_verification.py `
  --dump nvd_verification_dump.json `
  --annotations-dir data/annotations `
  --fixes patches/cve_fixes.json `
  --schema schemas/cve_card.schema.json
```

Вручную подтвердите `description`/`path_hints` для `CVE-2023-52497` (коммит kernel.org) и `path_hints` для `CVE-2026-45531` (AOSP `A-508645975`), затем внесите правки из `patches/pipeline_changes.md`.

### 3. Финальный пересчёт и проверки
```powershell
cd modules\patchlens
python -m experiments.eval_real_ml `
  --registry ../../data/exploit_registry.csv `
  --extra-json data/annotations `
  --min-test-per-class 1 `
  --out results/real-ml-02/chronological

python -m unittest discover -s tests -v
python -m tools.check
cd ../..
python -I modules/patchlens/tools/check_git.py
```
