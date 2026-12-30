"""Build patchlens_dataset_pkg.zip preserving the modules/patchlens/ root layout."""
import hashlib
import zipfile
from pathlib import Path

PACKAGE_FILES = (
    "schemas/cve_card.schema.json",
    "scripts/verify_nvd_batch.py",
    "scripts/apply_verification.py",
    "scripts/make_package.py",
    "patches/cve_fixes.json",
    "patches/pipeline_changes.md",
    "patches/unverified_cves.txt",
    "CHECKLIST.md",
    "docs/VKR_formulation.md",
    "README_package.md",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_package(module_root: Path, output_zip: Path) -> None:
    missing = [rel for rel in PACKAGE_FILES if not (module_root / rel).is_file()]
    if missing:
        raise FileNotFoundError(f"Missing package files under {module_root}: {missing}")

    with zipfile.ZipFile(output_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in PACKAGE_FILES:
            src = module_root / rel
            arcname = f"modules/patchlens/{rel}"
            zf.write(src, arcname)

    zip_bytes = output_zip.read_bytes()
    print(f"Built {output_zip} ({len(zip_bytes)} bytes)")
    print(f"Archive SHA-256: {sha256_bytes(zip_bytes)}")
    print("Files:")
    for rel in PACKAGE_FILES:
        data = (module_root / rel).read_bytes()
        print(f"  modules/patchlens/{rel:35s} {len(data):6d} B  {sha256_bytes(data)}")


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    out = Path(__file__).resolve().parents[3] / "patchlens_dataset_pkg.zip"
    build_package(root, out)
