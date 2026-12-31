"""Offline host inventory and opt-in, read-only Android lab checks."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from research_trigger_engine import device_runner as runner
from research_trigger_engine.c_guardrail import check_c_guardrail
from research_trigger_engine.templates import TEMPLATES, VOLD_METADATA_ONLY

MODEL = Path(__file__).resolve().parents[1] / "models/fs.json"
MODEL_SHA256 = "a704be835f9e055edf0c668db0ed004306d8a34bdde18af82b4fb170e1c6c31a"
APIS = ("35", "36")
DISABLED = "skipped_policy_disabled"
AUDIT = runner.REMOTE.rstrip("/")
PROBES = {name: code for name, code in TEMPLATES.items() if name != "vold_mount_policy_probe"}
PROBES["vold_metadata_only"] = VOLD_METADATA_ONLY


def local_path(path):
    return not str(path).replace("\\", "/").startswith("//")


def tool(name):
    # No implicit current-directory search or PATHEXT expansion on Windows.
    filename = name + (".exe" if os.name == "nt" else "")
    for directory in os.get_exec_path():
        if local_path(directory) and Path(directory).is_absolute():
            path = Path(directory) / filename
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
    return None


def wsl_version(enabled, timeout):
    if not enabled:
        return {"status": DISABLED, "executed": False}
    wsl = tool("wsl")
    if not wsl:
        return {"status": "skipped_no_wsl", "executed": False}
    try:
        proc = subprocess.run([wsl, "--exec", "gcc", "--version"], shell=False, timeout=timeout,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "executed": True}
    except OSError:
        return {"status": "FAILED", "executed": False}
    first = proc.stdout.partition(b"\n")[0].strip()
    match = re.fullmatch(rb"gcc(?: \([^\r\n]*\))? ([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2})", first)
    if proc.returncode == 0 and match:
        return {"status": "PASSED", "executed": True, "version": match[1].decode()}
    return {"status": "FAILED", "executed": True}


def host_info(adb, wsl_gcc, timeout):
    present = MODEL.is_file()
    try:
        matches = present and sha256(MODEL.read_bytes()).hexdigest() == MODEL_SHA256
    except OSError:
        matches = False
    return {
        "python_version": ".".join(map(str, sys.version_info[:3])),
        "model_present": present, "model_sha256_match": matches,
        "wsl_gcc": wsl_version(wsl_gcc, timeout), "adb_found": bool(adb),
        "ndk_env": {key: bool(os.getenv(key)) for key in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT")},
    }


def ndk_info(enabled, abi, timeout):
    compiler = runner._find_ndk(None)
    # The runner uses plain clang --target, so check the per-API link stubs
    # directly. A standalone wrapper is neither required nor proof of a build.
    support = {}
    for arch, target in runner.TARGETS.items():
        triple = target.rstrip("0123456789")
        support[arch] = {
            api: bool(compiler) and (
                Path(compiler).parents[1] / "sysroot/usr/lib" / triple / api / "libc.so"
            ).is_file() for api in APIS
        }
    target = runner.TARGETS[abi]
    rows = []
    result = {
        "detected": bool(compiler), "target_abi": abi,
        "api_support": support[abi], "api_support_by_abi": support,
        "runner_compile_api": int(target[len(target.rstrip("0123456789")):]),
        "status": DISABLED if not enabled else "skipped_no_ndk",
        "executed": False, "templates": rows,
    }
    if not enabled or not compiler:
        return result

    with TemporaryDirectory() as tmp:
        for name, code in PROBES.items():
            gate = check_c_guardrail(code, allow_process_example=False)
            approved = gate["status"] == "PASSED" and code in runner.FIXTURES
            status = "BLOCKED_BY_POLICY"
            if approved:
                status = runner.compile_android_probe(
                    code, Path(tmp) / name, target_abi=abi, timeout_sec=timeout, allow_ndk=True)
                if status not in ("PASSED", "FAILED", "skipped_no_ndk", "not_run"):
                    status = "FAILED"
            rows.append({"template": name, "guardrail_passed": approved, "status": status})
    result["executed"] = any(row["status"] in ("PASSED", "FAILED") for row in rows)
    statuses = {row["status"] for row in rows}
    result["status"] = statuses.pop() if len(statuses) == 1 else "FAILED"
    return result


def config_flag(lines, name):
    key = b"CONFIG_" + name
    if key + b"=y" in lines:
        return "available"
    if b"# " + key + b" is not set" in lines or key + b"=n" in lines:
        return "unavailable"
    return "unknown"


def device_info(enabled, adb, timeout):
    result = {
        "status": DISABLED if not enabled else "skipped_no_adb", "executed": False,
        "android_release": None, "sdk": None, "build_type": None, "abi": None,
        "kernel_version": None, "dmesg": {"readable": None, "reason": "not_checked"},
        "kasan": "unknown", "kfence": "unknown",
        "audit_directory": {"exists": None, "accessible": None},
    }
    if not enabled or not adb:
        return result

    # Ignore transport overrides. Only one authorized physical USB device is eligible.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ADB_", "ANDROID_ADB_"))
           and k != "ANDROID_SERIAL"}
    env.update(ADB_MDNS_AUTO_CONNECT="0", ADB_MDNS="0")

    def call(*args, discard=False):
        return subprocess.run(
            [adb, "-H", "127.0.0.1", "-P", "5037", "-d", *args], env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL if discard else subprocess.PIPE,
            stderr=subprocess.DEVNULL, shell=False, timeout=timeout)

    def read(*args):
        proc = call("shell", *args)
        return proc.stdout.strip() if proc.returncode == 0 else b""

    def check(flag):
        rc = call("shell", "test", flag, AUDIT, discard=True).returncode
        if rc not in (0, 1):
            raise OSError("Directory check failed")
        return rc == 0

    try:
        state = call("get-state")
        if state.returncode or state.stdout.strip() != b"device":
            result["status"] = "skipped_no_device"
            return result
        result["executed"] = True
        release = read("getprop", "ro.build.version.release")
        sdk = read("getprop", "ro.build.version.sdk")
        build = read("getprop", "ro.build.type")
        abi = read("getprop", "ro.product.cpu.abi")
        kernel = read("uname", "-r")
        if re.fullmatch(rb"[0-9]{1,2}(?:\.[0-9]{1,2}){0,2}", release):
            result["android_release"] = release.decode()
        if re.fullmatch(rb"[1-9][0-9]{0,2}", sdk):
            result["sdk"] = int(sdk)
        if build in (b"userdebug", b"eng", b"user"):
            result["build_type"] = build.decode()
        if abi in (b"arm64-v8a", b"x86_64", b"armeabi-v7a", b"x86", b"riscv64"):
            result["abi"] = abi.decode()
        # Drop vendor suffixes, build identifiers and all other free text.
        version = re.match(rb"([0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,4})(?:[-+]|$)", kernel)
        if version:
            result["kernel_version"] = version[1].decode()

        try:
            readable = call("shell", "dmesg", discard=True).returncode == 0
            result["dmesg"] = {"readable": readable, "reason": "ok" if readable else "read_failed"}
        except subprocess.TimeoutExpired:
            result["dmesg"] = {"readable": False, "reason": "timeout"}

        try:
            lines = read("zcat", "/proc/config.gz").splitlines()
        except subprocess.TimeoutExpired:
            # Optional kernel metadata must not prevent the directory checks.
            lines = []
        result["kasan"] = config_flag(lines, b"KASAN")
        result["kfence"] = config_flag(lines, b"KFENCE")
        exists = check("-d")
        accessible = exists and not check("-L") and all(check(f) for f in ("-r", "-w", "-x"))
        result["audit_directory"] = {"exists": exists, "accessible": accessible}
        result["status"] = "checked"
    except subprocess.TimeoutExpired:
        result["status"] = "timeout"
    except OSError:
        result["status"] = "error"
    return result


def readiness(host, ndk, device):
    ready, blockers, advice = [], [], []
    ready.append("Python " + host["python_version"])
    if host["model_sha256_match"]:
        ready.append("SHA-256 модели совпадает с эталоном.")
    else:
        blockers.append("Модель отсутствует или SHA-256 не подтверждён.")
    wsl = host["wsl_gcc"]
    if wsl["status"] == "PASSED":
        ready.append("WSL GCC " + wsl["version"])
    elif wsl["status"] != DISABLED:
        advice.append("Проверить установку GCC в WSL.")

    if not ndk["detected"]:
        blockers.append("Clang Android NDK не найден.")
        advice.append("Указать локальный NDK в ANDROID_NDK_HOME или ANDROID_NDK_ROOT.")
    else:
        ready.append("Обнаружен Clang Android NDK.")
        available = [api for api in APIS if ndk["api_support"][api]]
        if available:
            ready.append("Найдены библиотеки NDK для API " + ", ".join(available) + ".")
        if not available or (str(device["sdk"]) in APIS and str(device["sdk"]) not in available):
            blockers.append("Нет библиотек NDK для целевого API и ABI.")
        if len(available) < len(APIS):
            advice.append("Проверить комплектность NDK для обоих API 35 и 36.")
    if ndk["status"] == "PASSED":
        ready.append(f'Сборка всех шаблонов прошла для API {ndk["runner_compile_api"]}.')
    elif ndk["status"] == DISABLED:
        blockers.append("Кросс-сборка отключена политикой.")
        advice.append("Для проверки сборки использовать --allow-ndk при разрешённой политике.")
    elif ndk["detected"]:
        blockers.append("Сборка всех разрешённых шаблонов не подтверждена.")

    if not host["adb_found"]:
        blockers.append("ADB не найден в PATH.")
        advice.append("Добавить локальный Android SDK Platform-Tools в PATH.")
    else:
        ready.append("ADB найден в PATH.")
    if device["status"] == DISABLED:
        blockers.append("Проверка устройства отключена политикой.")
        advice.append("Для проверки одного авторизованного USB-устройства использовать --allow-adb.")
    elif device["status"] == "skipped_no_device":
        blockers.append("Нужен один авторизованный телефон по USB.")
    elif device["status"] in ("error", "timeout"):
        blockers.append("Проверка ADB прервана.")
    elif device["status"] == "checked":
        release = (device["android_release"] or "").split(".")[0]
        if release in ("15", "16") and device["sdk"] == int(release) + 20:
            ready.append(f'Android {release}, SDK {device["sdk"]}.')
        else:
            blockers.append("Не подтверждена пара Android 15 / SDK 35 или Android 16 / SDK 36.")
        if device["abi"] == ndk["target_abi"]:
            ready.append("ABI устройства совпадает с целью сборки.")
        else:
            blockers.append("ABI устройства не подтверждена или отличается от цели сборки.")
        if device["build_type"] == "user":
            advice.append("На сборке user возможны ограничения dmesg. Для стенда предпочтительна userdebug или eng.")
        elif not device["build_type"]:
            blockers.append("Тип сборки не определён.")
        if not device["kernel_version"]:
            blockers.append("Версия ядра не определена.")
        if not device["audit_directory"]["accessible"]:
            blockers.append("Рабочий каталог отсутствует, недоступен или является ссылкой.")
            advice.append(f"Проверить каталог {runner.REMOTE} и права доступа на стенде.")
        if not device["dmesg"]["readable"]:
            advice.append("Чтение dmesg не подтверждено. Видимость диагностики ядра ограничена.")
        if "available" not in (device["kasan"], device["kfence"]):
            advice.append("Уточнить поддержку KASAN или KFENCE в конфигурации ядра.")
    return {"verdict": "NOT_READY" if blockers else "READY", "ready": ready,
            "blockers": blockers, "recommendations": advice}


def collect(*, allow_ndk=False, allow_adb=False, wsl_gcc=False, abi="arm64-v8a", timeout=15):
    runner._limits(abi, timeout)
    ndk_enabled = runner._permitted(allow_ndk, "ALLOW_NDK")
    adb_enabled = runner._permitted(allow_adb, "ALLOW_ADB")
    adb = tool("adb")
    host = host_info(adb, wsl_gcc, timeout)
    ndk = ndk_info(ndk_enabled, abi, timeout)
    device = device_info(adb_enabled, adb, timeout)
    # Section flags refer to local compilation or metadata checks only.
    # No probe is ever delivered or executed on a phone.
    return {
        "schema_version": 1, "mode": "defensive_only", "executed": False,
        "policy": {"allow_ndk": ndk_enabled, "allow_adb": adb_enabled},
        "host": host, "ndk": ndk, "device": device,
        "readiness": readiness(host, ndk, device),
    }


def markdown(report):
    host, ndk, dev = report["host"], report["ndk"], report["device"]
    summary = report["readiness"]
    wsl = host["wsl_gcc"]

    def flag(value):
        return {None: "не проверено", True: "да", False: "нет"}[value]

    rows = [
        ("Python", host["python_version"]),
        ("Модель найдена / SHA-256 совпадает",
         f'{flag(host["model_present"])} / {flag(host["model_sha256_match"])}'),
        ("WSL GCC", wsl.get("version", wsl["status"])),
        ("Clang Android NDK найден", flag(ndk["detected"])),
    ]
    for arch, support in ndk["api_support_by_abi"].items():
        rows.append((f"Библиотеки API 35 / 36 ({arch})", f'{flag(support["35"])} / {flag(support["36"])}'))
    rows.extend([
        ("Целевая ABI", ndk["target_abi"]),
        ("Цель device_runner (runner_compile_api)", ndk["runner_compile_api"]),
        ("Кросс-сборка", ndk["status"]),
        ("ADB найден в PATH", flag(host["adb_found"])),
        ("Проверка USB", dev["status"]),
        ("Android / SDK", f'{dev["android_release"] or "—"} / {dev["sdk"] or "—"}'),
        ("Тип сборки / ABI", f'{dev["build_type"] or "—"} / {dev["abi"] or "—"}'),
        ("Ядро", dev["kernel_version"] or "—"),
        ("Чтение dmesg", f'{flag(dev["dmesg"]["readable"])} ({dev["dmesg"]["reason"]})'),
        ("KASAN / KFENCE", f'{dev["kasan"]} / {dev["kfence"]}'),
        (f'{runner.REMOTE} существует / доступен',
         f'{flag(dev["audit_directory"]["exists"])} / {flag(dev["audit_directory"]["accessible"])}'),
        ("Запуск бинарников на устройстве", "нет"),
    ])
    rows.extend((row["template"], row["status"]) for row in ndk["templates"])
    lines = ["# Готовность лабораторного стенда", "", f'**Итог — {summary["verdict"]}**', "",
             "| Проверка | Результат |", "|---|---|"]
    lines.extend(f"| {name} | {value} |" for name, value in rows)
    lines.extend(["", "Для API 35/36 проверяется только наличие библиотек в sysroot. "
                  f'Цель тестовой сборки device_runner — API {ndk["runner_compile_api"]}.'])
    for key, title in (("ready", "Готово сейчас"), ("blockers", "Блокеры для запуска на Android 15/16"),
                       ("recommendations", "Рекомендации для стенда")):
        lines.extend(["", "## " + title, ""])
        lines.extend("- " + item for item in summary[key] or ["Нет."])
    return "\n".join(lines) + "\n"


def write_reports(out, report):
    if not local_path(out):
        raise ValueError("Local output directory required")
    out.mkdir(parents=True, exist_ok=True)
    files = {"lab_preflight.json": json.dumps(report, ensure_ascii=False, indent=2) + "\n",
             "lab_preflight_report.md": markdown(report)}
    # Replace only these two directory entries. Never follow an existing output link.
    with TemporaryDirectory(dir=out) as tmp:
        for name, data in files.items():
            path = Path(tmp) / name
            path.write_text(data, encoding="utf-8")
            path.replace(out / name)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--allow-ndk", action="store_true", help="Compile approved fixtures locally")
    parser.add_argument("--allow-adb", action="store_true", help="Read USB device metadata only")
    parser.add_argument("--wsl-gcc", action="store_true", help="Read WSL GCC version")
    parser.add_argument("--abi", choices=runner.TARGETS, default="arm64-v8a")
    parser.add_argument("--timeout-sec", type=int, choices=range(1, 31), default=15, metavar="1..30")
    args = parser.parse_args(argv)
    if not local_path(args.out):
        parser.error("Local output directory required")
    try:
        report = collect(allow_ndk=args.allow_ndk, allow_adb=args.allow_adb, wsl_gcc=args.wsl_gcc,
                         abi=args.abi, timeout=args.timeout_sec)
        write_reports(args.out, report)
    except OSError:
        parser.exit(1, "Local preflight I/O failed.\n")
    print(report["readiness"]["verdict"])


if __name__ == "__main__":
    main()
