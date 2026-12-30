"""Read-only evidence adapter. No shells, compilers, emulators or device I/O."""
FIXTURES = {
    "signal": "PATCHLENS_FIXTURE\nKASAN: synthetic diagnostic marker\nCall Trace:",
    "clean": "PATCHLENS_FIXTURE\nSAMPLE_COMPLETE",
    "patched": "PATCHLENS_FIXTURE\nSAMPLE_COMPLETE\nPATCH_ATTESTED_DEMO",
    "ambiguous": "PATCHLENS_FIXTURE\nCall Trace:",
    "error": "",
    "kfence": "KFENCE: synthetic marker",
    "bug": "BUG: synthetic marker",
    "ext4": "EXT4-fs error (demo)",
    "f2fs": "F2FS-fs error (demo)",
    "erofs": "EROFS error (demo)",
}


def collect(mode, fixture="signal", log=""):
    """Accept only synthetic fixtures or an already exported redacted log excerpt."""
    if mode == "mock":
        if fixture not in FIXTURES or log:
            raise ValueError("Выберите один учебный сценарий без внешнего текста.")
        return FIXTURES[fixture]
    if mode == "cuttlefish_stub":
        if log:
            raise ValueError("Для журнала выберите log_import.")
        return ""
    if mode not in ("log_import","cuttlefish"):
        raise ValueError("Неизвестный режим.")
    if not isinstance(log, str) or not log.strip() or len(log.encode("utf-8")) > 65536:
        raise ValueError("Для импорта нужен обезличенный текст журнала до 64 КиБ.")
    return log
