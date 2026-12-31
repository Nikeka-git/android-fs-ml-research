"""Offline contracts for lab inventory, gated compilation and USB metadata."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from experiments import lab_preflight as lab
from tools import check_git


class LabPreflightTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.model = self.root / "model"
        self.model.write_bytes(b"sample")
        self.enterContext(patch.object(lab, "MODEL", self.model))
        self.enterContext(patch.object(lab, "MODEL_SHA256", sha256(b"sample").hexdigest()))
        self.enterContext(patch.dict(os.environ))
        for key in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "ALLOW_NDK", "ALLOW_ADB"):
            os.environ.pop(key, None)
        for name in ("socket.socket.connect", "socket.getaddrinfo", "socket.create_connection",
                     "subprocess.Popen", "research_trigger_engine.device_runner.run_device_probe"):
            self.enterContext(patch(name, side_effect=AssertionError("Unexpected external operation")))
        self.find_tool = lab.tool
        self.which = self.enterContext(patch.object(lab, "tool", return_value=None))
        self.run = self.enterContext(patch("subprocess.run", side_effect=AssertionError("Unexpected command")))
        self.responses = {
            ("get-state",): b"device\n",
            ("shell", "getprop", "ro.build.version.release"): b"16",
            ("shell", "getprop", "ro.build.version.sdk"): b"36",
            ("shell", "getprop", "ro.build.type"): b"userdebug",
            ("shell", "getprop", "ro.product.cpu.abi"): b"arm64-v8a",
            ("shell", "uname", "-r"): b"6.12.3-android16-vendor",
            ("shell", "dmesg"): 0,
            ("shell", "zcat", "/proc/config.gz"): b"CONFIG_KASAN=y\n# CONFIG_KFENCE is not set\n",
            **{("shell", "test", flag, lab.AUDIT): int(flag == "-L")
               for flag in ("-d", "-L", "-r", "-w", "-x")},
        }

    def bridge(self, args, **kwargs):
        self.assertEqual(args[:6], ["bridge", "-H", "127.0.0.1", "-P", "5037", "-d"])
        self.assertIs(kwargs["shell"], False)
        self.assertEqual(kwargs["timeout"], 15)
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
        for key in ("ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_ADDRESS", "ANDROID_SERIAL"):
            self.assertNotIn(key, kwargs["env"])
        command = tuple(args[6:])
        self.assertIn(command, self.responses)
        if command == ("shell", "dmesg"):
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
        response = self.responses[command]
        if isinstance(response, Exception):
            raise response
        if isinstance(response, int):
            return subprocess.CompletedProcess(args, response)
        return subprocess.CompletedProcess(args, 0, response)

    def usb(self):
        self.which.return_value = "bridge"
        self.run.side_effect = self.bridge
        return lab.collect(allow_adb=True)

    def ndk(self, env="ANDROID_NDK_HOME"):
        os.environ[env] = str(self.root)
        host = {"win32": "windows", "darwin": "darwin", "linux": "linux"}[sys.platform]
        base = self.root / "toolchains/llvm/prebuilt" / (host + "-x86_64")
        clang = base / "bin" / ("clang.exe" if os.name == "nt" else "clang")
        clang.parent.mkdir(parents=True)
        clang.touch(mode=0o755)
        for triple, api in (("aarch64-linux-android", "36"), ("x86_64-linux-android", "35")):
            stub = base / "sysroot/usr/lib" / triple / api / "libc.so"
            stub.parent.mkdir(parents=True)
            stub.touch()

    def test_default_policy_and_python(self):
        self.ndk()
        self.which.return_value = "bridge"
        os.environ.update(ALLOW_NDK="yes", ALLOW_ADB="yes")
        report = lab.collect()
        self.assertEqual(report["host"]["python_version"], ".".join(map(str, sys.version_info[:3])))
        self.assertTrue(report["host"]["model_sha256_match"])
        self.assertTrue(report["host"]["adb_found"])
        self.assertFalse(report["executed"])
        for section in (report["ndk"], report["device"], report["host"]["wsl_gcc"]):
            self.assertEqual(section["status"], "skipped_policy_disabled")
            self.assertFalse(section["executed"])
        self.run.assert_not_called()

    def test_explicit_denials_override_flags(self):
        self.ndk()
        self.which.return_value = "bridge"
        os.environ.update(ALLOW_ADB="no", ALLOW_NDK="no")
        report = lab.collect(allow_adb=True, allow_ndk=True)
        for section in ("ndk", "device"):
            self.assertEqual(report[section]["status"], lab.DISABLED)
            self.assertFalse(report[section]["executed"])
        self.run.assert_not_called()

    def test_model_missing_or_different(self):
        self.model.write_bytes(b"other")
        for present in (True, False):
            if not present:
                self.model.unlink()
            report = lab.collect()
            self.assertEqual(report["host"]["model_present"], present)
            self.assertFalse(report["host"]["model_sha256_match"])
            self.assertIn("SHA-256", " ".join(report["readiness"]["blockers"]))

    def test_only_local_path_and_exact_executable(self):
        with patch("os.get_exec_path", return_value=["", ".", "//invalid/share", str(self.root)]):
            (self.root / "adb.cmd").touch(mode=0o755)
            self.assertIsNone(self.find_tool("adb"))
            binary = self.root / ("adb.exe" if os.name == "nt" else "adb")
            binary.touch(mode=0o755)
            self.assertEqual(self.find_tool("adb"), str(binary))

    def test_missing_tools(self):
        os.environ["ANDROID_NDK_ROOT"] = str(self.root)
        report = lab.collect(allow_adb=True, allow_ndk=True, wsl_gcc=True)
        self.assertTrue(report["host"]["ndk_env"]["ANDROID_NDK_ROOT"])
        for section, status in ((report["ndk"], "skipped_no_ndk"), (report["device"], "skipped_no_adb"),
                                (report["host"]["wsl_gcc"], "skipped_no_wsl")):
            self.assertEqual(section["status"], status)
            self.assertFalse(section["executed"])
        self.run.assert_not_called()

    def test_wsl_version_only(self):
        self.which.return_value = "wsl"
        self.run.side_effect = None
        self.run.return_value = subprocess.CompletedProcess([], 0, b"gcc (Debian 12.2.0) 12.2.0\nextra")
        result = lab.collect(wsl_gcc=True, timeout=4)["host"]["wsl_gcc"]
        self.assertEqual(result["version"], "12.2.0")
        self.run.assert_called_once_with(["wsl", "--exec", "gcc", "--version"], shell=False, timeout=4,
                                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.DEVNULL)

    def test_wsl_errors(self):
        self.which.return_value = "wsl"
        self.run.side_effect = [subprocess.TimeoutExpired([], 2), OSError(), subprocess.CompletedProcess([], 1, b"")]
        for expected in ("timeout", "FAILED", "FAILED"):
            self.assertEqual(lab.wsl_version(True, 2)["status"], expected)

    def test_both_abis_independent_of_runner_target(self):
        self.ndk("ANDROID_NDK_ROOT")
        os.environ["ANDROID_NDK_HOME"] = "relative"
        for arch, expected in (("arm64-v8a", {"35": False, "36": True}),
                               ("x86_64", {"35": True, "36": False})):
            ndk = lab.collect(abi=arch)["ndk"]
            self.assertTrue(ndk["detected"])
            self.assertEqual(ndk["api_support"], expected)
            self.assertEqual(ndk["runner_compile_api"], 24)
            self.assertFalse(ndk["executed"])

    def test_runner_compiles_only_safe_templates_and_removes_outputs(self):
        self.ndk()
        outputs, sources = [], set()

        def fake_compile(args, **kwargs):
            self.assertEqual(args[1:3], ["--target=x86_64-linux-android24", "-std=c99"])
            self.assertIs(kwargs["shell"], False)
            self.assertEqual(kwargs["timeout"], 7)
            sources.add(kwargs["input"].decode())
            path = Path(args[-1])
            self.assertFalse(path.exists())
            path.write_bytes(b"sample")
            outputs.append(path)
            return subprocess.CompletedProcess(args, 0)

        self.run.side_effect = fake_compile
        ndk = lab.collect(allow_ndk=True, abi="x86_64", timeout=7)["ndk"]
        self.assertEqual(ndk["status"], "PASSED")
        self.assertTrue(ndk["executed"])
        self.assertEqual(sources, lab.runner.FIXTURES)
        self.assertEqual(len(outputs), 6)
        self.assertTrue(all(not p.parent.exists() for p in outputs))
        self.assertEqual(len(ndk["templates"]), 6)

    def test_guardrail_denies_before_compilation(self):
        self.ndk()
        with (patch.object(lab, "check_c_guardrail", return_value={"status": "BLOCKED_BY_POLICY"}),
              patch.object(lab.runner, "compile_android_probe") as compile_probe):
            ndk = lab.collect(allow_ndk=True)["ndk"]
        compile_probe.assert_not_called()
        self.assertFalse(ndk["executed"])
        self.assertEqual(ndk["status"], "BLOCKED_BY_POLICY")

    def test_compiler_failure_or_timeout(self):
        self.ndk()
        self.run.side_effect = [subprocess.CompletedProcess([], 1), subprocess.TimeoutExpired([], 1)] * 3
        ndk = lab.collect(allow_ndk=True)["ndk"]
        self.assertEqual(ndk["status"], "FAILED")
        self.assertTrue(all(t["status"] == "FAILED" for t in ndk["templates"]))
        for call in self.run.call_args_list:
            self.assertFalse(Path(call.args[0][-1]).parent.exists())

    def test_no_authorized_device(self):
        for state in (b"unauthorized", b"offline", 1):
            self.responses[("get-state",)] = state
            device = self.usb()["device"]
            self.assertEqual(device["status"], "skipped_no_device")
            self.assertFalse(device["executed"])
        self.assertEqual(self.run.call_count, 3)

    def test_usb_transport_failures(self):
        for error, expected in ((OSError(), "error"), (subprocess.TimeoutExpired([], 1), "timeout")):
            self.responses[("get-state",)] = error
            dev = self.usb()["device"]
            self.assertEqual(dev["status"], expected)
            self.assertFalse(dev["executed"])
        self.responses[("get-state",)] = b"device"
        self.responses[("shell", "uname", "-r")] = OSError()
        report = self.usb()
        self.assertEqual(report["readiness"]["verdict"], "NOT_READY")

    def test_ready_android_16_usb_only(self):
        self.ndk()
        os.environ.update(ADB_SERVER_SOCKET="ignored", ANDROID_SERIAL="ignored", ANDROID_ADB_SERVER_ADDRESS="ignored")
        self.which.return_value = "bridge"
        self.run.side_effect = self.bridge
        with patch.object(lab.runner, "compile_android_probe", return_value="PASSED"):
            report = lab.collect(allow_adb=True, allow_ndk=True)
        self.assertFalse(report["executed"])
        self.assertEqual(report["readiness"]["verdict"], "READY")
        dev = report["device"]
        self.assertEqual(dev["status"], "checked")
        self.assertEqual(dev["kernel_version"], "6.12.3")
        self.assertEqual(dev["kasan"], "available")
        self.assertEqual(dev["kfence"], "unavailable")
        self.assertTrue(dev["dmesg"]["readable"])
        self.assertTrue(dev["audit_directory"]["accessible"])

    def test_android_15_eng_and_abi_mismatch(self):
        self.responses.update({
            ("shell", "getprop", "ro.build.version.release"): b"15",
            ("shell", "getprop", "ro.build.version.sdk"): b"35",
            ("shell", "getprop", "ro.build.type"): b"eng",
            ("shell", "getprop", "ro.product.cpu.abi"): b"x86_64",
        })
        report = self.usb()
        self.assertEqual(report["device"]["build_type"], "eng")
        self.assertIn("Android 15, SDK 35.", report["readiness"]["ready"])
        self.assertIn("ABI", " ".join(report["readiness"]["blockers"]))

    def test_unsupported_android_pair(self):
        self.responses["shell", "getprop", "ro.build.version.sdk"] = b"34"
        self.assertIn("SDK 35", " ".join(self.usb()["readiness"]["blockers"]))

    def test_user_restricted_logs_and_config(self):
        self.responses["shell", "getprop", "ro.build.type"] = b"user"
        self.responses["shell", "dmesg"] = 1
        self.responses["shell", "zcat", "/proc/config.gz"] = 1
        report = self.usb()
        device = report["device"]
        self.assertEqual(device["dmesg"], {"readable": False, "reason": "read_failed"})
        self.assertEqual((device["kasan"], device["kfence"]), ("unknown", "unknown"))
        self.assertIn("userdebug", " ".join(report["readiness"]["recommendations"]))

    def test_dmesg_timeout_and_exact_config_symbols(self):
        self.responses["shell", "dmesg"] = subprocess.TimeoutExpired([], 1)
        self.responses["shell", "zcat", "/proc/config.gz"] = b"CONFIG_KASAN_GENERIC=y\nCONFIG_KFENCE=y"
        device = self.usb()["device"]
        self.assertEqual(device["dmesg"], {"readable": False, "reason": "timeout"})
        self.assertEqual((device["kasan"], device["kfence"]), ("unknown", "available"))

    def test_config_timeout_preserves_directory_check(self):
        self.responses["shell", "zcat", "/proc/config.gz"] = subprocess.TimeoutExpired([], 1)
        device = self.usb()["device"]
        self.assertEqual((device["kasan"], device["kfence"]), ("unknown", "unknown"))
        self.assertTrue(device["audit_directory"]["accessible"])

    def test_missing_symlink_or_inaccessible_directory(self):
        for flag in ("-d", "-L", "-r", "-w", "-x"):
            key = ("shell", "test", flag, lab.AUDIT)
            with patch.dict(self.responses, {key: int(flag != "-L")}):
                report = self.usb()
                self.assertEqual(report["device"]["audit_directory"],
                                 {"exists": flag != "-d", "accessible": False})
                self.assertIn("каталог", " ".join(report["readiness"]["blockers"]))

    def test_sanitized_exports(self):
        private = [
            "C:" + "\\Users" + "\\private\\sdk", "/" + "home/" + "private/sdk",
            "person" + "@" + "example.test", "ser" + "ialno=" + "sample456",
            "im" + "ei=" + "123456789012345", "android" + "_id=" + "abcdef12",
            ":".join(["ab", "cd", "01", "ef", "02", "03"]),
        ]
        raw = " ".join(private)
        for key in self.responses:
            if key[1:2] == ("getprop",):
                self.responses[key] = raw.encode()
        self.responses["shell", "uname", "-r"] = ("6.6.1-" + raw).encode()
        self.responses["shell", "zcat", "/proc/config.gz"] = raw.encode()
        self.responses["shell", "dmesg"] = raw.encode()
        os.environ["ANDROID_NDK_HOME"] = raw
        with patch.object(lab.runner, "_find_ndk", return_value=None):
            report = self.usb()
        out = self.root / "reports"
        lab.write_reports(out, report)
        self.assertEqual(len(list(out.iterdir())), 2)
        for path in out.iterdir():
            data = path.read_text(encoding="utf8")
            for item in private:
                self.assertNotIn(item, data)
                self.assertNotIn(json.dumps(item)[1:-1], data)
            for rule in check_git.RULES.values():
                self.assertIsNone(re.search(rule, data))

    def test_cli_report_and_api_disclosure(self):
        out = self.root / "reports"
        with patch("builtins.print"):
            lab.main(["--out", str(out), "--abi", "x86_64", "--timeout-sec", "2"])
        report = json.loads((out / "lab_preflight.json").read_bytes())
        md = (out / "lab_preflight_report.md").read_text(encoding="utf8")
        self.assertEqual(report["ndk"]["target_abi"], "x86_64")
        self.assertEqual(report["ndk"]["runner_compile_api"], 24)
        for text in ("Готово сейчас", "Блокеры для запуска на Android 15/16", "Рекомендации для стенда",
                     "runner_compile_api", "API 24", "API 35/36", "NOT_READY"):
            self.assertIn(text, md)
        self.run.assert_not_called()

    def test_no_abbreviated_opt_in_or_invalid_limits(self):
        for opts in (["--allow-a"], ["--allow-n"], ["--timeout-sec", "31"], ["--abi", "other"]):
            with self.assertRaises(SystemExit), patch("sys.stderr"):
                lab.main(["--out", str(self.root), *opts])
        self.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
