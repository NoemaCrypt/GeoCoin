#!/usr/bin/env python3
"""Release payload separation, missing inputs, archive contents and packagers."""

import importlib.util
import os
from pathlib import Path, PurePosixPath
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("release_bundle", ROOT / "scripts/release_bundle.py")
bundle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bundle)


class ReleaseBundles(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="geocoin-bundle-test-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.build = self.base / "build"
        self.build.mkdir()
        self.sdk = self.base / "sdk-build"
        self.sdk.mkdir()
        header = self.sdk / "include/libgeo/libgeo.h"
        header.parent.mkdir(parents=True)
        header.write_text("#define LIBGEO_API_VERSION 1\nunsigned geo_api_version(void);\n", encoding="ascii")
        source = mock.patch.dict(os.environ, {"LIBGEO_SOURCE_DIR": str(self.sdk)})
        source.start()
        self.addCleanup(source.stop)
        for name in ["geocoin-core", "geocoin-node", "geocoin-db", "geocoin-rpc-miner",
                     "geocoin-gpu-miner", "genesis", "mine_genesis", "geocoin-miner", "degree_node", "test_secret"]:
            for extension in ["", ".exe"]:
                path = self.build / (name + extension)
                path.write_text("#!/bin/sh\nexit 0\n")
                path.chmod(0o755)
        for name in ["geo.lib", "geo.dll", "libgeo.so", "libgeo.a"]:
            (self.sdk / name).write_text("SDK fixture")

    def staged(self, profile, platform):
        output = self.base / (platform + "-" + profile)
        bundle.stage(ROOT, output, self.build, profile, platform)
        if profile == "sdk":
            paths = ["lib/libgeo.so", "lib/libgeo.so.1"] if platform == "linux" else ["lib/geo.lib", "bin/geo.dll"]
            for name in paths:
                target = output / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("SDK fixture")
        else:
            for name in bundle.manifest()["profiles"][profile]["required_binaries"]:
                if platform == "linux":
                    launcher = output / name
                    launcher.write_text("#!/bin/sh\nexit 0\n")
                    launcher.chmod(0o755)
            if platform == "windows":
                (output / "geocoin-node.cmd").write_text("@echo off\n")
        if profile == "user":
            (output / "bin/qt.conf").write_text("[Paths]\n")
            if platform == "linux":
                plugin = output / "plugins/platforms/libqoffscreen.so"
                plugin.parent.mkdir(parents=True)
                plugin.write_text("Qt fixture")
        return output

    def linux_archive(self, output, archive, non_executable=None):
        def fixture_modes(item):
            relative = PurePosixPath(item.name).relative_to("GeoCoin")
            name = relative.as_posix()
            if item.isfile():
                if name.startswith("bin/geocoin-") or (len(relative.parts) == 1 and name.startswith("geocoin-")):
                    item.mode = 0o755
                if name == non_executable:
                    item.mode = 0o644
            return item

        with tarfile.open(archive, "w:gz") as target:
            target.add(output, arcname="GeoCoin", filter=fixture_modes)

    def test_all_profiles_and_platforms(self):
        for platform in ["linux", "windows"]:
            for profile in ["user", "admin", "sdk"]:
                with self.subTest(platform=platform, profile=profile):
                    output = self.staged(profile, platform)
                    self.assertGreater(bundle.check(output, profile, platform), 0)
                    names = set(bundle.entries(output))
                    self.assertFalse(any("genesis" in name or "degree_node" in name or "testing" in name for name in names))
                    self.assertNotIn("WHATS_NEW.txt", names)
                    if profile == "user":
                        self.assertFalse(any(name.startswith(("include/", "deploy/")) for name in names))
                        self.assertNotIn("bin/geocoin-db" + (".exe" if platform == "windows" else ""), names)

    def test_windows_dependency_notices_are_packaged(self):
        installed = self.base / "installed"
        notice = installed / "share/openssl/copyright"
        notice.parent.mkdir(parents=True)
        notice.write_text("Upstream license notice")
        (notice.parent / "build.log").write_text("must not ship")
        output = self.staged("admin", "windows")
        self.assertEqual(bundle.notices(output, "windows", [], installed), 1)
        self.assertEqual((output / "licenses/dependencies/openssl.txt").read_text(),
                         "Upstream license notice")
        self.assertFalse((output / "licenses/dependencies/build.log").exists())
        bundle.check(output, "admin", "windows")
        extra = output / "licenses/dependencies/private.key"
        extra.write_text("must not ship")
        with self.assertRaisesRegex(ValueError, "Unexpected file"):
            bundle.check(output, "admin", "windows")

    def test_missing_required_binary_fails_before_staging(self):
        (self.build / "geocoin-node").unlink()
        output = self.base / "missing"
        with self.assertRaisesRegex(ValueError, "Required release binary"):
            bundle.stage(ROOT, output, self.build, "user", "linux")
        self.assertFalse(output.exists())

    def test_combined_windows_archive_preserves_profile_boundaries(self):
        profiles = self.base / "profiles"
        profiles.mkdir()
        for folder, profile in [("Portable", "user"), ("Admin", "admin"), ("SDK", "sdk")]:
            self.staged(profile, "windows").rename(profiles / folder)
        output = self.base / "GeoCoin-windows-x64-static.zip"
        command = [sys.executable, str(ROOT / "scripts/package_combined_release.py"),
                   "--stage", str(profiles), "--output", str(output),
                   "--platform", "windows-x64-static", "--source-commit", "1" * 40]
        subprocess.run(command, check=True, capture_output=True)
        with zipfile.ZipFile(output) as archive:
            names = set(archive.namelist())
            self.assertIsNone(archive.testzip())
            self.assertIn("Portable/bin/geocoin-core.exe", names)
            self.assertIn("Admin/bin/geocoin-db.exe", names)
            self.assertIn("SDK/include/libgeo/libgeo.h", names)
            self.assertNotIn("Portable/bin/geocoin-db.exe", names)
            self.assertNotIn("Admin/bin/geocoin-core.exe", names)
            self.assertIn("RELEASE.json", names)
            self.assertIn("LICENSE.txt", names)
        (profiles / "SDK/bin/geo.dll").unlink()
        before = output.read_bytes()
        self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
        self.assertEqual(output.read_bytes(), before)

    def test_optional_gpu_is_not_required(self):
        (self.build / "geocoin-gpu-miner").unlink()
        output = self.staged("user", "linux")
        bundle.check(output, "user", "linux")
        self.assertFalse((output / "bin/geocoin-gpu-miner").exists())

    def test_rejects_extra_files(self):
        output = self.staged("user", "linux")
        for name in ["WHATS_NEW.txt", "bin/genesis", "wallet.dat", "config/activation-manifest.testing.json",
                     "include/libgeo/libgeo.h", "lib/libgeo.so", "lib/libgeo.so.1",
                     "runtime-dependencies.txt", "bin/degree_node"]:
            with self.subTest(name=name):
                path = output / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("must not ship")
                with self.assertRaisesRegex(ValueError, "Unexpected file"):
                    bundle.check(output, "user", "linux")
                path.unlink()

    def test_sdk_requires_runtime_and_import_library(self):
        output = self.staged("sdk", "windows")
        (output / "bin/geo.dll").unlink()
        with self.assertRaisesRegex(ValueError, "bin/geo.dll"):
            bundle.check(output, "sdk", "windows")

    def test_linux_sdk_requires_soname_and_header(self):
        output = self.staged("sdk", "linux")
        (output / "lib/libgeo.so.1").unlink()
        with self.assertRaisesRegex(ValueError, "runtime library"):
            bundle.check(output, "sdk", "linux")
        (self.sdk / "include/libgeo/libgeo.h").unlink()
        with self.assertRaisesRegex(ValueError, "libgeo.h"):
            bundle.stage(ROOT, self.base / "no-header", self.build, "sdk", "linux")

    def test_legacy_build_directory_does_not_shadow_external_sdk(self):
        with mock.patch.dict(os.environ, {"LIBGEO_SOURCE_DIR": ""}):
            legacy = self.base / "libgeo/out"
            legacy.mkdir(parents=True)
            self.assertEqual(bundle.libgeo_source(self.base), self.base / "out/deps/libgeo")
            (self.base / "libgeo/CMakeLists.txt").write_text("project(libgeo)")
            self.assertEqual(bundle.libgeo_source(self.base), self.base / "libgeo")
            self.assertTrue(legacy.is_dir())

    def test_non_wallet_profiles_reject_qt_runtime(self):
        for profile in ["admin", "sdk"]:
            output = self.staged(profile, "linux")
            target = output / "lib/libQt5Core.so.5"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("unneeded Qt runtime")
            with self.assertRaisesRegex(ValueError, "Unexpected file"):
                bundle.check(output, profile, "linux")

    def test_linux_requires_executable_launchers(self):
        output = self.staged("admin", "linux")
        (output / "geocoin-node").chmod(0o644)
        if os.name == "nt":
            self.assertGreater(bundle.check(output, "admin", "linux"), 0)
        else:
            with self.assertRaisesRegex(ValueError, "not executable"):
                bundle.check(output, "admin", "linux")

    def test_linux_archive_requires_executable_entries(self):
        output = self.staged("admin", "linux")
        for name in ["geocoin-node", "bin/geocoin-node"]:
            with self.subTest(name=name):
                archive = self.base / "non-executable.tar.gz"
                self.linux_archive(output, archive, non_executable=name)
                with self.assertRaisesRegex(ValueError, "not executable"):
                    bundle.check(archive, "admin", "linux")

    def test_checks_actual_archive_payload(self):
        for platform in ["linux", "windows"]:
            output = self.staged("user", platform)
            archive = self.base / (platform + (".tar.gz" if platform == "linux" else ".zip"))
            if platform == "linux":
                self.linux_archive(output, archive)
            else:
                with zipfile.ZipFile(archive, "w") as target:
                    for path in output.rglob("*"):
                        if path.is_file():
                            target.write(path, path.relative_to(output))
            self.assertEqual(bundle.check(archive, "user", platform), bundle.check(output, "user", platform))

    def test_rejects_archive_path_escape(self):
        for name in ["../wallet.dat", "/wallet.dat", "C:/wallet.dat", "bin\\wallet.dat"]:
            archive = self.base / "bad.zip"
            entry = zipfile.ZipInfo(name)
            # Preserve the malformed name instead of ZipInfo's Windows normalization.
            entry.filename = name
            with zipfile.ZipFile(archive, "w") as target:
                target.writestr(entry, "bad")
            with zipfile.ZipFile(archive) as source:
                self.assertEqual(source.infolist()[0].orig_filename, name)
            with archive.open("rb") as source:
                header = struct.unpack(zipfile.structFileHeader, source.read(zipfile.sizeFileHeader))
                self.assertEqual(source.read(header[zipfile._FH_FILENAME_LENGTH]).decode("utf-8"), name)
            with self.assertRaises(ValueError):
                bundle.entries(archive)

    def test_rejects_archive_links(self):
        archive = self.base / "bad.tar.gz"
        with tarfile.open(archive, "w:gz") as target:
            item = tarfile.TarInfo("GeoCoin/bin/geocoin-node")
            item.type = tarfile.SYMTYPE
            item.linkname = "/etc/passwd"
            target.addfile(item)
        with self.assertRaisesRegex(ValueError, "links"):
            bundle.entries(archive)

    def test_release_bundle_zip_subcommand_uses_sorted_posix_paths(self):
        output = self.staged("user", "windows")
        archive = self.base / "windows-user.zip"
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/release_bundle.py"), "zip",
             "--source", str(output), "--output", str(archive)],
            text=True, capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        with zipfile.ZipFile(archive) as zf:
            infos = zf.infolist()
            names = [info.orig_filename for info in infos]
            self.assertGreater(len(names), 0)
            self.assertEqual(names, sorted(names))
            for info in infos:
                self.assertNotIn("\\", info.orig_filename)
                self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)
        self.assertEqual(bundle.check(archive, "user", "windows"), bundle.check(output, "user", "windows"))

        if os.name != "nt":
            symlink_dir = self.base / "zip-symlink-src"
            symlink_dir.mkdir()
            (symlink_dir / "real.txt").write_text("ok")
            (symlink_dir / "link.txt").symlink_to(symlink_dir / "real.txt")
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                bundle.create_zip(symlink_dir, self.base / "bad-link.zip")

    def test_macos_notarize_supports_optional_staple(self):
        scripts_dir = str(ROOT / "scripts")
        added = False
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
            added = True
        try:
            macos_spec = importlib.util.spec_from_file_location(
                "package_portable_macos", ROOT / "scripts/package_portable_macos.py"
            )
            macos_mod = importlib.util.module_from_spec(macos_spec)
            sys.modules[macos_spec.name] = macos_mod
            macos_spec.loader.exec_module(macos_mod)
        finally:
            sys.modules.pop("package_portable_macos", None)
            if added:
                sys.path.remove(scripts_dir)

        signer = macos_mod.Signing(
            identity="Developer ID Application: GeoCoin Test",
            keychain=self.base / "test.keychain-db",
            notary_profile="GeoCoin-CI",
        )
        upload = self.base / "bundle-notary.zip"
        upload.write_bytes(b"zip")
        app = self.base / "GeoCoin Core.app"

        calls = []

        def fake_command(*args, **kwargs):
            calls.append(args)
            if args[:3] == ("xcrun", "notarytool", "submit"):
                return '{"status": "Accepted", "id": "sub-1"}'
            return ""

        with mock.patch.object(macos_mod, "command", side_effect=fake_command):
            signer.notarize(upload, staple=None)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][:4], ("xcrun", "notarytool", "submit", upload))

            calls.clear()
            signer.notarize(upload, staple=app)
            self.assertEqual(len(calls), 3)
            self.assertEqual(calls[0][:3], ("xcrun", "notarytool", "submit"))
            self.assertEqual(calls[1], ("xcrun", "stapler", "staple", app))
            self.assertEqual(calls[2], ("xcrun", "stapler", "validate", app))

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("patchelf") and shutil.which("cc"),
                         "Linux packager needs patchelf and cc")
    def test_linux_packager_profiles(self):
        # Use a different ABI number to catch hardcoded SONAMEs in the packager.
        subprocess.run(["cc", "-x", "c", "-shared", "-fPIC", "-Wl,-soname,libgeo.so.7",
                        "-o", self.sdk / "libgeo.so", "-"],
                       input="unsigned geo_api_version(void) { return 1; }", text=True, check=True)
        plugins = self.base / "qt/platforms"
        plugins.mkdir(parents=True)
        (plugins / "libqoffscreen.so").write_text("Qt fixture")
        for profile in ["user", "admin", "sdk"]:
            output = self.base / ("packed-" + profile)
            archive = self.base / (profile + ".tar.gz")
            env = {**os.environ, "BUNDLE_PROFILE": profile, "GEO_BUILD_DIR": str(self.build),
                   "LIBGEO_BUILD_DIR": str(self.sdk), "OUT_DIR": str(output), "ARCHIVE_PATH": str(archive),
                   "REPORT_PATH": str(self.base / (profile + "-report.txt")),
                   "GEOCOIN_QT_PLUGIN_DIR": str(plugins.parent)}
            result = subprocess.run(["bash", str(ROOT / "scripts/package_portable_linux.sh")],
                                    env=env, text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            bundle.check(archive, profile, "linux")
            if profile == "sdk":
                self.assertEqual((output / "lib/libgeo.so").read_bytes(),
                                 (output / "lib/libgeo.so.7").read_bytes())
            for binary in ["geocoin-core", "geocoin-node", "geocoin-rpc-miner", "geocoin-gpu-miner", "geocoin-db"]:
                wrapper = output / binary
                if wrapper.is_file():
                    self.assertNotIn("LD_LIBRARY_PATH", wrapper.read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("pwsh") or shutil.which("powershell"), "PowerShell not installed")
    def test_windows_packager_profiles(self):
        powershell = shutil.which("pwsh") or shutil.which("powershell")
        for directory in [self.build, self.sdk]:
            for name in ["Qt5Core.dll", "geo.dll", "libcrypto-3-x64.dll", "libssl-3-x64.dll"]:
                (directory / name).write_text("runtime fixture")
        for profile, dynamic in [(p, d) for p in ["user", "admin", "sdk"] for d in [False, True]]:
            output = self.base / ("windows-packed-" + profile + ("-dynamic" if dynamic else ""))
            result = subprocess.run([powershell, "-NoProfile", "-ExecutionPolicy", "Bypass",
                                     "-File", str(ROOT / "scripts/package_portable_windows.ps1"),
                                     "-RootPath", str(ROOT), "-GeoBuildDir", str(self.build),
                                     "-LibGeoBuildDir", str(self.sdk), "-OutputDir", str(output),
                                     "-BundleProfile", profile, "-SkipImportCheck"]
                                    + (["-Dynamic"] if dynamic else []),
                                    text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            bundle.check(output, profile, "windows")

    @unittest.skipUnless(shutil.which("pwsh") or shutil.which("powershell"), "PowerShell not installed")
    def test_windows_static_imports_checker_fails_closed(self):
        powershell = shutil.which("pwsh") or shutil.which("powershell")
        checker = str(ROOT / "scripts/check_windows_static_imports.ps1")

        empty_dir = self.base / "empty-bundle"
        empty_dir.mkdir()
        res_empty = subprocess.run(
            [powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", checker,
             "-BundleDir", str(empty_dir)],
            text=True, capture_output=True, timeout=30,
        )
        self.assertNotEqual(res_empty.returncode, 0, "checker must fail on 0 binaries")

        fake_dir = self.base / "fake-exe-bundle"
        (fake_dir / "bin").mkdir(parents=True)
        (fake_dir / "bin/geocoin-node.exe").write_text("not a real PE binary")
        res_fake = subprocess.run(
            [powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", checker,
             "-BundleDir", str(fake_dir)],
            text=True, capture_output=True, timeout=30,
        )
        self.assertNotEqual(res_fake.returncode, 0, "checker must fail on non-PE binary or missing inspector")

        no_tools_env = {**os.environ, "PATH": str(self.base / "no-such-bin"), "ProgramFiles(x86)": ""}
        res_no_inspector = subprocess.run(
            [powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", checker,
             "-BundleDir", str(fake_dir)],
            env=no_tools_env, text=True, capture_output=True, timeout=30,
        )
        self.assertNotEqual(res_no_inspector.returncode, 0, "checker must fail when no PE inspector exists")


if __name__ == "__main__":
    unittest.main()
