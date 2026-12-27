#!/usr/bin/env python3
"""Release selection regressions using isolated local Git repositories."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release_source", ROOT / "scripts/resolve_release_source.py")
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)


class ReleaseSourceTests(unittest.TestCase):
    def test_libgeo_checkout_and_workflows_use_one_revision(self):
        setup = (ROOT / "scripts/prepare_libgeo.py").read_text(encoding="utf-8")
        pin = re.search(r'^SDK_COMMIT = "([0-9a-f]{40})"$', setup, re.M).group(1)
        for name in ("ci", "release"):
            workflow = (ROOT / ".github/workflows" / (name + ".yml")).read_text(encoding="utf-8")
            self.assertEqual(re.findall(r"^ +LIBGEO_REF: ([0-9a-f]+)", workflow, re.M), [pin])
            self.assertEqual(workflow.count("repository: NoemaCrypt/libgeo"),
                             workflow.count("ref: ${{ env.LIBGEO_REF }}"))
            if name == "ci":
                self.assertIn("LIBGEO_REF: " + pin, workflow.split("jobs:", 1)[0])

    def test_linux_sbom_records_sdk_commit_and_configured_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdk = root / "libgeo"
            sdk.mkdir()
            source.git(sdk, "init", "-q")
            (sdk / "CMakeLists.txt").write_text("project(libgeo VERSION 0.3.1 LANGUAGES C CXX)\n")
            source.git(sdk, "add", "CMakeLists.txt")
            source.git(sdk, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                       "-c", "commit.gpgsign=false", "commit", "-qm", "SDK fixture")
            revision = source.git(sdk, "rev-parse", "HEAD")
            (root / "geocoin-dependencies.json").write_text('{"openssl":"3.0.13","rocksdb":"8.9.1"}')
            output = root / "sbom.json"
            command = [sys.executable, str(ROOT / "scripts/generate_sbom.py"), str(output),
                       "--platform", "linux", "--resolved-root", str(root), "--libgeo-commit"]
            env = {**os.environ, "LIBGEO_SOURCE_DIR": str(sdk)}
            subprocess.run([*command, revision], env=env, check=True, capture_output=True)
            items = json.loads(output.read_text(encoding="utf-8"))["components"]
            for name, version in (("openssl", "3.0.13"), ("rocksdb", "8.9.1"), ("libgeo", "0.3.1")):
                entry, = [item for item in items if item["name"] == name]
                self.assertEqual(entry["version"], version)
                self.assertIn({"name": "geocoin:platform", "value": "linux"}, entry["properties"])
            sdk_entry = next(item for item in items if item["name"] == "libgeo")
            self.assertIn({"name": "geocoin:git-commit", "value": revision}, sdk_entry["properties"])
            mismatch = subprocess.run([*command, "0" * 40], env=env, capture_output=True)
            self.assertNotEqual(mismatch.returncode, 0)

    def test_vendored_dependency_is_in_sbom(self):
        spec = importlib.util.spec_from_file_location("release_sbom", ROOT / "scripts/generate_sbom.py")
        sbom = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sbom)
        component, = sbom._vendored_components(ROOT)
        self.assertEqual(component["version"], "3.11.3")
        self.assertEqual(component["hashes"][0]["content"], hashlib.sha256(
            (ROOT / "include/nlohmann_json.hpp").read_bytes()).hexdigest())
        self.assertTrue((ROOT / "third_party/nlohmann-json.LICENSE.txt").is_file())

    def test_tag_selection_and_movement(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "origin"
            repo.mkdir()
            def git(*args):
                return source.git(repo, *args)
            git("init", "-q")
            git("config", "user.name", "Release test")
            git("config", "user.email", "release-test@example.invalid")
            git("-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "release version")
            tagged_sha = git("rev-parse", "HEAD")
            git("tag", "-a", "v-test", "-m", "Annotated release")
            git("-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "newer workflow branch")
            head_sha = git("rev-parse", "HEAD")
            self.assertNotEqual(tagged_sha, head_sha)
            self.assertEqual(source.resolve(repo, "v-test", "HEAD"), tagged_sha)
            self.assertEqual(source.resolve(repo, "", head_sha), head_sha)
            for tag in ["missing", "../bad", "v-test^{commit}"]:
                with self.assertRaises(subprocess.CalledProcessError):
                    source.resolve(repo, tag, "HEAD")
            checkout = Path(directory) / "checkout"
            subprocess.run(["git", "clone", "-q", str(repo), str(checkout)], check=True)
            self.assertEqual(source.resolve(checkout, "v-test", "HEAD", tagged_sha), tagged_sha)
            git("tag", "-f", "v-test", head_sha)
            with self.assertRaises(ValueError):
                source.resolve(checkout, "v-test", "HEAD", tagged_sha)

    def test_manifest_records_tested_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            bundle = base / "portable.zip"
            bundle.write_bytes(b"example release artifact")
            output = base / "manifest.json"
            sha = "0123456789abcdef" * 2 + "01234567"
            subprocess.run([sys.executable, str(ROOT / "scripts/generate_release_manifest.py"), str(output),
                            str(bundle), "--base-dir", str(base), "--source-commit", sha,
                            "--release-tag", "v-test"], check=True)
            manifest = json.loads(output.read_text())
            self.assertEqual(manifest["source_commit"], sha)
            self.assertEqual(manifest["release_tag"], "v-test")
            self.assertEqual(manifest["artifacts"][0]["path"], bundle.name)
            self.assertEqual(manifest["artifacts"][0]["sha256"], hashlib.sha256(bundle.read_bytes()).hexdigest())

    def test_release_workflow_publishes_only_a_complete_draft(self):
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text()
        self.assertIn("push:\n    tags:", workflow)
        self.assertNotIn("types: [published]", workflow)
        self.assertIn("github.workflow_sha", workflow)
        self.assertIn(".release-tooling/generate_release_manifest.py", workflow)
        self.assertIn(".release-tooling/generate_checksums.py", workflow)
        self.assertIn(".release-tooling/generate_sbom.py", workflow)
        self.assertIn("--expected-sha \"$SOURCE_SHA\"", workflow)
        self.assertNotIn("--clobber", workflow)

        create = workflow.index("gh release create")
        upload = workflow.index("gh release upload")
        verify = workflow.index("Draft release asset set does not match")
        publish = workflow.index('gh release edit "$UPLOAD_TAG" --draft=false')
        self.assertLess(create, upload)
        self.assertLess(upload, verify)
        self.assertLess(verify, publish)
        self.assertIn("--draft", workflow[create:upload])
        self.assertIn("isDraft", workflow)
        self.assertIn("refusing to mutate it", workflow)
        self.assertIn("release-manifest.json", workflow[upload:verify])
        self.assertIn("SHA256SUMS.txt", workflow[upload:verify])
        self.assertNotIn("-SkipImportCheck", workflow)

    def test_bootstrap_linux_validation_and_safety(self):
        script = (ROOT / "scripts/bootstrap-linux.sh").read_text(encoding="utf-8")
        self.assertIn("CLEANUP_DIRS=()", script)
        self.assertIn("trap cleanup EXIT", script)
        self.assertNotRegex(script, r"trap\s+.*RETURN")
        self.assertIn("install -m 0644", script)
        self.assertIn("CUDA_KEYRING_SHA256", script)
        self.assertIn("ROCM_GPG_FINGERPRINT", script)
        self.assertIn("verify_sha256_file", script)
        self.assertIn("prepare_rocm_gpg_keyring", script)
        self.assertIn("--list-keys --with-colons --with-fingerprint", script)
        self.assertIn("--export --output", script)
        self.assertNotIn("gpg --show-keys", script)
        self.assertNotRegex(script, r"(?m)^Package:\s*\*\s*$")

        if os.name == "nt" or not shutil.which("bash"):
            return

        res_direct_help = subprocess.run(
            ["./scripts/bootstrap-linux.sh", "--help"],
            cwd=ROOT, text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(res_direct_help.returncode, 0, res_direct_help.stdout + res_direct_help.stderr)
        self.assertIn("Usage: scripts/bootstrap-linux.sh", res_direct_help.stdout)

        with (ROOT / "scripts/bootstrap-linux.sh").open("r", encoding="utf-8") as script_stdin:
            res_stdin_help = subprocess.run(
                ["bash", "-s", "--", "--help"],
                cwd=ROOT, stdin=script_stdin, text=True, capture_output=True, timeout=15,
            )
        self.assertEqual(res_stdin_help.returncode, 0, res_stdin_help.stdout + res_stdin_help.stderr)
        self.assertIn("Usage: scripts/bootstrap-linux.sh", res_stdin_help.stdout)

        bad_cases = [
            {"ROCM_VERSION": "7.2;rm -rf /"},
            {"ROCM_VERSION": "../7.2"},
            {"CUDA_TOOLKIT_PACKAGE": "cuda-toolkit;id"},
            {"CUDA_TOOLKIT_PACKAGE": "-bad"},
            {"CUDA_KEYRING_SHA256": "not-a-sha256"},
            {"CUDA_KEYRING_SHA256": "a" * 63},
            {"ROCM_GPG_FINGERPRINT": "not-a-fingerprint"},
        ]
        for extra_env in bad_cases:
            with self.subTest(env=extra_env):
                env = {**os.environ, **extra_env}
                res = subprocess.run(
                    ["bash", str(ROOT / "scripts/bootstrap-linux.sh"), "--dry-run"],
                    env=env, text=True, capture_output=True, timeout=15,
                )
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

        with tempfile.TemporaryDirectory(prefix="geocoin-bs-tmp-") as tmp_root:
            env = {
                **os.environ,
                "TMPDIR": tmp_root,
                "ROCM_VERSION": "7.2.4",
                "CUDA_TOOLKIT_PACKAGE": "cuda-toolkit-13-1",
                "CUDA_KEYRING_SHA256": "a" * 64,
                "ROCM_GPG_FINGERPRINT": "b" * 40,
            }
            res = subprocess.run(
                ["bash", str(ROOT / "scripts/bootstrap-linux.sh"), "--dry-run", "--profile", "release"],
                env=env, text=True, capture_output=True, timeout=15,
            )
            # Only verify temp dir non-creation if host distro is supported.
            if res.returncode == 0:
                self.assertEqual(list(Path(tmp_root).iterdir()), [])

    def test_bootstrap_linux_sha256_and_rocm_gpg_keyring_helpers(self):
        if os.name == "nt" or not shutil.which("bash"):
            return

        bootstrap_script = str(ROOT / "scripts/bootstrap-linux.sh")

        def run_helper(fn_name, *args, env=None):
            res = subprocess.run(
                [
                    "bash",
                    "-c",
                    'source "$1"; shift; fn="$1"; shift; "$fn" "$@"',
                    "_",
                    bootstrap_script,
                    fn_name,
                    *args,
                ],
                env=env,
                text=True,
                capture_output=True,
                timeout=30,
            )
            return res

        # Runtime regression checks for verify_sha256_file.
        if shutil.which("sha256sum"):
            with tempfile.TemporaryDirectory(prefix="geo-sha-") as directory:
                payload = Path(directory) / "cuda-keyring.deb"
                payload.write_bytes(b"geocoin-cuda-keyring-test-payload\n")
                digest = hashlib.sha256(payload.read_bytes()).hexdigest()
                wrong_digest = ("0" if digest[0] != "0" else "1") + digest[1:]

                res_ok = run_helper("verify_sha256_file", str(payload), digest)
                self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)

                res_upper = run_helper("verify_sha256_file", str(payload), digest.upper())
                self.assertEqual(res_upper.returncode, 0, res_upper.stdout + res_upper.stderr)

                res_bad = run_helper("verify_sha256_file", str(payload), wrong_digest)
                self.assertNotEqual(res_bad.returncode, 0)
                self.assertIn("SHA-256 mismatch", res_bad.stderr)

                res_invalid = run_helper("verify_sha256_file", str(payload), "not-a-sha256")
                self.assertNotEqual(res_invalid.returncode, 0)

                res_missing = run_helper("verify_sha256_file", str(Path(directory) / "missing.deb"), digest)
                self.assertNotEqual(res_missing.returncode, 0)

        # Runtime regression checks for prepare_rocm_gpg_keyring using real gpg.
        if not shutil.which("gpg"):
            return

        def parse_gpg_colons(colon_output):
            primary_fprs = []
            subkey_fprs = []
            record_kind = None
            for line in colon_output.splitlines():
                fields = line.split(":")
                if not fields:
                    continue
                tag = fields[0]
                if tag == "pub":
                    record_kind = "pub"
                elif tag == "sub":
                    record_kind = "sub"
                elif tag in ("sec", "ssb"):
                    record_kind = None
                elif tag == "fpr" and len(fields) > 9 and fields[9]:
                    fpr = fields[9].upper()
                    if record_kind == "pub":
                        primary_fprs.append(fpr)
                        record_kind = None
                    elif record_kind == "sub":
                        subkey_fprs.append(fpr)
                        record_kind = None
            return primary_fprs, subkey_fprs

        def inspect_keyring_primary_fprs(keyring_path, scratch_parent, tag):
            inspect_home = scratch_parent / f"i-{tag}"
            inspect_home.mkdir(mode=0o700)
            subprocess.run(
                ["gpg", "--homedir", str(inspect_home), "--batch", "--quiet", "--import", str(keyring_path)],
                check=True,
                text=True,
                capture_output=True,
                timeout=30,
            )
            listed = subprocess.run(
                [
                    "gpg", "--homedir", str(inspect_home), "--batch", "--quiet",
                    "--list-keys", "--with-colons", "--with-fingerprint",
                ],
                check=True,
                text=True,
                capture_output=True,
                timeout=30,
            )
            primary_fprs, _ = parse_gpg_colons(listed.stdout)
            return primary_fprs

        with tempfile.TemporaryDirectory(prefix="geo-gpg-") as directory:
            base = Path(directory)
            pinned_home = base / "p"
            attacker_home = base / "a"
            work_tmp = base / "tmp"
            pinned_home.mkdir(mode=0o700)
            attacker_home.mkdir(mode=0o700)
            work_tmp.mkdir(mode=0o700)

            try:
                for home, uid in (
                    (pinned_home, "Pinned ROCm Test <pinned@example.invalid>"),
                    (attacker_home, "Attacker Key <attacker@example.invalid>"),
                ):
                    subprocess.run(
                        [
                            "gpg", "--homedir", str(home), "--batch", "--passphrase", "",
                            "--quick-generate-key", uid, "default", "default", "never",
                        ],
                        check=True,
                        text=True,
                        capture_output=True,
                        timeout=30,
                    )

                pinned_list = subprocess.run(
                    [
                        "gpg", "--homedir", str(pinned_home), "--batch", "--quiet",
                        "--list-keys", "--with-colons", "--with-fingerprint",
                    ],
                    check=True,
                    text=True,
                    capture_output=True,
                    timeout=30,
                )
                attacker_list = subprocess.run(
                    [
                        "gpg", "--homedir", str(attacker_home), "--batch", "--quiet",
                        "--list-keys", "--with-colons", "--with-fingerprint",
                    ],
                    check=True,
                    text=True,
                    capture_output=True,
                    timeout=30,
                )

                pinned_primaries, pinned_subkeys = parse_gpg_colons(pinned_list.stdout)
                attacker_primaries, _ = parse_gpg_colons(attacker_list.stdout)
                self.assertEqual(len(pinned_primaries), 1)
                self.assertEqual(len(attacker_primaries), 1)
                pinned_fpr = pinned_primaries[0]
                attacker_fpr = attacker_primaries[0]
                self.assertNotEqual(pinned_fpr, attacker_fpr)

                pinned_asc = base / "pinned.asc"
                attacker_asc = base / "attacker.asc"
                bundle_asc = base / "bundle.asc"
                reverse_bundle_asc = base / "reverse_bundle.asc"

                pinned_asc.write_bytes(
                    subprocess.run(
                        ["gpg", "--homedir", str(pinned_home), "--batch", "--armor", "--export"],
                        check=True,
                        capture_output=True,
                        timeout=30,
                    ).stdout
                )
                attacker_asc.write_bytes(
                    subprocess.run(
                        ["gpg", "--homedir", str(attacker_home), "--batch", "--armor", "--export"],
                        check=True,
                        capture_output=True,
                        timeout=30,
                    ).stdout
                )
                bundle_asc.write_bytes(pinned_asc.read_bytes() + b"\n" + attacker_asc.read_bytes())
                reverse_bundle_asc.write_bytes(attacker_asc.read_bytes() + b"\n" + pinned_asc.read_bytes())

                helper_env = {**os.environ, "TMPDIR": str(work_tmp)}

                # 1. Mismatched fingerprint must be rejected and produce no keyring.
                out_mismatch = base / "mismatch.gpg"
                res = run_helper(
                    "prepare_rocm_gpg_keyring", str(pinned_asc), str(out_mismatch), attacker_fpr,
                    env=helper_env,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertFalse(out_mismatch.exists())

                # 2. Subkey fingerprint must NOT satisfy primary-key pinning.
                self.assertTrue(
                    pinned_subkeys,
                    "expected generated GPG key to include a subkey so subkey rejection is exercised",
                )
                self.assertNotEqual(pinned_subkeys[0], pinned_fpr)
                out_subkey = base / "subkey.gpg"
                res = run_helper(
                    "prepare_rocm_gpg_keyring", str(pinned_asc), str(out_subkey), pinned_subkeys[0],
                    env=helper_env,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertFalse(out_subkey.exists())

                # 2b. Stale output_gpg must be removed on invalid expected_fpr and missing input_key errors,
                #     while DRY_RUN=1 must never touch disk.
                out_invalid_fpr = base / "invalid-fpr.gpg"
                out_invalid_fpr.write_bytes(b"stale-keyring")
                res = run_helper(
                    "prepare_rocm_gpg_keyring", str(pinned_asc), str(out_invalid_fpr), "not-a-valid-fpr",
                    env=helper_env,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertFalse(out_invalid_fpr.exists(), "stale output must be removed on invalid expected_fpr")

                for label, fpr_arg in (("pinned", pinned_fpr), ("unpinned", "")):
                    out_missing = base / f"missing-{label}.gpg"
                    out_missing.write_bytes(b"stale-keyring")
                    res = run_helper(
                        "prepare_rocm_gpg_keyring", str(base / "does-not-exist.asc"), str(out_missing), fpr_arg,
                        env=helper_env,
                    )
                    self.assertNotEqual(res.returncode, 0, f"expected failure on missing input_key ({label})")
                    self.assertFalse(out_missing.exists(), f"stale output must be removed on missing input_key ({label})")

                out_dry = base / "dry-run.gpg"
                out_dry.write_bytes(b"keep-during-dry-run")
                for fpr_arg, expect_rc in (("not-a-valid-fpr", 1), (pinned_fpr, 0)):
                    res_dry = subprocess.run(
                        [
                            "bash",
                            "-c",
                            'source "$1"; DRY_RUN=1; prepare_rocm_gpg_keyring "$2" "$3" "$4"',
                            "_",
                            bootstrap_script,
                            str(base / "does-not-exist.asc"),
                            str(out_dry),
                            fpr_arg,
                        ],
                        env=helper_env,
                        text=True,
                        capture_output=True,
                        timeout=30,
                    )
                    if expect_rc == 0:
                        self.assertEqual(res_dry.returncode, 0, res_dry.stdout + res_dry.stderr)
                    else:
                        self.assertNotEqual(res_dry.returncode, 0)
                    self.assertTrue(out_dry.is_file())
                    self.assertEqual(out_dry.read_bytes(), b"keep-during-dry-run")

                # 3. Multi-key bundle (pinned_key + attacker_key and reversed) must be rejected
                #    and must never leave attacker_key in the output keyring.
                for label, bundle_path in (("fwd", bundle_asc), ("rev", reverse_bundle_asc)):
                    out_bundle = base / f"bundle-{label}.gpg"
                    out_bundle.write_bytes(b"stale-keyring")
                    res = run_helper(
                        "prepare_rocm_gpg_keyring", str(bundle_path), str(out_bundle), pinned_fpr,
                        env=helper_env,
                    )
                    self.assertNotEqual(res.returncode, 0, f"expected rejection for multi-key bundle ({label})")
                    self.assertFalse(out_bundle.exists(), f"stale/partial output must not exist ({label})")

                # 4. Single valid pinned key succeeds (both uppercase and lowercase fingerprint)
                #    and exports ONLY the pinned key in binary OpenPGP keyring format.
                for label, fpr_arg in (("upper", pinned_fpr), ("lower", pinned_fpr.lower())):
                    out_valid = base / f"valid-{label}.gpg"
                    res = run_helper(
                        "prepare_rocm_gpg_keyring", str(pinned_asc), str(out_valid), fpr_arg,
                        env=helper_env,
                    )
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    self.assertTrue(out_valid.is_file())
                    exported_bytes = out_valid.read_bytes()
                    self.assertGreater(len(exported_bytes), 0)
                    self.assertNotIn(b"-----BEGIN PGP", exported_bytes)
                    exported_fprs = inspect_keyring_primary_fprs(out_valid, base, label)
                    self.assertEqual(exported_fprs, [pinned_fpr])
                    self.assertNotIn(attacker_fpr, exported_fprs)

                # 5. Unpinned mode (empty fingerprint) still dearmors cleanly.
                out_unpinned = base / "unpinned.gpg"
                res = run_helper(
                    "prepare_rocm_gpg_keyring", str(pinned_asc), str(out_unpinned), "",
                    env=helper_env,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertTrue(out_unpinned.is_file())
                self.assertEqual(inspect_keyring_primary_fprs(out_unpinned, base, "unpinned"), [pinned_fpr])

                # 6. No temporary GNUPG homedirs left behind.
                self.assertEqual(list(work_tmp.iterdir()), [])
            finally:
                if shutil.which("gpgconf"):
                    for home in (pinned_home, attacker_home):
                        subprocess.run(
                            ["gpgconf", "--homedir", str(home), "--kill", "all"],
                            check=False,
                            capture_output=True,
                            timeout=10,
                        )

    def test_windows_release_gates_and_zip_packaging(self):
        checker = (ROOT / "scripts/check_windows_static_imports.ps1").read_text(encoding="utf-8")
        packager = (ROOT / "scripts/package_portable_windows.ps1").read_text(encoding="utf-8")
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")

        self.assertIn("vswhere.exe", checker)
        self.assertIn("Find-PeInspector", checker)
        self.assertIn("$null -eq $inspector", checker)
        self.assertIn("$inspectedCount -eq 0", checker)
        self.assertIn("$inspectionFailures.Count -gt 0", checker)
        self.assertNotIn("dumpbin/llvm tools not found", checker)

        self.assertIn("[switch]$SkipImportCheck", packager)
        self.assertIn('scripts/release_bundle.py") zip --source $OutputDir --output $ArchivePath', packager)
        self.assertNotIn("Compress-Archive", packager)
        self.assertNotIn("-SkipImportCheck", workflow)

    def test_macos_release_signing_and_notarization_gates(self):
        macos_pkg = (ROOT / "scripts/package_portable_macos.py").read_text(encoding="utf-8")
        self.assertIn("def notarize(self, upload, staple=None):", macos_pkg)
        self.assertIn("if staple is not None:", macos_pkg)
        self.assertIn('command("ditto", "-c", "-k", "--keepParent", bundle, bundle_zip)', macos_pkg)
        self.assertIn("signing.notarize(bundle_zip, staple=None)", macos_pkg)
        self.assertLess(
            macos_pkg.index("signing.notarize(bundle_zip, staple=None)"),
            macos_pkg.index('command("tar", "--no-mac-metadata"'),
        )

        if os.name == "nt" or not shutil.which("bash"):
            return

        signing_script = str(ROOT / "scripts/setup_macos_release_signing.sh")
        base_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}

        # Tagged push with no secrets must fail closed.
        res = subprocess.run(
            ["bash", signing_script],
            env={**base_env, "GITHUB_EVENT_NAME": "push"},
            text=True, capture_output=True, timeout=15,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ad-hoc", res.stderr)

        # Tagged push with Developer ID signing vars but missing notarization vars must fail closed.
        sign_only_env = {
            **base_env,
            "GITHUB_EVENT_NAME": "push",
            "GEOCOIN_MACOS_SIGN_IDENTITY": "Developer ID Application: Test",
            "GEOCOIN_MACOS_CERTIFICATE_B64": "ZmFrZQ==",
            "GEOCOIN_MACOS_CERTIFICATE_PASSWORD": "pw",
        }
        res = subprocess.run(
            ["bash", signing_script],
            env=sign_only_env, text=True, capture_output=True, timeout=15,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("unnotarized", res.stderr)

        # Explicit opt-out waives the notarization requirement (progressing past validation to RUNNER_TEMP).
        res = subprocess.run(
            ["bash", signing_script],
            env={**sign_only_env, "GEOCOIN_ALLOW_UNNOTARIZED_MACOS_RELEASE": "1"},
            text=True, capture_output=True, timeout=15,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("unnotarized", res.stderr)
        self.assertIn("RUNNER_TEMP", res.stderr)

        # Non-push events (workflow_dispatch) allow ad-hoc signing when all vars are empty.
        res = subprocess.run(
            ["bash", signing_script],
            env={**base_env, "GITHUB_EVENT_NAME": "workflow_dispatch"},
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_linux_portable_wrapper_and_driver_abi_exclusions(self):
        script_path = ROOT / "scripts/package_portable_linux.sh"
        script = script_path.read_text(encoding="utf-8")
        self.assertNotIn("LD_LIBRARY_PATH", script)

        if os.name == "nt" or not shutil.which("bash"):
            return

        match = re.search(r"(should_skip_dep\(\)\s*\{.*?\n\})", script, re.DOTALL)
        self.assertIsNotNone(match, "should_skip_dep function not found")
        func_body = match.group(1)

        must_skip = [
            "/usr/lib/x86_64-linux-gnu/libGL.so.1",
            "/usr/lib/x86_64-linux-gnu/libGLX.so.0",
            "/usr/lib/x86_64-linux-gnu/libGLdispatch.so.0",
            "/usr/lib/x86_64-linux-gnu/libEGL.so.1",
            "/usr/lib/x86_64-linux-gnu/libOpenCL.so.1",
            "/usr/lib/x86_64-linux-gnu/libdrm.so.2",
            "/usr/lib/x86_64-linux-gnu/libgbm.so.1",
            "/usr/lib/x86_64-linux-gnu/libwayland-client.so.0",
            "/usr/lib/x86_64-linux-gnu/libX11.so.6",
            "/usr/lib/x86_64-linux-gnu/libX11-xcb.so.1",
            "/usr/lib/x86_64-linux-gnu/libxcb.so.1",
            "/usr/lib/x86_64-linux-gnu/libxcb-glx.so.0",
            "/usr/lib/x86_64-linux-gnu/libcuda.so.1",
            "/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1",
        ]
        must_bundle = [
            "/usr/lib/x86_64-linux-gnu/libQt5Core.so.5",
            "/usr/lib/x86_64-linux-gnu/libQt5XcbQpa.so.5",
            "/usr/lib/x86_64-linux-gnu/libssl.so.3",
            "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            "/usr/lib/x86_64-linux-gnu/librocksdb.so.8",
            "/usr/lib/x86_64-linux-gnu/libboost_filesystem.so.1.74.0",
        ]
        probe = func_body + "\n" + "\n".join(
            [f'should_skip_dep "{p}" || {{ echo "EXPECTED SKIP: {p}"; exit 10; }}' for p in must_skip]
            + [f'! should_skip_dep "{p}" || {{ echo "EXPECTED BUNDLE: {p}"; exit 11; }}' for p in must_bundle]
        )
        res = subprocess.run(["bash", "-c", probe], text=True, capture_output=True, timeout=15)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_bootstrap_macos_hygiene(self):
        script = (ROOT / "scripts/bootstrap-macos.sh").read_text(encoding="utf-8")
        reqs = (ROOT / "scripts/macos-dependencies/packaging-requirements.txt").read_text(encoding="utf-8")
        self.assertIn("HOMEBREW_NO_AUTO_UPDATE=1", script)
        self.assertIn("tool_available", script)
        self.assertIn("glibtool", script)
        self.assertIn("--require-hashes", script)
        self.assertIn("pip-compile --generate-hashes", reqs)

    def test_rpc_stress_security_and_portability(self):
        stress_script = (ROOT / "scripts/rpc_stress.sh").read_text(encoding="utf-8")
        suite_script = (ROOT / "scripts/rpc_stress_suite.sh").read_text(encoding="utf-8")
        self.assertNotIn("curl -s -u", stress_script)
        self.assertIn('curl -s -K "$curl_cfg"', stress_script)
        self.assertNotIn('--pass "$pass"', suite_script)
        self.assertIn("extra_args=()", suite_script)
        self.assertNotIn("$( [[", suite_script)

        if os.name == "nt" or not shutil.which("bash"):
            return

        with tempfile.TemporaryDirectory(prefix="geocoin-stress-test-") as directory:
            base = Path(directory)
            pass_file = base / "rpc.pass"
            secret = 'p"a\\ss:123'
            pass_file.write_text(secret + "\n", encoding="utf-8")
            pass_file.chmod(0o600)

            # Reject JSON injection via --method and --params.
            for bad_args in (
                ["--method", 'help","injected":1'],
                ["--params", '[]},"injected":1'],
                ["--params", '"not-array-or-object"'],
            ):
                res = subprocess.run(
                    ["bash", str(ROOT / "scripts/rpc_stress.sh"),
                     "--user", "u", "--pass-file", str(pass_file),
                     "--runner", "mock", "--requests", "2", "--concurrency", "1", *bad_args],
                    text=True, capture_output=True, timeout=15,
                )
                self.assertEqual(res.returncode, 2, f"expected rejection for {bad_args}: {res.stdout}{res.stderr}")

            # Verify BSD/macOS non-numeric `date +%s%N` falls back cleanly via python3.
            shim_dir = base / "shims"
            shim_dir.mkdir()
            fake_date = shim_dir / "date"
            fake_date.write_text("#!/bin/sh\necho '1700000000N'\n", encoding="utf-8")
            fake_date.chmod(0o755)

            res = subprocess.run(
                ["bash", str(ROOT / "scripts/rpc_stress.sh"),
                 "--user", "u", "--pass-file", str(pass_file),
                 "--runner", "mock", "--requests", "4", "--concurrency", "2"],
                env={**os.environ, "PATH": f"{shim_dir}:{os.environ.get('PATH', '')}"},
                text=True, capture_output=True, timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertRegex(res.stdout, r"Wall: [0-9]+\.[0-9]+s")

            # Verify curl never receives secret in argv and reads 0600 escaped curl.cfg via -K.
            capture_file = base / "curl-capture.txt"
            fake_curl = shim_dir / "curl"
            fake_curl.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "cfg=''\n"
                "printf 'ARGV:%s\\n' \"$*\" >> \"$CAPTURE_FILE\"\n"
                "while [[ $# -gt 0 ]]; do\n"
                "  if [[ \"$1\" == '-K' ]]; then cfg=\"$2\"; shift 2; else shift; fi\n"
                "done\n"
                "mode=\"$(stat -c '%a' \"$cfg\" 2>/dev/null || stat -f '%Lp' \"$cfg\")\"\n"
                "printf 'MODE:%s\\n' \"$mode\" >> \"$CAPTURE_FILE\"\n"
                "printf 'CFG:%s\\n' \"$(cat \"$cfg\")\" >> \"$CAPTURE_FILE\"\n"
                "echo '200 0.0010'\n",
                encoding="utf-8",
            )
            fake_curl.chmod(0o755)
            res = subprocess.run(
                ["bash", str(ROOT / "scripts/rpc_stress.sh"),
                 "--url", "http://127.0.0.1:8778/",
                 "--user", "u", "--pass-file", str(pass_file),
                 "--runner", "curl", "--requests", "1", "--concurrency", "1"],
                env={
                    **os.environ,
                    "PATH": f"{shim_dir}:{os.environ.get('PATH', '')}",
                    "CAPTURE_FILE": str(capture_file),
                },
                text=True, capture_output=True, timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            captured = capture_file.read_text(encoding="utf-8")
            self.assertNotIn(secret, captured.splitlines()[0])
            self.assertIn("MODE:600", captured)
            self.assertIn('CFG:user = "u:p\\"a\\\\ss:123"', captured)

    def test_smoke_harness_security_and_restart_checks(self):
        def load_script(name):
            mod_spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
            mod = importlib.util.module_from_spec(mod_spec)
            mod_spec.loader.exec_module(mod)
            return mod

        p2p_mod = load_script("p2p_cluster_smoke")
        rpc_mod = load_script("node_rpc_smoke")
        nft_mod = load_script("nft_node_smoke")
        ms_mod = load_script("multisig_localnet_smoke")
        sc_mod = load_script("sidechain_v3_localnet_test")

        with tempfile.TemporaryDirectory(prefix="geocoin-smoke-unit-") as directory:
            base = Path(directory)

            # Atomic 0600 secret writing & symlink rejection across all 5 scripts.
            for idx, (label, fn) in enumerate([
                ("p2p", p2p_mod.write_private_secret_file),
                ("rpc", rpc_mod.write_private_secret_file),
                ("nft", nft_mod.write_secret),
                ("multisig", ms_mod.write_secret),
                ("sidechain", sc_mod.write_secret),
            ]):
                secret_path = base / f"secret-{idx}-{label}.pass"
                fn(secret_path, f"val-{label}")
                self.assertEqual(secret_path.read_text(encoding="utf-8"), f"val-{label}\n")
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(secret_path.stat().st_mode), 0o600)
                    secret_path.chmod(0o644)
                    fn(secret_path, f"val2-{label}")
                    self.assertEqual(stat.S_IMODE(secret_path.stat().st_mode), 0o600)
                    link_path = base / f"link-{idx}-{label}.pass"
                    link_path.symlink_to(secret_path)
                    with self.assertRaises(OSError):
                        fn(link_path, "should-fail")

            # p2p_cluster_smoke port lock directory and O_NOFOLLOW protection.
            if os.name != "nt":
                runtime_dir = base / "xdg-runtime"
                runtime_dir.mkdir(mode=0o700)
                with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime_dir)}):
                    lock_path = p2p_mod.port_lock_path()
                self.assertEqual(lock_path.parent, runtime_dir / "geocoin-p2p-smoke")
                self.assertEqual(stat.S_IMODE(lock_path.parent.stat().st_mode), 0o700)
                with p2p_mod.FileLock(lock_path):
                    self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)
                target_file = base / "victim.txt"
                target_file.write_text("untouched", encoding="utf-8")
                bad_lock = base / "symlink.lock"
                bad_lock.symlink_to(target_file)
                with self.assertRaises(OSError):
                    with p2p_mod.FileLock(bad_lock):
                        pass

            # node_rpc_smoke role collision must reject equal usernames even when passwords differ.
            with self.assertRaises(RuntimeError):
                rpc_mod.validate_rpc_roles("same-user", "same-user")
            rpc_mod.validate_rpc_roles("admin-user", "miner-user")

            # node_rpc_smoke start_node must pass --wallet-password-file, never --wallet-password.
            data_dir = base / "node-data"
            data_dir.mkdir()
            admin_pass_file = data_dir / "rpc-admin.pass"
            miner_pass_file = data_dir / "rpc-miner.pass"
            rpc_mod.write_private_secret_file(admin_pass_file, "admin-pw")
            rpc_mod.write_private_secret_file(miner_pass_file, "miner-pw")
            ns = types.SimpleNamespace(
                node_binary=base / "geocoin-node",
                p2p_port=19444,
                rpc_port=19445,
                rpc_user="admin",
                node_rpc_pass_file=admin_pass_file,
                rpc_miner_user="miner",
                node_rpc_miner_pass_file=miner_pass_file,
                network="degree-test",
                activation_manifest=None,
                wallet_password="super-secret-wallet-pw",
                node_wallet_password_file=None,
                debug=False,
            )
            log_path = data_dir / "geocoin-node.log"
            captured_cmd = []

            def fake_popen(cmd, **kwargs):
                captured_cmd.extend(cmd)
                return mock.MagicMock()

            with mock.patch.object(rpc_mod.subprocess, "Popen", side_effect=fake_popen):
                _, log_handle = rpc_mod.start_node(ns, data_dir, log_path)
                log_handle.close()
            self.assertNotIn("--wallet-password", captured_cmd)
            self.assertNotIn("super-secret-wallet-pw", captured_cmd)
            self.assertIn("--wallet-password-file", captured_cmd)
            wp_path = Path(captured_cmd[captured_cmd.index("--wallet-password-file") + 1])
            self.assertEqual(wp_path.read_text(encoding="utf-8"), "super-secret-wallet-pw\n")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(wp_path.stat().st_mode), 0o600)

            # node_rpc_smoke post-restart log_offset prevents stale log entries from matching.
            restart_log = base / "restart.log"
            restart_log.write_text("first run\nRPC server started\nstopped\n", encoding="utf-8")
            offset = restart_log.stat().st_size
            self.assertTrue(rpc_mod.file_contains(restart_log, "RPC server started", offset=0))
            self.assertFalse(rpc_mod.file_contains(restart_log, "RPC server started", offset=offset))

            dead_proc = mock.MagicMock()
            dead_proc.poll.return_value = 42
            dead_proc.returncode = 42
            with self.assertRaisesRegex(RuntimeError, "Node exited before RPC became ready"):
                rpc_mod.wait_for_rpc(
                    "http://127.0.0.1:1/", "u", "p", 5.0,
                    proc=dead_proc, log_path=restart_log, log_offset=offset,
                )

            alive_proc = mock.MagicMock()
            alive_proc.poll.return_value = None
            with mock.patch.object(rpc_mod, "rpc_call", return_value="ok"), \
                 mock.patch.object(rpc_mod.time, "sleep", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "before the launched node reported RPC server started"):
                    rpc_mod.wait_for_rpc(
                        "http://127.0.0.1:1/", "u", "p", 0.05,
                        proc=alive_proc, log_path=restart_log, log_offset=offset,
                    )

            with restart_log.open("a", encoding="utf-8") as handle:
                handle.write("second run\nRPC server started\n")
            with mock.patch.object(rpc_mod, "rpc_call", return_value="ok"):
                rpc_mod.wait_for_rpc(
                    "http://127.0.0.1:1/", "u", "p", 5.0,
                    proc=alive_proc, log_path=restart_log, log_offset=offset,
                )

            # Verify node_rpc_smoke.py passes proc, log_path, and log_offset on restart.
            node_smoke_src = (ROOT / "scripts/node_rpc_smoke.py").read_text(encoding="utf-8")
            self.assertIn("restart_log_offset = log_path.stat().st_size", node_smoke_src)
            self.assertIn("log_offset=restart_log_offset", node_smoke_src)

    def test_deploy_ufw_persistence_and_systemd_limits(self):
        ufw_script = (ROOT / "deploy/firewall/geocoin-node-ufw.sh").read_text(encoding="utf-8")
        systemd_unit = (ROOT / "deploy/systemd/geocoin-node.service").read_text(encoding="utf-8")

        self.assertIn("ufw reload", ufw_script)
        self.assertNotIn("iptables ", ufw_script)
        self.assertNotIn("ip6tables ", ufw_script)
        self.assertIn("# BEGIN GEOCOIN RPC DROP", ufw_script)
        self.assertIn("# END GEOCOIN RPC DROP", ufw_script)

        service_section = systemd_unit.split("[Service]", 1)[1].split("[Install]", 1)[0]
        self.assertIn("LimitNOFILE=65536", service_section)
        self.assertIn("TimeoutStopSec=180", service_section)

        if os.name == "nt" or not shutil.which("bash"):
            return

        with tempfile.TemporaryDirectory(prefix="geocoin-ufw-test-") as directory:
            base = Path(directory)
            before4 = base / "before.rules"
            before6 = base / "before6.rules"
            before4.write_text(
                "*nat\n"
                ":POSTROUTING ACCEPT [0:0]\n"
                "COMMIT\n"
                "\n"
                "*filter\n"
                ":ufw-before-input - [0:0]\n"
                "-A ufw-before-input -i lo -j ACCEPT\n"
                "COMMIT\n",
                encoding="utf-8",
            )
            before6.write_text(
                "*filter\n"
                ":ufw6-before-input - [0:0]\n"
                "-A ufw6-before-input -i lo -j ACCEPT\n"
                "COMMIT\n",
                encoding="utf-8",
            )
            before4.chmod(0o640)
            before6.chmod(0o640)

            env = {
                **os.environ,
                "UFW_BEFORE_RULES": str(before4),
                "UFW_BEFORE6_RULES": str(before6),
            }
            cmd = f'source "{ROOT / "deploy/firewall/geocoin-node-ufw.sh"}" && install_ufw_drop_rules'
            res1 = subprocess.run(["bash", "-c", cmd], env=env, text=True, capture_output=True, timeout=15)
            self.assertEqual(res1.returncode, 0, res1.stdout + res1.stderr)

            content4_first = before4.read_text(encoding="utf-8")
            content6_first = before6.read_text(encoding="utf-8")
            self.assertEqual(content4_first.count("# BEGIN GEOCOIN RPC DROP"), 1)
            self.assertEqual(content6_first.count("# BEGIN GEOCOIN RPC DROP"), 1)

            # Must be inserted before *filter COMMIT, NOT inside *nat.
            nat_part, filter_part = content4_first.split("*filter", 1)
            self.assertNotIn("GEOCOIN RPC DROP", nat_part)
            self.assertIn("-A ufw-before-input ! -i lo -p tcp --dport 3033 -j DROP", filter_part)
            self.assertIn("-A ufw-before-input ! -i lo -p tcp --dport 13030 -j DROP", filter_part)
            self.assertIn("-A ufw-before-input ! -i lo -p tcp --dport 13033 -j DROP", filter_part)
            self.assertLess(filter_part.index("# END GEOCOIN RPC DROP"), filter_part.index("COMMIT"))

            self.assertIn("-A ufw6-before-input ! -i lo -p tcp --dport 3033 -j DROP", content6_first)
            self.assertIn("-A ufw6-before-input ! -i lo -p tcp --dport 13030 -j DROP", content6_first)
            self.assertIn("-A ufw6-before-input ! -i lo -p tcp --dport 13033 -j DROP", content6_first)
            self.assertLess(content6_first.index("# END GEOCOIN RPC DROP"), content6_first.index("COMMIT"))

            self.assertEqual(stat.S_IMODE(before4.stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE(before6.stat().st_mode), 0o640)

            # Re-running must be strictly idempotent.
            res2 = subprocess.run(["bash", "-c", cmd], env=env, text=True, capture_output=True, timeout=15)
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            self.assertEqual(before4.read_text(encoding="utf-8"), content4_first)
            self.assertEqual(before6.read_text(encoding="utf-8"), content6_first)

            # Malformed rules file without *filter COMMIT fails without corrupting the file.
            bad_rules = base / "bad.rules"
            bad_rules.write_text("# no filter table\n", encoding="utf-8")
            res_bad = subprocess.run(
                ["bash", "-c", cmd],
                env={**env, "UFW_BEFORE_RULES": str(bad_rules)},
                text=True, capture_output=True, timeout=15,
            )
            self.assertNotEqual(res_bad.returncode, 0)
            self.assertEqual(bad_rules.read_text(encoding="utf-8"), "# no filter table\n")


if __name__ == "__main__":
    unittest.main()
