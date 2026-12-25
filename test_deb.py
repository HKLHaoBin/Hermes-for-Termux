"""Unit tests for ci/deb-checks.py pure functions (no dpkg-deb needed)."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "ci"))

import importlib.util

_spec = importlib.util.spec_from_file_location(
    "deb_checks",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "ci", "deb-checks.py"),
)
deb_checks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(deb_checks)

GOOD_CONTROL = """Package: hermes-for-termux
Version: 1.0.8-1
Architecture: aarch64
Maintainer: HKLHaoBin <146098469+HKLHaoBin@users.noreply.github.com>
Installed-Size: 12345
Priority: optional
Section: utils
Homepage: https://github.com/HKLHaoBin/Hermes-for-Termux
Description: Hermes for Termux (non-official independent package)
 Independent package; data preserved on uninstall.
"""

PREFIX = "./data/data/com.termux/files/usr"


class ControlTests(unittest.TestCase):
    def test_good_control_passes(self):
        fields = deb_checks.parse_control(GOOD_CONTROL)
        self.assertEqual(fields["Package"], "hermes-for-termux")
        self.assertEqual(deb_checks.check_control(fields), [])

    def test_wrong_architecture_rejected(self):
        fields = deb_checks.parse_control(
            GOOD_CONTROL.replace("aarch64", "arm64")
        )
        errors = deb_checks.check_control(fields)
        self.assertTrue(any("Architecture" in e for e in errors), errors)

    def test_nonpositive_installed_size_rejected(self):
        fields = deb_checks.parse_control(
            GOOD_CONTROL.replace("Installed-Size: 12345", "Installed-Size: 0")
        )
        errors = deb_checks.check_control(fields)
        self.assertTrue(any("Installed-Size" in e for e in errors), errors)

    def test_provides_hermes_rejected(self):
        fields = deb_checks.parse_control(
            GOOD_CONTROL + "Provides: hermes\n"
        )
        errors = deb_checks.check_control(fields)
        self.assertTrue(any("Provides" in e for e in errors), errors)

    def test_conflicts_hermes_rejected(self):
        fields = deb_checks.parse_control(
            GOOD_CONTROL + "Conflicts: hermes-agent\n"
        )
        errors = deb_checks.check_control(fields)
        self.assertTrue(any("Conflicts" in e for e in errors), errors)

    def test_breaks_hermes_rejected(self):
        fields = deb_checks.parse_control(
            GOOD_CONTROL + "Breaks: hermes\n"
        )
        errors = deb_checks.check_control(fields)
        self.assertTrue(any("Breaks" in e for e in errors), errors)

    def test_provides_unrelated_passes(self):
        fields = deb_checks.parse_control(
            GOOD_CONTROL + "Provides: unrelated-thing\n"
        )
        self.assertEqual(deb_checks.check_control(fields), [])


class ContentsTests(unittest.TestCase):
    def _good_entries(self):
        return [
            ("drwxr-xr-x", PREFIX + "/"),
            ("drwxr-xr-x", PREFIX + "/bin/"),
            ("-rwxr-xr-x", PREFIX + "/bin/hermes-ft"),
            ("drwxr-xr-x", PREFIX + "/lib/"),
            ("drwxr-xr-x", PREFIX + "/lib/hermes-for-termux/"),
            ("-rwxr-xr-x", PREFIX + "/lib/hermes-for-termux/hermes-ft"),
            ("-rw-r--r--", PREFIX + "/lib/hermes-for-termux/build.json"),
        ]

    def test_good_contents_passes(self):
        self.assertEqual(deb_checks.check_contents(self._good_entries()), [])

    def test_state_db_rejected(self):
        entries = self._good_entries() + [
            ("-rw-r--r--", PREFIX + "/lib/hermes-for-termux/state.db")
        ]
        errors = deb_checks.check_contents(entries)
        self.assertTrue(any("state.db" in e for e in errors), errors)

    def test_env_and_auth_rejected(self):
        for bad in (".env", "auth.json"):
            entries = self._good_entries() + [
                ("-rw-r--r--", PREFIX + "/lib/hermes-for-termux/" + bad)
            ]
            errors = deb_checks.check_contents(entries)
            self.assertTrue(any(bad in e for e in errors), (bad, errors))

    def test_outside_prefix_rejected(self):
        entries = self._good_entries() + [
            ("-rw-r--r--", "./usr/share/evil")
        ]
        errors = deb_checks.check_contents(entries)
        self.assertTrue(any("outside" in e for e in errors), errors)

    def test_wrapper_symlink_rejected(self):
        entries = self._good_entries()
        entries[2] = ("lrwxrwxrwx", PREFIX + "/bin/hermes-ft")
        errors = deb_checks.check_contents(entries)
        self.assertTrue(any("regular file" in e for e in errors), errors)

    def test_missing_launcher_rejected(self):
        entries = [e for e in self._good_entries()
                   if "lib/hermes-for-termux/hermes-ft" not in e[1]
                   or e[1].endswith("/lib/hermes-for-termux/hermes-ft")]
        # remove the lib launcher (keep build.json)
        entries = [e for e in entries
                   if e[1] != PREFIX + "/lib/hermes-for-termux/hermes-ft"]
        errors = deb_checks.check_contents(entries)
        self.assertTrue(any("hermes-ft" in e for e in errors), errors)

    def test_parse_contents_roundtrip(self):
        text = (
            "drwxr-xr-x root/root         0 ./data/data/com.termux/files/usr/\n"
            "-rwxr-xr-x root/root       123 ./data/data/com.termux/files/usr/bin/hermes-ft\n"
        )
        entries = deb_checks.parse_contents(text)
        self.assertEqual(entries[0][1], PREFIX + "/")
        self.assertEqual(entries[1][0], "-rwxr-xr-x")
        self.assertEqual(entries[1][1], PREFIX + "/bin/hermes-ft")


class SymlinkTests(unittest.TestCase):
    def test_relative_inside_lib_passes(self):
        entries = [
            (PREFIX + "/lib/hermes-for-termux/venv/bin/python",
             "python3.14"),
            (PREFIX + "/lib/hermes-for-termux/venv/bin/python3",
             "python3.14"),
        ]
        self.assertEqual(deb_checks.check_symlinks(entries), [])

    def test_absolute_symlink_rejected(self):
        entries = [
            (PREFIX + "/lib/hermes-for-termux/venv/bin/python",
             "/data/data/com.termux/files/usr/bin/python3"),
        ]
        errors = deb_checks.check_symlinks(entries)
        self.assertTrue(any("absolute" in e for e in errors), errors)

    def test_escaping_symlink_rejected(self):
        entries = [
            (PREFIX + "/lib/hermes-for-termux/venv/bin/py",
             "../../../../../../etc/passwd"),
        ]
        errors = deb_checks.check_symlinks(entries)
        self.assertTrue(any("escapes" in e for e in errors), errors)

    def test_symlink_to_sibling_dir_inside_lib_passes(self):
        entries = [
            (PREFIX + "/lib/hermes-for-termux/bin/node",
             "../tools/node/bin/node"),
        ]
        self.assertEqual(deb_checks.check_symlinks(entries), [])


class ResidualTests(unittest.TestCase):
    def test_standard_prefix_whitelisted(self):
        payloads = {
            "wrapper": deb_checks.EXPECTED_WRAPPER.encode(),
            "elf-runpath": b"\x7fELF/data/data/com.termux/files/usr/lib\x00",
        }
        self.assertEqual(deb_checks.scan_residuals(payloads), [])

    def test_work_residual_detected(self):
        payloads = {"x": b"path is /.work/build/foo"}
        errors = deb_checks.scan_residuals(payloads)
        self.assertTrue(any("/.work/" in e for e in errors), errors)

    def test_isolated_work_detected(self):
        payloads = {"x": "/isolated/work/tree/file"}
        errors = deb_checks.scan_residuals(payloads)
        self.assertTrue(any("/isolated/work" in e for e in errors), errors)

    def test_hft_test_detected(self):
        payloads = {"x": "run hft test now"}
        errors = deb_checks.scan_residuals(payloads)
        self.assertTrue(any("hft test" in e for e in errors), errors)

    def test_upstream_app_relative_work_refs_pass(self):
        # Exact shapes found in the real assembled tree (M1 artifact):
        # upstream app/ ships its own build scripts that reference a
        # relative/variable payload scratch dir and a fixed /out mount.
        # These are resolved at that script's runtime, not baked-in
        # build-host paths, and must not fail the deb re-open checks.
        payloads = {
            "test_termux_runtime_libs.py":
                'scratch = tmp_path / "payload/.work/runtime-libs/extract/liba"',
            "action.yml":
                "termux-build/payload/.work/resolved.txt\n"
                "termux-build/payload/.work/build_set.txt",
            "termux_build.sh":
                '--lock "$PAYLOAD_ROOT/.work/tree/uv.lock" \\\n'
                'C_RESOLVED="/out/.work/resolved.txt"\n'
                'C_BUILD_SET="/out/.work/build_set.txt"',
            "build_deb.sh":
                'python3 - "$PAYLOAD_ABS/.work/resolved.txt" '
                '"$PAYLOAD_ABS/.work/build_set.txt"\n'
                '--root "$ROOT" --requirements "$ROOT/.work/resolved-reqs.txt"',
        }
        self.assertEqual(deb_checks.scan_residuals(payloads), [])

    def test_absolute_build_checkout_work_detected(self):
        for text in (
            "/home/runner/work/repo/.work/first/runtime",
            b"\x7fELF\x00/home/runner/.work/first/runtime\x00",
            "ROOT=/srv/build/.work/first/runtime",
        ):
            errors = deb_checks.scan_residuals({"x": text})
            self.assertTrue(any("/.work/" in e for e in errors), (text, errors))

    def test_prefix_alone_not_flagged_but_work_is(self):
        payloads = {
            "x": "/data/data/com.termux/files/usr/lib/hermes-for-termux/.work/x"
        }
        errors = deb_checks.scan_residuals(payloads)
        self.assertTrue(errors, errors)


class WrapperTests(unittest.TestCase):
    def test_expected_wrapper_passes(self):
        self.assertEqual(deb_checks.check_wrapper(deb_checks.EXPECTED_WRAPPER), [])
        self.assertEqual(
            deb_checks.check_wrapper(deb_checks.EXPECTED_WRAPPER.encode()), []
        )

    def test_wrapper_mismatch_rejected(self):
        bad = "#!/bin/sh\nexec hermes-ft \"$@\"\n"
        errors = deb_checks.check_wrapper(bad)
        self.assertTrue(errors)

    def test_wrapper_missing_at_rejected(self):
        bad = (
            "#!/data/data/com.termux/files/usr/bin/sh\n"
            "exec /data/data/com.termux/files/usr/lib/hermes-for-termux/hermes-ft\n"
        )
        self.assertTrue(deb_checks.check_wrapper(bad))


class TreeInputTests(unittest.TestCase):
    def test_clean_tree_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "app"))
            with open(os.path.join(tmp, "hermes-ft"), "w") as f:
                f.write("#!/bin/sh\n")
            self.assertEqual(deb_checks.check_tree_inputs(tmp), [])

    def test_state_db_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "state.db"), "w") as f:
                f.write("x")
            errors = deb_checks.check_tree_inputs(tmp)
            self.assertTrue(any("state.db" in e for e in errors), errors)

    def test_nested_env_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "app"))
            with open(os.path.join(tmp, "app", ".env"), "w") as f:
                f.write("x")
            errors = deb_checks.check_tree_inputs(tmp)
            self.assertTrue(any(".env" in e for e in errors), errors)

    def test_work_dir_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".work"))
            errors = deb_checks.check_tree_inputs(tmp)
            self.assertTrue(any(".work" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
