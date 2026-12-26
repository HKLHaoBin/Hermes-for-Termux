"""Pure deb checks and a Linux packaging round trip with a synthetic tree."""

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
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
NOTICE = PREFIX + "/share/doc/hermes-for-termux/THIRD-PARTY-NOTICES.txt"
HERE = Path(__file__).resolve().parent


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("dpkg-deb")
                     and shutil.which("bash"), "needs Linux, dpkg-deb and bash")
class NoticePackageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="synthetic deb ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tree = self.root / "runtime"
        for directory in ("app", "venv", "bin", "dist-webapp"):
            (self.tree / directory).mkdir(parents=True)
        for name in ("hermes-ft", "bin/node", "build.json"):
            (self.tree / name).write_bytes(b"fixture\n")
        self.deb = self.root / "test.deb"
        self.stage = self.root / "unpacked"
        self.notice = self.stage / NOTICE

    def build(self):
        subprocess.run(["bash", HERE / "packaging/deb/build-deb.sh", self.tree, self.deb],
                       check=True, capture_output=True)
        subprocess.run(["dpkg-deb", "-R", self.deb, self.stage], check=True, capture_output=True)

    def check_deb(self):
        return subprocess.run([sys.executable, "-B", HERE / "ci/deb-checks.py", self.deb],
                              capture_output=True, text=True)

    def pack_links(self, links, notice_first=True):
        # Control member from the fixture, explicit data order independent of dpkg sorting.
        control = subprocess.check_output(["dpkg-deb", "--ctrl-tarfile", self.deb])
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:") as archive:
            archive.add(self.stage / PREFIX, arcname=PREFIX,
                        filter=lambda m: None if m.name == NOTICE else m)
            if notice_first:
                archive.add(self.notice, arcname=NOTICE)
            for name, kind, target in links:
                member = tarfile.TarInfo(name)
                member.type, member.linkname = kind, target
                archive.addfile(member)
            if not notice_first:
                archive.add(self.notice, arcname=NOTICE)
        with self.deb.open("wb") as out:
            out.write(b"!<arch>\n")
            for name, body in (("debian-binary", b"2.0\n"), ("control.tar", control),
                               ("data.tar", data.getvalue())):
                out.write(f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(body):<10}`\n".encode())
                out.write(body + (b"\n" if len(body) % 2 else b""))

    def assert_notice_failure(self):
        result = self.check_deb()
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertIs(report["ok"], False)
        self.assertTrue(any("notice" in e for e in report["errors"]))
        self.assertEqual(result.stderr, "")
        for token in ("/", "CANARY", self.notice.name, "hft test", ".work"):
            self.assertNotIn(token, result.stdout)

    def test_symlink_alias_before_canonical_notice(self):
        self.build()
        for target in (PREFIX + "/other", "/CANARY"):
            with self.subTest(target=target):
                self.pack_links([(NOTICE[2:], tarfile.SYMTYPE, target)], notice_first=False)
                self.assert_notice_failure()

    def test_notice_links_in_either_direction_are_private(self):
        self.build()
        runtime = PREFIX + "/lib/hermes-for-termux/"
        for name, kind, target in (
            (runtime + self.notice.name, tarfile.LNKTYPE, NOTICE),
            (runtime + "CANARY link to other", tarfile.LNKTYPE, NOTICE[2:]),
            (runtime + "CANARY", tarfile.LNKTYPE, NOTICE.replace("/doc/", "//doc/./")),
            (NOTICE, tarfile.LNKTYPE, runtime + "build.json"),
            (runtime + "CANARY -> other", tarfile.SYMTYPE, "../.." + NOTICE[len(PREFIX):]),
            (runtime + "CANARY", tarfile.SYMTYPE, NOTICE[1:]),
        ):
            with self.subTest(name=name, kind=kind):
                self.pack_links([(name, kind, target)])
                self.assert_notice_failure()

    def test_notice_aliases_expand_components_before_parent_traversal(self):
        self.build()
        runtime = PREFIX + "/lib/hermes-for-termux/"
        doc = "../../share/doc/hermes-for-termux"
        notice = doc + "/" + self.notice.name
        for name, target in ((self.notice.name, "d/d/" + notice),
                             ("CANARY", "d/" + notice),
                             ("CANARY", "chain/d/" + notice),
                             ("CANARY", "d/d/" + doc)):
            with self.subTest(target=target):
                self.pack_links([(runtime + name, tarfile.SYMTYPE, target),
                                 (runtime + "chain", tarfile.SYMTYPE, "d"),
                                 (runtime + "d", tarfile.SYMTYPE, ".")], notice_first=False)
                self.assert_notice_failure()

    def test_runtime_links_use_resolved_directory_for_parent_traversal(self):
        (self.tree / "venv/bin").mkdir()
        self.build()
        runtime = PREFIX + "/lib/hermes-for-termux/"
        self.pack_links([(runtime + "bin/normal", tarfile.SYMTYPE, "../build.json"),
                         (runtime + "alias", tarfile.SYMTYPE, "chain/../../build.json"),
                         (runtime + "chain", tarfile.SYMTYPE, "d/d/venv/bin"),
                         (runtime + "d", tarfile.SYMTYPE, ".")])
        result = self.check_deb()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"ok": True, "errors": []})

    def test_hard_link_to_symlink_is_a_runtime_path_component(self):
        self.build()
        runtime = PREFIX + "/lib/hermes-for-termux/"
        self.pack_links([(runtime + "p", tarfile.SYMTYPE, "bin"),
                         (runtime + "q", tarfile.LNKTYPE, runtime + "p"),
                         (runtime + "x", tarfile.SYMTYPE, "q/node")])
        result = self.check_deb()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(json.loads(result.stdout), {"ok": True, "errors": []})
        self.assertEqual(result.stderr, "")

    def test_hard_link_target_follows_symlink_components_to_regular_file(self):
        self.build()
        runtime = PREFIX + "/lib/hermes-for-termux/"
        self.pack_links([(runtime + "p", tarfile.SYMTYPE, "bin"),
                         (runtime + "q", tarfile.LNKTYPE, runtime + "p/node")])
        result = self.check_deb()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(json.loads(result.stdout), {"ok": True, "errors": []})
        self.assertEqual(result.stderr, "")

    def test_invalid_hardlink_alias_preempts_member_diagnostics(self):
        self.build()
        runtime = PREFIX + "/lib/hermes-for-termux/"
        source = runtime + "s"
        alias = NOTICE[2:] + ".CANARY"
        for indirect in (False, True):
            with self.subTest(indirect=indirect):
                links = [(source, tarfile.SYMTYPE, self.notice.name)]
                if indirect:
                    links.append((runtime + "q", tarfile.LNKTYPE, source))
                self.pack_links(links)
                clean = self.check_deb()
                self.assertEqual(clean.returncode, 0, clean.stdout)
                links.append((alias, tarfile.LNKTYPE, links[-1][0]))
                self.pack_links(links)
                result = self.check_deb()
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, "")
                self.assertEqual(json.loads(result.stdout), {
                    "ok": False, "errors": ["expected exactly one regular 0644 Webapp notice"]})

    def test_unresolved_notice_paths_preempt_other_diagnostics(self):
        self.build()
        runtime = PREFIX + "/lib/hermes-for-termux/"
        target = "d/d/../../share/doc/hermes-for-termux/" + self.notice.name
        for hop in ("d", "missing", "build.json"):
            with self.subTest(hop=hop):
                self.pack_links([(runtime + "CANARY", tarfile.SYMTYPE, target),
                                 (runtime + "d", tarfile.SYMTYPE, hop),
                                 (runtime + "bin/.env", tarfile.REGTYPE, "")])
                self.assert_notice_failure()

    def test_unrelated_names_and_links_are_not_notices(self):
        self.build()
        runtime = PREFIX + "/lib/hermes-for-termux/"
        self.notice.with_name(self.notice.name + " -> file ").write_bytes(b"other")
        self.pack_links([(runtime + "copy link to file", tarfile.LNKTYPE, runtime + "build.json"),
                         (runtime + "alias -> file", tarfile.SYMTYPE, "build.json")])
        result = self.check_deb()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"ok": True, "errors": []})

    def test_truncated_data_returns_private_json(self):
        self.build()
        self.pack_links([])
        self.deb.write_bytes(self.deb.read_bytes()[:-512])
        self.assert_notice_failure()

    def test_bad_notice_bytes_do_not_enter_residual_diagnostics(self):
        self.build()
        original = self.notice.read_bytes()
        marker = b"CANARY hft test /isolated/work /build/.work/private"
        self.notice.write_bytes(marker + original[len(marker):])
        self.pack_links([])
        self.assert_notice_failure()

        # A similarly named but independent file must still be scanned.
        self.notice.write_bytes(original)
        other = self.notice.with_name(self.notice.name + " link to other ")
        other.write_bytes(marker)
        self.pack_links([])
        result = self.check_deb()
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertFalse(report["ok"])
        self.assertTrue(any("residual" in e and other.name in e for e in report["errors"]))

    def test_bad_notice_bytes_preempt_other_member_diagnostics(self):
        self.build()
        self.notice.write_bytes(b"X" * 48888)
        runtime = self.stage / PREFIX / "lib/hermes-for-termux"
        for other in ("CANARY", ".env"):
            with self.subTest(other=other):
                (runtime / other).write_bytes(b"hft test")
                self.pack_links([])
                self.assert_notice_failure()
                (runtime / other).unlink()

    def test_notice_installed_outside_runtime_before_sizing(self):
        self.build()
        self.assertTrue(self.notice.is_file(), "missing packaged Webapp notice")
        self.assertEqual(self.notice.lstat().st_mode, stat.S_IFREG | 0o644)
        self.assertEqual(list(self.stage.rglob(self.notice.name)), [self.notice])
        data = self.notice.read_bytes()
        self.assertEqual(len(data), 48888)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "c13bae2c2d2ed912d98f1ce9a68d5bb7fead0f582d3533dc04deaadc3eac9020")
        size = subprocess.check_output(["dpkg-deb", "-f", self.deb, "Installed-Size"])
        self.assertEqual(int(size), int(subprocess.check_output(
            ["du", "-sk", self.stage / PREFIX]).split()[0]))
        result = self.check_deb()
        self.assertEqual(result.returncode, 0)
        self.assertTrue(json.loads(result.stdout)["ok"])

    def test_invalid_notice_input_refused_before_packaging(self):
        recipe = HERE / "packaging/deb"
        for name in ("build-deb.sh", "control.template"):
            shutil.copyfile(recipe / name, self.root / name)
        source = self.root / self.notice.name
        original = recipe / source.name
        for case in ("missing", "symlink", "fifo", "changed", "lf"):
            with self.subTest(case=case):
                source.unlink(missing_ok=True)
                if case == "symlink":
                    source.symlink_to(original)
                elif case == "fifo":
                    subprocess.run(["mkfifo", source], check=True)
                elif case == "changed":
                    source.write_bytes(b"CANARY" + original.read_bytes()[6:])
                elif case == "lf":
                    data = original.read_bytes().replace(b"\r\n", b"\n")
                    if data == original.read_bytes():
                        data = original.read_bytes().replace(b"\n", b"\r\n")
                    source.write_bytes(data)
                result = subprocess.run(["bash", self.root / "build-deb.sh", self.tree, self.deb],
                                        capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.deb.exists())
                self.assertIn("notice", result.stderr)
                self.assertNotIn("/", result.stdout + result.stderr)
                self.assertNotIn("CANARY", result.stdout + result.stderr)

    def test_reopen_rejects_invalid_notice_without_echoing_input(self):
        self.build()
        data = self.notice.read_bytes()
        alias = self.notice.with_name(self.notice.name + " CANARY")
        for case in ("missing", "alias", "symlink", "mode", "changed", "lf"):
            with self.subTest(case=case):
                self.notice.unlink(missing_ok=True)
                alias.unlink(missing_ok=True)
                if case == "alias":
                    alias.write_bytes(data)
                elif case == "symlink":
                    self.notice.symlink_to("/CANARY")
                elif case == "mode":
                    self.notice.write_bytes(data)
                    self.notice.chmod(0o600)
                elif case == "changed":
                    self.notice.write_bytes(b"CANARY" + data[6:])
                elif case == "lf":
                    variant = data.replace(b"\r\n", b"\n")
                    if variant == data:
                        variant = data.replace(b"\n", b"\r\n")
                    self.notice.write_bytes(variant)
                subprocess.run(["dpkg-deb", "--build", "--root-owner-group", self.stage, self.deb],
                               check=True, capture_output=True)
                result = self.check_deb()
                self.assertEqual(result.returncode, 1)
                report = json.loads(result.stdout)
                self.assertFalse(report["ok"])
                self.assertTrue(any("notice" in e for e in report["errors"]))
                self.assertNotIn("/", result.stdout + result.stderr)
                self.assertNotIn("CANARY", result.stdout + result.stderr)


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
            ("-rw-r--r--", NOTICE),
        ]

    def test_good_contents_passes(self):
        self.assertEqual(deb_checks.check_contents(self._good_entries()), [])

    def test_exactly_one_regular_notice_required(self):
        entries = self._good_entries()
        for extra in ([], [entries[-1]] * 2, [("lrwxrwxrwx", NOTICE)],
                      [("-rwxr-xr-x", NOTICE)], [("hrw-r--r--", NOTICE)]):
            with self.subTest(extra=extra):
                errors = deb_checks.check_contents(entries[:-1] + extra)
                self.assertTrue(any("notice" in e for e in errors))

    def test_runtime_copy_of_canonical_notice_is_rejected(self):
        runtime_copy = PREFIX + "/lib/hermes-for-termux/THIRD-PARTY-NOTICES.txt"
        errors = deb_checks.check_contents(
            self._good_entries() + [("-rw-r--r--", runtime_copy)]
        )
        self.assertEqual(errors, [deb_checks.NOTICE_ENTRY_ERROR])

    def test_nested_runtime_copy_of_canonical_notice_is_rejected(self):
        runtime_copy = PREFIX + "/lib/hermes-for-termux/app/THIRD-PARTY-NOTICES.txt"
        errors = deb_checks.check_contents(
            self._good_entries() + [("-rw-r--r--", runtime_copy)]
        )
        self.assertEqual(errors, [deb_checks.NOTICE_ENTRY_ERROR])

    def test_runtime_hardlink_copy_of_canonical_notice_is_rejected(self):
        runtime = PREFIX + "/lib/hermes-for-termux/"
        entries = self._good_entries() + [
            ("-rw-r--r--", runtime + "0"),
            deb_checks._Link(
                "hrw-r--r--", runtime + "THIRD-PARTY-NOTICES.txt", runtime + "0"
            ),
        ]
        self.assertEqual(deb_checks.check_contents(entries), [deb_checks.NOTICE_ENTRY_ERROR])

    def test_runtime_symlink_to_missing_notice_name_is_not_a_copy(self):
        runtime = PREFIX + "/lib/hermes-for-termux/"
        entries = self._good_entries() + [
            deb_checks._Link("lrwxrwxrwx", runtime + "s", "THIRD-PARTY-NOTICES.txt"),
        ]
        self.assertEqual(deb_checks.check_contents(entries), [])

    def test_hardlink_to_missing_runtime_notice_symlink_is_not_copy(self):
        runtime = PREFIX + "/lib/hermes-for-termux/"
        entries = self._good_entries() + [
            deb_checks._Link("lrwxrwxrwx", runtime + "s", "THIRD-PARTY-NOTICES.txt"),
            deb_checks._Link("hrw-r--r--", runtime + "q", runtime + "s"),
        ]
        self.assertEqual(deb_checks.check_contents(entries), [])

    def test_runtime_notice_duplicate_through_parent_components_is_rejected(self):
        runtime_copy = PREFIX + "/bin/../lib/hermes-for-termux/THIRD-PARTY-NOTICES.txt"
        errors = deb_checks.check_contents(
            self._good_entries() + [("-rw-r--r--", runtime_copy)]
        )
        self.assertEqual(errors, [deb_checks.NOTICE_ENTRY_ERROR])

    def test_notice_cannot_be_used_as_an_implicit_directory(self):
        descendant = NOTICE + "/CANARY/.env"
        errors = deb_checks.check_contents(
            self._good_entries() + [("-rw-r--r--", descendant)]
        )
        self.assertEqual(errors, [deb_checks.NOTICE_ENTRY_ERROR])

    def test_hard_link_target_follows_symlink_components(self):
        runtime = PREFIX + "/lib/hermes-for-termux/"
        entries = self._good_entries() + [
            ("drwxr-xr-x", runtime + "bin/"),
            ("-rwxr-xr-x", runtime + "bin/node"),
            deb_checks._Link("lrwxrwxrwx", runtime + "p", "bin"),
            deb_checks._Link("hrw-r--r--", runtime + "q", runtime + "p/node"),
        ]
        self.assertEqual(deb_checks.check_contents(entries), [])

    def test_hard_link_preserves_final_symlink_target(self):
        runtime = PREFIX + "/lib/hermes-for-termux/"
        entries = self._good_entries() + [
            ("drwxr-xr-x", runtime + "bin/"),
            deb_checks._Link("lrwxrwxrwx", runtime + "p", "bin"),
            deb_checks._Link("lrwxrwxrwx", runtime + "bin/s", "."),
            deb_checks._Link("hrw-r--r--", runtime + "q", runtime + "p/s"),
            deb_checks._Link("lrwxrwxrwx", runtime + "x", "q/build.json"),
        ]
        self.assertEqual(deb_checks.check_contents(entries), [])

    def test_hard_link_target_chain_at_hop_limit_is_not_counted_twice(self):
        runtime = PREFIX + "/lib/hermes-for-termux/"
        chain = [runtime + "bin/s%02d" % index for index in range(1, 41)]
        entries = self._good_entries() + [
            ("drwxr-xr-x", runtime + "bin/"),
            ("-rwxr-xr-x", runtime + "bin/node"),
            deb_checks._Link("lrwxrwxrwx", runtime + "p", "bin"),
        ]
        entries.extend(
            deb_checks._Link(
                "lrwxrwxrwx", path,
                "s%02d" % (index + 1) if index < 40 else "node",
            )
            for index, path in enumerate(chain, 1)
        )
        entries.append(deb_checks._Link("hrw-r--r--", runtime + "q", runtime + "p/s01"))
        self.assertEqual(deb_checks.check_contents(entries), [])

    def test_character_device_named_notice_is_not_dropped_by_parser(self):
        text = "\n".join([
            "drwxr-xr-x root/root 0 1970-01-01 00:00 " + PREFIX + "/",
            "drwxr-xr-x root/root 0 1970-01-01 00:00 " + PREFIX + "/bin/",
            "-rwxr-xr-x root/root 7 1970-01-01 00:00 " + PREFIX + "/bin/hermes-ft",
            "drwxr-xr-x root/root 0 1970-01-01 00:00 " + PREFIX + "/lib/",
            "drwxr-xr-x root/root 0 1970-01-01 00:00 " + PREFIX + "/lib/hermes-for-termux/",
            "-rwxr-xr-x root/root 7 1970-01-01 00:00 " + PREFIX + "/lib/hermes-for-termux/hermes-ft",
            "-rw-r--r-- root/root 48888 1970-01-01 00:00 " + NOTICE,
            "crw-r--r-- root/root 1,3 1970-01-01 00:00 " + NOTICE,
        ])
        entries = deb_checks.parse_contents(text)
        self.assertEqual(deb_checks.check_contents(entries), [deb_checks.NOTICE_ENTRY_ERROR])

    def test_long_hard_link_chain_returns_private_notice_error(self):
        runtime = PREFIX + "/lib/hermes-for-termux/"
        chain = [runtime + "h%04d" % index for index in range(1100)]
        # Link targets are carried by _Link, matching parse_contents output.
        links = [
            deb_checks._Link("hrw-r--r--", path, NOTICE if index == len(chain) - 1 else chain[index + 1])
            for index, path in enumerate(chain)
        ]
        entries = self._good_entries() + links
        self.assertEqual(deb_checks.check_contents(entries), [deb_checks.NOTICE_ENTRY_ERROR])

    def test_notice_name_is_not_a_whitespace_delimited_token(self):
        for suffix in (" ", " extra", " -> another file"):
            text = "-rw-r--r-- root/root 48888 1970-01-01 00:00 " + NOTICE + suffix + "\n"
            self.assertEqual(deb_checks.parse_contents(text), [("-rw-r--r--", NOTICE + suffix)])

    def test_listing_does_not_promote_link_target_to_member(self):
        for target in (PREFIX + "/other", "/CANARY"):
            with self.subTest(target=target):
                line = "lrwxrwxrwx root/root 0 1970-01-01 00:00 " + NOTICE[2:] + " -> " + target
                parsed = deb_checks.parse_contents(line)
                self.assertEqual(parsed, [("lrwxrwxrwx", NOTICE[2:])])
                self.assertEqual(deb_checks.check_contents(parsed + self._good_entries()),
                                 [deb_checks.NOTICE_ENTRY_ERROR])

    def test_listing_reverse_and_ambiguous_links_fail_closed(self):
        for name in ("copy", "copy link to CANARY"):
            text = "hrw-r--r-- root/root 0 " + PREFIX + "/" + name + " link to " + NOTICE
            entries = self._good_entries() + deb_checks.parse_contents(text)
            self.assertEqual(deb_checks.check_contents(entries), [deb_checks.NOTICE_ENTRY_ERROR])

    def test_member_alias_through_directory_link_declared_later(self):
        runtime = PREFIX + "/lib/hermes-for-termux/"
        alias = runtime + "d/d/../.." + NOTICE[len(PREFIX):]
        entries = self._good_entries() + [("-rw-r--r--", alias)]
        entries += deb_checks.parse_contents("lrwxrwxrwx root/root 0 " + runtime + "d -> .")
        self.assertEqual(deb_checks.check_contents(iter(entries)), [deb_checks.NOTICE_ENTRY_ERROR])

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
    def test_notice_parent_link_is_private_in_either_direction(self):
        runtime = PREFIX + "/lib/hermes-for-termux/"
        parent = NOTICE.rsplit("/", 1)[0]
        for name, target in ((parent, "../../lib/hermes-for-termux"),
                             (runtime + "CANARY", "d/d/../.." + parent[len(PREFIX):])):
            with self.subTest(name=name):
                links = [(name, target), {"name": runtime + "d", "linkname": "."}]
                self.assertEqual(deb_checks.check_symlinks(iter(links)), [deb_checks.NOTICE_ENTRY_ERROR])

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
