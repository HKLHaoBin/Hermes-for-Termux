from __future__ import annotations

import hashlib
import json
import os
import re
import runpy
import tarfile
import tempfile
import unittest
from unittest import mock
from pathlib import Path

MODULE = runpy.run_path(str(Path(__file__).with_name('codec_build.py')))


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class CodecBuildTests(unittest.TestCase):
    def test_candidate_receipt_is_bound_and_rejects_replay(self):
        policy = MODULE['load_builder_policy']()
        receipt = {
            'schema': 1,
            'candidate': {'head': 'a' * 40, 'inputs': 'b' * 64},
            'builder': {'commit': 'c' * 40, 'tree': 'd' * 40, 'arch': 'aarch64',
                        'library': 'bionic', 'format': 'debian'},
            'packages': [{'name': name, 'version': '1', 'filename': f'{name}_1_aarch64.deb',
                          'sha256': 'e' * 64, 'size': 1,
                          'architecture': 'aarch64',
                          'members': [{'member': 'data/data/com.termux/files/usr/lib/' + name,
                                       'kind': 'file', 'sha256': 'f' * 64, 'size': 1}]}
                         for name in policy['packages']],
            'payload_members': [{'package': policy['packages'][0],
                                 'target': 'runtime-libs/lib/' + policy['packages'][0],
                                 'kind': 'file', 'sha256': 'f' * 64, 'size': 1}],
            'bundle_sha256': '1' * 64,
        }
        MODULE['check_receipt_identity'](receipt, 'a' * 40, 'b' * 64, 'c' * 40, 'd' * 40)
        with self.assertRaises(ValueError):
            MODULE['check_receipt_identity'](receipt, 'e' * 40, 'b' * 64, 'c' * 40, 'd' * 40)
        with self.assertRaises(ValueError):
            MODULE['check_receipt_identity'](receipt, 'a' * 40, 'f' * 64, 'c' * 40, 'd' * 40)

    def test_stage_sources_rejects_package_set_or_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            builder = root / 'builder'
            (source / 'archives').mkdir(parents=True)
            (source / 'recipes' / 'fixture').mkdir(parents=True)
            (builder / 'packages' / 'fixture').mkdir(parents=True)
            archive = b'archive'
            recipe = b'TERMUX_PKG_NAME=fixture\n'
            (source / 'archives' / 'fixture.tar.xz').write_bytes(archive)
            (source / 'recipes' / 'fixture' / 'build.sh').write_bytes(recipe)
            (source / 'manifest.json').write_text(json.dumps({
                'schema': 1, 'lock_sha256': '1' * 64, 'errors': [],
                'archives': [{'package': 'fixture', 'version': '1',
                              'path': 'archives/fixture.tar.xz',
                              'url': 'https://example.invalid/fixture.tar.xz',
                              'size': len(archive), 'sha256': digest(archive),
                              'expected_sha256': digest(archive)}],
                'recipes': [{'package': 'fixture', 'commit': '2' * 40, 'files': [{
                    'path': 'recipes/fixture/build.sh',
                    'remote_path': 'packages/fixture/build.sh',
                    'size': len(recipe), 'sha256': digest(recipe)}]}],
            }), encoding='utf-8')
            with self.assertRaises(ValueError):
                MODULE['stage_sources'](source, builder, root / 'cache', {'other'},
                                        builder_commit='3' * 40, builder_tree='4' * 40,
                                        verify_source=False, verify_builder=False)
            (source / 'archives' / 'fixture.tar.xz').write_bytes(b'tampered')
            with self.assertRaises(ValueError):
                MODULE['stage_sources'](source, builder, root / 'cache2', {'fixture'},
                                        builder_commit='3' * 40, builder_tree='4' * 40,
                                        verify_source=False, verify_builder=False)

    def test_stage_sources_overlays_differing_builder_recipe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            builder = root / 'builder'
            (source / 'archives').mkdir(parents=True)
            (source / 'recipes' / 'fixture').mkdir(parents=True)
            (builder / 'packages' / 'fixture').mkdir(parents=True)
            archive = b'archive'
            recipe = b'TERMUX_PKG_NAME=fixture\n'
            (source / 'archives' / 'fixture.tar.xz').write_bytes(archive)
            (source / 'recipes' / 'fixture' / 'build.sh').write_bytes(recipe)
            (builder / 'packages' / 'fixture' / 'build.sh').write_bytes(b'old recipe\n')
            (source / 'manifest.json').write_text(json.dumps({
                'schema': 1, 'lock_sha256': '1' * 64, 'errors': [],
                'archives': [{'package': 'fixture', 'version': '1',
                              'path': 'archives/fixture.tar.xz',
                              'url': 'https://example.invalid/fixture.tar.xz',
                              'size': len(archive), 'sha256': digest(archive),
                              'expected_sha256': digest(archive)}],
                'recipes': [{'package': 'fixture', 'commit': '2' * 40, 'files': [{
                    'path': 'recipes/fixture/build.sh',
                    'remote_path': 'packages/fixture/build.sh',
                    'size': len(recipe), 'sha256': digest(recipe)}]}],
            }), encoding='utf-8')
            MODULE['stage_sources'](source, builder, root / 'cache', {'fixture'},
                                    builder_commit='3' * 40, builder_tree='4' * 40,
                                    verify_source=False, verify_builder=False)
            self.assertEqual((builder / 'packages' / 'fixture' / 'build.sh').read_bytes(), recipe)

    @unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_NOFOLLOW'),
                         'requires POSIX no-follow directory opens')
    def test_stage_sources_rejects_symlinked_recipe_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            builder = root / 'builder'
            (source / 'archives').mkdir(parents=True)
            (source / 'recipes' / 'fixture').mkdir(parents=True)
            builder.mkdir()
            outside = root / 'outside'
            outside.mkdir()
            (builder / 'packages').symlink_to(outside, target_is_directory=True)
            archive = b'archive'
            recipe = b'TERMUX_PKG_NAME=fixture\n'
            (source / 'archives' / 'fixture.tar.xz').write_bytes(archive)
            (source / 'recipes' / 'fixture' / 'build.sh').write_bytes(recipe)
            (source / 'manifest.json').write_text(json.dumps({
                'schema': 1, 'lock_sha256': '1' * 64, 'errors': [],
                'archives': [{'package': 'fixture', 'version': '1',
                              'path': 'archives/fixture.tar.xz',
                              'url': 'https://example.invalid/fixture.tar.xz',
                              'size': len(archive), 'sha256': digest(archive),
                              'expected_sha256': digest(archive)}],
                'recipes': [{'package': 'fixture', 'commit': '2' * 40, 'files': [{
                    'path': 'recipes/fixture/build.sh',
                    'remote_path': 'packages/fixture/build.sh',
                    'size': len(recipe), 'sha256': digest(recipe)}]}],
            }), encoding='utf-8')
            with self.assertRaises((ValueError, OSError)):
                MODULE['stage_sources'](source, builder, root / 'cache', {'fixture'},
                                        builder_commit='3' * 40, builder_tree='4' * 40,
                                        verify_source=False, verify_builder=False)
            self.assertFalse((outside / 'fixture' / 'build.sh').exists())

    def test_build_packages_invokes_termux_script_with_bash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            builder = root / 'builder'
            output = root / 'output'
            builder.mkdir()
            output.mkdir()
            package = output / 'fixture_1_aarch64.deb'
            package.write_bytes(b'placeholder')
            policy = {'jobs': 2, 'arch': 'aarch64', 'format': 'debian', 'library': 'bionic'}
            with mock.patch.object(MODULE['subprocess'], 'run') as run, \
                    mock.patch.dict(MODULE['build_packages'].__globals__, {'deb_metadata': lambda path: {
                        'Package': 'fixture', 'Version': '1', 'Architecture': 'aarch64'}}):
                MODULE['build_packages'](builder, output, ['fixture'], policy)
            command = run.call_args.args[0]
            self.assertEqual(command[:2], ['bash', str(builder / 'build-package.sh')])
            self.assertNotIn('-a', command)
            self.assertIn('-I', command)
            self.assertNotIn('-F', command)

    def test_overlay_replaces_only_existing_payload_members_and_binds_mapping(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            extracted = root / 'extracted'
            usr = extracted / 'data/data/com.termux/files/usr/lib'
            usr.mkdir(parents=True)
            target = root / 'runtime-libs/lib'
            target.mkdir(parents=True)
            (usr / 'libfixture.so').write_bytes(b'new')
            (usr / 'not-in-payload.so').write_bytes(b'ignored')
            (target / 'libfixture.so').write_bytes(b'old')
            mapped = MODULE['overlay_existing'](root, extracted, 'fixture')
            self.assertEqual((target / 'libfixture.so').read_bytes(), b'new')
            self.assertEqual([row['target'] for row in mapped], ['runtime-libs/lib/libfixture.so'])
            with self.assertRaises(ValueError):
                MODULE['overlay_existing'](root, root / 'missing', 'fixture')

    def test_bundle_rejects_unsafe_or_unlisted_members(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'unsafe.tar'
            with tarfile.open(path, 'w') as archive:
                item = tarfile.TarInfo('../escape.deb')
                item.size = 1
                archive.addfile(item, __import__('io').BytesIO(b'x'))
            with tarfile.open(path, 'r') as archive:
                with self.assertRaises(ValueError):
                    MODULE['safe_tar_members'](archive, {'fixture.deb': {}})

    def test_codec_environment_inventory_does_not_require_bootstrapped_meson(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        self.assertNotIn(' meson ', inventory)

    def test_codec_environment_installs_jq_for_termux_builder(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        install = script.split('apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \\\n', 1)[1].split('ln -sf', 1)[0]
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        self.assertRegex(install, r'(?m)\bjq\b')
        self.assertRegex(inventory, r'(?m)\bjq\b')

    def test_codec_environment_installs_gnupg_for_termux_builder(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        install = script.split('apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \\\n', 1)[1].split('ln -sf', 1)[0]
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        self.assertRegex(install, r'(?m)\bgnupg\b')
        self.assertRegex(inventory, r'(?m)\bgnupg\b')

    def test_codec_environment_enables_termux_exec_for_on_device_builder(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        install = script.split('apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \\\n', 1)[1].split('ln -sf', 1)[0]
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        self.assertRegex(install, r'(?m)\btermux-exec\b')
        self.assertRegex(inventory, r'(?m)\btermux-exec\b')
        self.assertIn('export LD_PRELOAD="$PREFIX/lib/libtermux-exec.so', script)


if __name__ == '__main__':
    unittest.main()
