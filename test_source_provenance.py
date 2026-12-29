from __future__ import annotations

import hashlib
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from pathlib import PurePosixPath


MODULE = runpy.run_path(str(Path(__file__).with_name('source-provenance.py')))
GLOBALS = MODULE['save'].__globals__


class SourceProvenanceTests(unittest.TestCase):
    def test_policy_is_locked_to_complete_codec_set(self):
        source = MODULE['load_policy']()
        self.assertEqual(len(source['archives']), 23)
        self.assertEqual(len(source['recipes']), 23)
        self.assertEqual(len(source['_paths']), 75)

    def test_policy_rejects_reserved_and_traversal_paths(self):
        safe_relative = MODULE['safe_relative']
        with self.assertRaises(ValueError):
            safe_relative('../outside')
        with self.assertRaises(ValueError):
            safe_relative('manifest.json')

    def test_save_requires_both_declared_hashes(self):
        data = b'synthetic source evidence'
        sha = hashlib.sha256(data).hexdigest()
        row = {'path': 'archives/test.tar.xz', 'size': len(data),
               'sha256': sha, 'expected_sha256': '0' * 64}
        with tempfile.TemporaryDirectory() as directory:
            old_fetch = GLOBALS['fetch']
            GLOBALS['fetch'] = lambda url, size: data
            try:
                with self.assertRaises(ValueError):
                    MODULE['save'](Path(directory), row, 'https://example.invalid/test')
            finally:
                GLOBALS['fetch'] = old_fetch

    def test_save_rejects_oversized_download_result(self):
        data = b'oversized'
        row = {'path': 'recipes/test/build.sh', 'size': len(data) - 1,
               'sha256': hashlib.sha256(data).hexdigest()}
        with tempfile.TemporaryDirectory() as directory:
            old_fetch = GLOBALS['fetch']
            GLOBALS['fetch'] = lambda url, size: data
            try:
                with self.assertRaises(ValueError):
                    MODULE['save'](Path(directory), row, 'https://example.invalid/test')
            finally:
                GLOBALS['fetch'] = old_fetch

    def test_strict_comparison_rejects_numeric_and_boolean_coercion(self):
        self.assertFalse(MODULE['strict_equal'](1, 1.0))
        self.assertFalse(MODULE['strict_equal'](True, 1))

    def test_redirects_are_narrowly_allowlisted(self):
        handler = MODULE['LockedHTTPSRedirectHandler']()
        request = MODULE['Request'](
            'https://github.com/libjxl/libjxl/archive/refs/tags/v0.12.0.tar.gz')
        allowed = handler.redirect_request(
            request, None, 302, 'found', {},
            'https://codeload.github.com/libjxl/libjxl/tar.gz/v0.12.0')
        self.assertIn('codeload.github.com', allowed.full_url)
        xiph = MODULE['Request']('https://downloads.xiph.org/releases/opus/opus-1.6.1.tar.gz')
        allowed = handler.redirect_request(
            xiph, None, 302, 'found', {},
            'https://ftp.osuosl.org/pub/xiph/releases/opus/opus-1.6.1.tar.gz')
        self.assertIn('ftp.osuosl.org', allowed.full_url)
        with self.assertRaises(ValueError):
            handler.redirect_request(request, None, 302, 'found', {},
                                     'https://evil.example/archive.tar.gz')

    def test_verify_output_rejects_tampered_manifest_and_extra_directory(self):
        data_a, data_b = b'a', b'b'
        source = {
            'lock_sha256': '0' * 64,
            'archives': [{
                'package': 'fixture', 'version': '1', 'path': 'archives/fixture.tar',
                'size': 1, 'sha256': hashlib.sha256(data_a).hexdigest(),
                'expected_sha256': hashlib.sha256(data_a).hexdigest(),
                'url': 'https://example.invalid/a',
            }],
            'recipes': [{
                'package': 'fixture', 'commit': '1' * 40, 'files': [{
                    'path': 'recipes/fixture/build.sh', 'remote_path': 'packages/fixture/build.sh',
                    'size': 1, 'sha256': hashlib.sha256(data_b).hexdigest(),
                }],
            }],
            '_paths': {PurePosixPath('archives/fixture.tar'), PurePosixPath('recipes/fixture/build.sh')},
        }
        old_loader = GLOBALS['load_policy']
        GLOBALS['load_policy'] = lambda: source
        try:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root/'archives').mkdir()
                (root/'recipes/fixture').mkdir(parents=True)
                (root/'archives/fixture.tar').write_bytes(data_a)
                (root/'recipes/fixture/build.sh').write_bytes(data_b)
                (root/'manifest.json').write_text(
                    json.dumps(MODULE['canonical_result'](source)), encoding='utf-8')
                (root/'unexpected').mkdir()
                with self.assertRaises(ValueError):
                    MODULE['verify_output'](root)
                (root/'unexpected').rmdir()
                manifest = MODULE['canonical_result'](source)
                manifest['schema'] = 1.0
                (root/'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
                with self.assertRaises(ValueError):
                    MODULE['verify_output'](root)
        finally:
            GLOBALS['load_policy'] = old_loader


if __name__ == '__main__':
    unittest.main()
