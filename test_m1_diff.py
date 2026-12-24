"""M1 public report and resolution checks; no payload imports."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import m1_diff

HERE = Path(__file__).resolve().parent


class DiffTests(unittest.TestCase):
    def test_empty_init_is_accepted_only_when_owned_by_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp)
            info = site / 'typing_inspection-0.4.5.dist-info'
            info.mkdir()
            package = site / 'typing_inspection'
            package.mkdir()
            entry = package / '__init__.py'
            entry.touch()
            empty_hash = '47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU'
            (info / 'RECORD').write_text(f'typing_inspection/__init__.py,sha256={empty_hash},0\n'
                                         f'{info.name}/METADATA,sha256={empty_hash},0\n')
            md = {'sha256': hashlib.sha256(b'').hexdigest()}
            self.assertEqual(m1_diff.entry_module(site, info, 'typing-inspection', md), 'typing_inspection')
            entry.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'entry_record'):
                m1_diff.entry_module(site, info, 'typing-inspection', md)

    @unittest.skipUnless(os.environ.get('M1_TEST_STORE') and os.environ.get('M1_TEST_REFERENCE_ROOT'),
                         'set M1_TEST_STORE and M1_TEST_REFERENCE_ROOT for a read-only candidate comparison')
    def test_cli_actual_installed_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / 'installed.json'
            result = subprocess.run([sys.executable, '-B', HERE / 'm1_diff.py', os.environ['M1_TEST_STORE'],
                                     report, '--root', os.environ['M1_TEST_REFERENCE_ROOT']],
                                    capture_output=True, text=True)
            data = json.loads(report.read_bytes())
            self.assertEqual(result.returncode, 0, data['errors'])
            self.assertTrue(data['ok'] and data['runtime_checked'])
            self.assertEqual(len(data['installed']), 75)
            self.assertEqual(data['installed']['psutil']['version'], '8.0.0')
            self.assertEqual(data['installed']['pillow']['module'], 'PIL')
            self.assertNotIn(os.environ['M1_TEST_REFERENCE_ROOT'], report.read_text())

    def test_git_metadata_claim_cannot_replace_source_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp)
            package = site / 'psutil'
            package.mkdir()
            info = site / 'psutil-8.0.0.dist-info'
            info.mkdir()
            target = package / '__init__.py'
            target.write_bytes(b'copied donor')
            sources = {'psutil/__init__.py': hashlib.sha256(b'from git').hexdigest()}
            with self.assertRaisesRegex(ValueError, 'git_source'):
                m1_diff.check_git_files(site, info, sources)
            target.write_bytes(b'from git')
            claim = {'url': 'https://github.com/giampaolo/psutil.git',
                     'vcs_info': {'vcs': 'git', 'commit_id': '380bd2b59c67b0e1b04bbf3a90b11744f4f96644'}}
            (info / 'direct_url.json').write_text(json.dumps(claim))
            with self.assertRaisesRegex(ValueError, 'git_claim'):
                m1_diff.check_git_files(site, info, sources)

    @unittest.skipUnless(os.environ.get('M1_TEST_STORE'), 'set M1_TEST_STORE for signed input integration')
    def test_cli_signed_store_resolves_both_platforms(self):
        work = HERE / '.work'
        work.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            report = Path(tmp) / 'diff report.json'
            result = subprocess.run([sys.executable, '-B', HERE / 'm1_diff.py',
                                     os.environ['M1_TEST_STORE'], report], capture_output=True, text=True)
            data = json.loads(report.read_bytes())
            self.assertEqual(result.returncode, 0, data['errors'])
            self.assertTrue(data['ok'])
            self.assertEqual(set(data['graphs']), {'Android', 'Linux'})
            for graph in data['graphs'].values():
                self.assertEqual(len(graph['versions']), 75)
                self.assertEqual(graph['git'], {'psutil': '380bd2b59c67b0e1b04bbf3a90b11744f4f96644'})
                self.assertIn('agent-client-protocol', graph['roots'])
                self.assertIn('socksio', graph['dependencies']['httpx'])
                self.assertNotIn('pywin32', graph['versions'])
            self.assertEqual(data['categories'], {'reuse_candidate': 52, 'conflict': 21,
                                                  'unknown_git': 1, 'missing': 1})
            self.assertEqual(data['distributions']['psutil']['category'], 'unknown_git')
            self.assertEqual(data['distributions']['defusedxml']['category'], 'missing')
            self.assertNotIn(os.environ['M1_TEST_STORE'], report.read_text())
            self.assertEqual(result.stdout + result.stderr, '', 'raw verifier output must stay private')
            self.assertEqual(data['signer'], m1_diff.recipe.P['fingerprint'])
            self.assertEqual(data['donor_count'], 74)
            self.assertEqual(data['donor_commit'], m1_diff.recipe.P['old_commit'])

    def test_reject_active_conflicting_ranges_even_with_matching_graph(self):
        for key, change in [('requirements', ["socksio>2; extra == 'socks'"]),
                            ('python', '>=3.15'), ('version', '2')]:
            with self.subTest(key=key):
                project, uv, metadata = self.graph()
                metadata['demo-pkg'][key] = change
                with self.assertRaisesRegex(ValueError, 'range|version'):
                    m1_diff.resolve(project, uv, metadata, 'Linux')

    def test_unknown_direct_sources_and_unbound_git_locks_fail(self):
        project, uv, metadata = self.graph()
        project['dependencies'].append('acp @ git+https://example.invalid/acp@main')
        with self.assertRaisesRegex(ValueError, 'source'):
            m1_diff.resolve(project, uv, metadata, 'Android')
        project['dependencies'].pop()
        uv['package'][0]['source'] = {'git': 'https://example.invalid/repo#unverified'}
        with self.assertRaisesRegex(ValueError, 'source'):
            m1_diff.resolve(project, uv, metadata, 'Android')

    def graph(self):
        condition = "platform_system == 'Android' and sys_platform == 'android' and platform_machine == 'aarch64' and python_full_version == '3.14.6'"
        project = {'name': 'hermes-agent', 'version': '1', 'requires-python': '>=3.14',
                   'dependencies': ['Demo_pkg[socks]>=1', "win;sys_platform=='win32'"],
                   'optional-dependencies': {'acp': ['acp']}}
        registry = {'registry': 'https://pypi.org/simple'}
        packages: list[dict] = [{'name': name, 'version': '1', 'source': registry}
                    for name in ('demo-pkg', 'acp', 'mobile', 'socksio')]
        packages[0]['dependencies'] = [{'name': 'mobile', 'marker': condition}]
        packages[0]['optional-dependencies'] = {'socks': [{'name': 'socksio'}]}
        packages.append({'name': 'hermes-agent', 'version': '1', 'source': {'editable': '.'},
                         'dependencies': [{'name': 'demo-pkg', 'extra': ['socks']}],
                         'optional-dependencies': {'acp': [{'name': 'acp'}]}})
        metadata = {r['name']: {'version': '1', 'requirements': []} for r in packages[:-1]}
        metadata['demo-pkg']['requirements'] = ["socksio; extra == 'socks'", 'mobile; ' + condition]
        return project, {'package': packages}, metadata

    def test_resolve_uses_target_markers_and_transitive_extras_not_host_or_pins(self):
        project, uv, metadata = self.graph()
        linux = m1_diff.resolve(project, uv, metadata, 'Linux')
        android = m1_diff.resolve(project, uv, metadata, 'Android')
        self.assertEqual(linux['roots'], ['acp', 'demo-pkg'])
        self.assertEqual(linux['dependencies']['demo-pkg'], ['socksio'])
        self.assertEqual(android['dependencies']['demo-pkg'], ['mobile', 'socksio'])
        metadata['demo-pkg']['requirements'].pop()
        with self.assertRaisesRegex(ValueError, 'graph'):
            m1_diff.resolve(project, uv, metadata, 'Android')

    def test_cli_rejects_empty_store_with_private_machine_readable_error(self):
        work = HERE / '.work'
        work.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work, prefix='private directory ') as tmp:
            root = Path(tmp)
            report = root / 'result.json'
            proc = subprocess.run([sys.executable, '-B', HERE / 'm1_diff.py', root / 'empty', report],
                                  cwd=HERE, text=True, capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertTrue(report.is_file(), 'missing JSON error report')
            result = json.loads(report.read_bytes())
            self.assertFalse(result['ok'])
            self.assertIn('missing_input', result['errors'])
            self.assertNotIn('private directory', report.read_text() + proc.stdout + proc.stderr)
