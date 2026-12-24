"""M1 public report and resolution checks; no payload imports."""
import base64
from contextlib import chdir, redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import m1_diff

HERE = Path(__file__).resolve().parent


def path_disclosed(text, value):
    if not value.is_absolute():
        return False
    raw = str(value)
    forms = {raw, raw.replace('\\', '/')}
    variants = forms | {json.dumps(form)[1:-1] for form in forms}
    pattern = (r'(?<![A-Za-z0-9_./\\-])(?:'
               + '|'.join(sorted((re.escape(form) for form in variants), key=len, reverse=True))
               + r')(?![A-Za-z0-9_.-])')
    return re.search(pattern, text) is not None


class DiffTests(unittest.TestCase):
    def test_disclosure_oracle_catches_descendants_and_windows_escaped_paths(self):
        posix = PurePosixPath('/srv/private/store')
        windows = PureWindowsPath(r'C:\private\store')
        for value in (posix, windows):
            with self.subTest(value=value):
                exact = str(value)
                descendant = str(value / 'inputs' / 'uv.lock')
                self.assertTrue(path_disclosed(json.dumps({'path': exact}), value))
                self.assertTrue(path_disclosed(json.dumps({'path': descendant}), value))
                self.assertTrue(path_disclosed('path=' + descendant, value))
                self.assertTrue(path_disclosed('path=' + value.joinpath('inputs', 'uv.lock').as_posix(), value))
        self.assertFalse(path_disclosed(json.dumps({'runtime_checked': True, 'store_name': 'store'}),
                                        PurePosixPath('runtime')))
        self.assertFalse(path_disclosed(json.dumps({'runtime_checked': True, 'store_name': 'store'}), posix))
        self.assertFalse(path_disclosed(json.dumps({'sibling': '/srv/private/store-archive/file'}), posix))

    def test_installed_runtime_relative_parent(self):
        # A one-package comparison, including RECORD, source and non-executable ELF tables.
        from test_m1_python import elf

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'work/runtime'
            app = root / 'app'
            app.mkdir(parents=True)
            (app / 'install-stamp.json').write_text(json.dumps({'commit': m1_diff.recipe.P['upstream']}))
            (app / 'main.py').write_bytes(b'pass\n')
            site = root / m1_diff.recipe.SITE
            info = site / 'psutil-1.dist-info'
            info.mkdir(parents=True)
            (site / 'psutil').mkdir()
            entry = 'psutil/__init__.py'
            metadata = info.name + '/METADATA'
            files = {entry: b'pass\n', metadata: b'Name: psutil\nVersion: 1\n'}
            with (info / 'RECORD').open('w') as record:
                for key, data in files.items():
                    (site / key).write_bytes(data)
                    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')
                    record.write(f'{key},sha256={digest},{len(data)}\n')
            image = elf()
            (site / 'psutil/_psutil.abi3.so').write_bytes(image)
            project = {'version': '1', 'dependencies': ['psutil'], 'optional-dependencies': {'acp': []},
                       'scripts': {'example': 'main:run'}}
            uv = {'package': [{'name': 'psutil', 'version': '1', 'source': {'registry': 'https://pypi.org/simple'}},
                              {'name': 'hermes-agent', 'version': '1', 'source': {'editable': '.'},
                               'dependencies': [{'name': 'psutil'}]}]}
            md = {'psutil': {'version': '1', 'requirements': []}}
            graphs = {s: m1_diff.resolve(project, uv, md, s) for s in ('Linux', 'Android')}
            fixed = {'psutil': {'metadata_sha256': hashlib.sha256(files[metadata]).hexdigest()}}
            sources = {entry: hashlib.sha256(files[entry]).hexdigest()}

            def compare(path):
                return m1_diff.installed_runtime(path, {}, project, uv, graphs, fixed, sources)

            expected = compare(root)
            self.assertEqual(expected['psutil']['native_sha256'], hashlib.sha256(image).hexdigest())
            with chdir(root.parent):
                relative = Path('../work/runtime')
                with self.subTest(check='source files'):
                    m1_diff.check_git_files(relative / m1_diff.recipe.SITE, info, sources)
                self.assertEqual(compare(relative), expected)
                (app / 'main.py').write_bytes(b'')
                with self.assertRaisesRegex(m1_diff.Mismatch, '^app_entry$'):
                    compare(relative)

    def test_installed_rejects_distribution_separator_substitution(self):
        project = {'version': '1', 'dependencies': ['psutil'], 'optional-dependencies': {'acp': []},
                   'scripts': {}}
        uv = {'package': [{'name': 'psutil', 'version': '1', 'source': {'registry': 'https://pypi.org/simple'}},
                          {'name': 'hermes-agent', 'version': '1', 'source': {'editable': '.'},
                           'dependencies': [{'name': 'psutil'}]}]}
        metadata = {'psutil': {'version': '1', 'requirements': []}}
        graphs = {s: m1_diff.resolve(project, uv, metadata, s) for s in ('Linux', 'Android')}
        for separator in ('_', '.'):
            with self.subTest(separator=separator), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / 'runtime'
                app = root / 'app'
                app.mkdir(parents=True)
                (app / 'install-stamp.json').write_text(json.dumps({'commit': m1_diff.recipe.P['upstream']}))
                info = root / m1_diff.recipe.SITE / f'psutil{separator}1.dist-info'
                info.mkdir(parents=True)
                raw_metadata = b'Name: psutil\nVersion: 1\n'
                (info / 'METADATA').write_bytes(raw_metadata)
                fixed = {'psutil': {'metadata_sha256': hashlib.sha256(raw_metadata).hexdigest()}}
                with self.assertRaisesRegex(m1_diff.Mismatch, '^distribution_identity:psutil$'):
                    m1_diff.installed_runtime(root, {}, project, uv, graphs, fixed, {})

    def test_installed_rejects_unsafe_prefixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'runtime'
            (root / m1_diff.recipe.SITE).mkdir(parents=True)
            (base / 'link').symlink_to(root, target_is_directory=True)
            (base / 'file').touch()
            (root / 'app').mkdir()
            (root / 'app/uv.lock').write_bytes(b'changed')

            def compare(path):
                m1_diff.installed_runtime(path, {'uv.lock': b'expected'}, {}, {}, {}, {}, {})

            with self.assertRaisesRegex(m1_diff.Mismatch, '^runtime_upstream$'):
                compare(root)
            for name in ('link', 'link/../runtime', 'missing/../runtime', 'file/../runtime'):
                with self.subTest(name=name), self.assertRaisesRegex(m1_diff.Mismatch, '^runtime_site$'):
                    compare(base / name)
            with patch.object(Path, 'is_junction', lambda p: p == root / 'app'):
                with self.assertRaisesRegex(m1_diff.Mismatch, '^runtime_file$'):
                    compare(root)
            lock = root / 'app/uv.lock'
            lock.rename(base / 'copy')
            lock.symlink_to(base / 'copy')
            with self.assertRaisesRegex(m1_diff.Mismatch, '^runtime_file$'):
                compare(root)
            lock.unlink()
            (base / 'copy').rename(lock)
            (root / 'app').rename(base / 'real')
            (root / 'app').symlink_to(base / 'real', target_is_directory=True)
            with self.assertRaisesRegex(m1_diff.Mismatch, '^runtime_file$'):
                compare(root)

    @unittest.skipUnless(os.environ.get('M1_TEST_STORE'), 'set M1_TEST_STORE for signed input integration')
    def test_cli_relative_root_still_checks_installed_upstream(self):
        store = Path(os.environ['M1_TEST_STORE']).absolute()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'work/runtime'
            (root / m1_diff.recipe.SITE).mkdir(parents=True)
            (root / 'app').mkdir()
            for row in m1_diff.inventory():
                if 'upstream' in row['roles'] and row['name'] in ('pyproject.toml', 'uv.lock'):
                    (root / 'app' / row['name']).write_bytes(m1_diff.read(store, row))
            (root / 'app/install-stamp.json').write_text('{"commit":"wrong"}')
            report = Path(tmp) / 'report.json'
            proc = subprocess.run([sys.executable, '-B', HERE / 'm1_diff.py', store, report,
                                   '--root', '../work/runtime'], cwd=root.parent, capture_output=True, timeout=90)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(json.loads(report.read_bytes())['errors'], ['runtime_upstream'])

    def test_empty_init_is_accepted_only_when_owned_by_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp)
            info = site / 'typing_inspection-0.4.5.dist-info'
            info.mkdir()
            package = site / 'typing_inspection'
            package.mkdir()
            entry = package / '__init__.py'
            entry.touch()
            (info / 'METADATA').touch()
            empty_hash = '47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU'
            (info / 'RECORD').write_text(f'typing_inspection/__init__.py,sha256={empty_hash},0\n'
                                         f'{info.name}/METADATA,sha256={empty_hash},0\n')
            md = {'sha256': hashlib.sha256(b'').hexdigest()}
            self.assertEqual(m1_diff.entry_module(site, info, 'typing-inspection', md), 'typing_inspection')
            entry.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'entry_record'):
                m1_diff.entry_module(site, info, 'typing-inspection', md)

    def test_entry_module_rejects_record_size_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp)
            info = site / 'typing_inspection-0.4.5.dist-info'
            info.mkdir()
            package = site / 'typing_inspection'
            package.mkdir()
            entry = package / '__init__.py'
            entry.write_bytes(b'')
            (info / 'METADATA').write_bytes(b'')
            empty_hash = '47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU'
            (info / 'RECORD').write_text(f'typing_inspection/__init__.py,sha256={empty_hash},1\n'
                                         f'{info.name}/METADATA,sha256={empty_hash},0\n')
            md = {'sha256': hashlib.sha256(b'').hexdigest()}
            with self.assertRaisesRegex(ValueError, 'entry_record'):
                m1_diff.entry_module(site, info, 'typing-inspection', md)

    def test_entry_module_rejects_record_rows_with_wrong_field_count(self):
        empty_hash = '47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU'
        entry_line = f'typing_inspection/__init__.py,sha256={empty_hash},0\n'
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for case, record_line in {
                    'extra entry field': entry_line.rstrip('\n') + ',extra\n',
                    'extra unrelated field': f'unrelated.py,sha256={empty_hash},0,extra\n',
                    'missing unrelated field': f'unrelated.py,sha256={empty_hash}\n'}.items():
                site = base / case
                info = site / 'typing_inspection-0.4.5.dist-info'
                info.mkdir(parents=True)
                package = site / 'typing_inspection'
                package.mkdir()
                (package / '__init__.py').write_bytes(b'')
                (info / 'METADATA').write_bytes(b'')
                metadata_line = f'{info.name}/METADATA,sha256={empty_hash},0\n'
                record = (record_line + metadata_line if case == 'extra entry field'
                          else entry_line + metadata_line + record_line)
                (info / 'RECORD').write_text(record)
                md = {'sha256': hashlib.sha256(b'').hexdigest()}
                with self.subTest(case=case), self.assertRaisesRegex(ValueError, 'entry_record'):
                    m1_diff.entry_module(site, info, 'typing-inspection', md)

    def test_cli_report_path_resolution_error_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store = base / 'store'
            store.mkdir()
            report = base / 'report.json'
            with (patch.object(Path, 'resolve', side_effect=RuntimeError('symlink loop')),
                  patch.object(sys, 'argv', ['m1_diff.py', str(store), str(report)]),
                  redirect_stderr(io.StringIO()) as err):
                result = m1_diff.main()
            self.assertEqual(result, 2)
            self.assertIn('report_write_failed', err.getvalue())
            self.assertFalse(report.exists(), 'wrote report despite unresolved path')

    def test_cli_refuses_to_overwrite_existing_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            report = base / 'report.json'
            original = b'{"keep": true}\n'
            report.write_bytes(original)
            with (patch.object(sys, 'argv', ['m1_diff.py', str(base / 'store'), str(report)]),
                  redirect_stderr(io.StringIO()) as err):
                result = m1_diff.main()
            self.assertEqual(result, 2)
            self.assertIn('report_write_failed', err.getvalue())
            self.assertEqual(report.read_bytes(), original)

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
            value = Path(os.environ['M1_TEST_REFERENCE_ROOT'])
            self.assertFalse(path_disclosed(report.read_text(), value))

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
            value = Path(os.environ['M1_TEST_STORE'])
            self.assertFalse(path_disclosed(report.read_text(), value))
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
