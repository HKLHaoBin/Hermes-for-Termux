"""Behavior at the M1 material, offline verification and replacement boundaries."""
import base64
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error
import zipfile

import m1_inputs
import recipe


def cli(*args, cwd=None):
    return subprocess.run([sys.executable, '-B', 'm1_inputs.py', *args],
                          cwd=cwd or HERE, capture_output=True, text=True, timeout=30)

HERE = Path(__file__).resolve().parent
PINS = json.loads((HERE / 'pins.json').read_bytes())
LOCK = HERE / 'materials.lock.json'


def wheel(extra=None, bad=None):
    data = {'pkg/__init__.py': b'pass\n', 'pkg-1.dist-info/METADATA': b'Name: pkg\nVersion: 1\n',
            'pkg-1.dist-info/WHEEL': b'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n'}
    data.update(extra or {})
    record = 'pkg-1.dist-info/RECORD'
    lines = []
    for path, raw in data.items():
        h = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
        lines.append(f'{path},sha256={h},{len(raw)}\n')
    lines.append(f'{record},,\n')
    data[record] = ''.join(lines).encode()
    if bad:
        bad(data)
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as z:
        for path, raw in data.items():
            z.writestr(path, raw)
    return out.getvalue()


class InputsTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get('M1_TEST_STORE'), 'set M1_TEST_STORE for signed donor replacement')
    def test_replace_relative_parent(self):
        store = Path(os.environ['M1_TEST_STORE']).absolute()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'work/runtime'
            app = root / 'app'
            (app / 'pm').mkdir(parents=True)
            (app / 'pm/lock.json').write_bytes(recipe.read_blob(store, PINS['inputs']['pm/lock.json']))
            donor = recipe.authenticate(base)
            recipe.unpack(recipe.read_blob(store, donor['SHA256'], donor['Size']), root, app)
            recipe.keep_unchanged(root)
            site = root / recipe.SITE
            control = base / 'control'
            shutil.copytree(site, control / recipe.SITE)
            expected = m1_inputs.replace(store, control, m1_inputs.inventory())
            self.assertEqual((len(expected['replaced']), len(expected['retained'])), (41, 11))

            proc = subprocess.run([sys.executable, '-B', HERE / 'm1_inputs.py', 'replace',
                                   store, '../work/runtime'], cwd=base / 'work', capture_output=True, timeout=90)
            result = json.loads(proc.stdout)
            self.assertEqual(proc.returncode, 0, result['errors'])
            self.assertEqual(result['replaced'], expected['replaced'])
            self.assertEqual(result['retained'], expected['retained'])
            fixed = json.loads((HERE / 'python-diff.json').read_bytes())['distributions']
            for item in expected['replaced']:
                record = site / fixed[item['name']]['directory'] / 'RECORD'
                self.assertEqual(hashlib.sha256(record.read_bytes()).hexdigest(), item['record_sha256'])

    def test_replace_rejects_unsafe_prefixes_before_reading_donor(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'runtime'
            site = root / recipe.SITE
            site.mkdir(parents=True)
            (base / 'link').symlink_to(root, target_is_directory=True)
            (base / 'file').touch()
            for name in ('link', 'link/../runtime', 'missing/../runtime', 'file/../runtime'):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'not a prepared site'):
                    m1_inputs.replace(base, base / name, [])
            (base / 'dir').mkdir()
            candidate = base / 'dir/../runtime'
            with self.assertRaisesRegex(ValueError, 'missing donor RECORD'):
                m1_inputs.replace(base, candidate, [])
            with patch.object(Path, 'is_junction', lambda p: p == base / 'dir'):
                with self.assertRaisesRegex(ValueError, 'not a prepared site'):
                    m1_inputs.replace(base, candidate, [])
            with patch.object(Path, 'is_junction', lambda p: p == root / 'venv'):
                with self.assertRaisesRegex(ValueError, 'not a prepared site'):
                    m1_inputs.replace(base, root, [])
            (site / 'child').symlink_to(root, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'link in site'):
                m1_inputs.replace(base, root, [])

    def test_replace_reports_malformed_donor_csv_as_json_error(self):
        diff = json.loads((HERE / 'python-diff.json').read_bytes())
        row = next(row for row in diff['distributions'].values()
                   if row['action'] in ('replace', 'retain'))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'runtime'
            record = root / recipe.SITE / row['directory'] / 'RECORD'
            record.parent.mkdir(parents=True)
            record.write_bytes(b'"unclosed donor record')
            stdout = io.StringIO()
            with (patch.object(m1_inputs, 'check_store', return_value={'count': 0, 'errors': {}}),
                  patch.object(sys, 'argv', ['m1_inputs.py', 'replace', str(base / 'store'), str(root)]),
                  redirect_stdout(stdout)):
                result = m1_inputs.main()
            self.assertEqual(result, 1)
            error = json.loads(stdout.getvalue())
            self.assertEqual(set(error), {'errors'})
            self.assertEqual(set(error['errors']), {'inputs'})
            self.assertTrue(error['errors']['inputs'])

    def test_only_complete_pure_wheels_are_replacement_sources(self):
        self.assertTrue(hasattr(m1_inputs, 'wheel_files'), 'no verified wheel projection')
        project = lambda b: m1_inputs.wheel_files(b, 'pkg', '1', 'py3-none-any')
        self.assertEqual(project(wheel())['pkg/__init__.py'], b'pass\n')
        for path in ('../x', '/x', 'C:/x', 'a\\b', 'a/./b', 'a//b', 'pkg.pth', 'x.pyc', 'PKG/__INIT__.PY'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                project(wheel({path: b'no'}))
        for edit in (lambda d: d.update({'pkg/__init__.py': b'fail\n'}),
                     lambda d: d.update({'extra': b''}),
                     lambda d: d.pop('pkg/__init__.py'),
                     lambda d: d.update({'pkg-1.dist-info/RECORD': b''})):
            with self.assertRaisesRegex(ValueError, 'RECORD'):
                project(wheel(bad=edit))
        with self.assertRaises(ValueError):
            m1_inputs.wheel_files(wheel(), 'pkg', '2', 'py3-none-any')
        with self.assertRaises(ValueError):
            m1_inputs.wheel_files(wheel(), 'pkg', '1', 'cp314-cp314-android_24_arm64_v8a')
        with self.assertRaisesRegex(ValueError, 'native'):
            project(wheel({'pkg/binary': b'\x7fELF'}))

    def test_recipe_fetch_offline_uses_url_and_size_not_just_digest(self):
        donor = PINS['canary']
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, 'not locked'):
                m1_inputs.read_material(tmp, 'https://example.invalid/latest', donor['SHA256'])
            url = next(r['urls'][0] for r in json.loads(LOCK.read_bytes())['materials']
                       if 'donor' in r['roles'])
            with self.assertRaisesRegex(ValueError, 'size'):
                m1_inputs.read_material(tmp, url, donor['SHA256'], '1')
            with self.assertRaisesRegex(ValueError, 'missing'):
                m1_inputs.read_material(tmp, url, donor['SHA256'], donor['Size'])

    def test_fetch_rejects_a_different_tool_before_contacting_origins(self):
        lock = json.loads(LOCK.read_bytes())
        tool = next(r for r in lock['materials'] if r['name'] == 'python')
        tool['version'] = tool['pm_version']
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / LOCK.name).write_text(json.dumps(lock))
            (path / 'm1_inputs.py').write_bytes((HERE / 'm1_inputs.py').read_bytes())
            result = cli('fetch', 'store', cwd=tmp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('material lock changed', result.stdout)
            self.assertFalse((path / 'store').exists())

    def test_cli_verify_reports_all_missing_or_corrupt_locked_blobs(self):
        rows = json.loads(LOCK.read_bytes())['materials']
        with tempfile.TemporaryDirectory() as tmp:
            first = rows[0]
            (Path(tmp) / first['sha256']).write_bytes(b'truncated')
            result = cli('verify', tmp)
            self.assertNotEqual(result.returncode, 0)
            errors = json.loads(result.stdout)['errors']
            self.assertEqual(set(errors), {r['sha256'] for r in rows})
            self.assertIn('size', errors[first['sha256']])
            self.assertIn('missing', errors[rows[-1]['sha256']])
            self.assertEqual(len(list(Path(tmp).iterdir())), 1)

    def test_acquire_only_the_locked_bytes_even_on_mirror_retry(self):
        payload = b'exact archive'
        digest = hashlib.sha256(payload).hexdigest()
        urls = ['https://origin.invalid/v1', 'https://mirror.invalid/' + digest]
        item = dict(name='example', size=len(payload), sha256=digest, urls=urls)
        calls = []

        def get(url):
            calls.append(url)
            if url == urls[0]:
                raise OSError('offline')
            return io.BytesIO(payload)

        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp)
            m1_inputs.acquire(store, item, get)
            self.assertEqual(calls, urls)
            self.assertEqual((store / digest).read_bytes(), payload)
            m1_inputs.acquire(store, item, get)
            self.assertEqual(calls, urls, 'warm cache made network call')
            (store / digest).write_bytes(b'wrong archive')
            with self.assertRaisesRegex(ValueError, 'sha256'):
                m1_inputs.acquire(store, item, get)
            self.assertEqual(calls, urls)
            (store / digest).unlink()
            with self.assertRaisesRegex(ValueError, 'size'):
                m1_inputs.acquire(store, item, lambda u: io.BytesIO(payload[:-1]))
            self.assertEqual(list(store.iterdir()), [])

    def test_acquire_retries_transient_mirror_urlerror_then_succeeds(self):
        # Regression for Actions run 51705188327: a transient URLError on the
        # hermes-assets mirror fell through to packages.termux.dev (404 for
        # these files) and failed the whole fetch. The mirror must be retried
        # (bounded) before falling through, without weakening verification.
        payload = b'exact archive'
        digest = hashlib.sha256(payload).hexdigest()
        mirror = 'https://mirror.invalid/' + digest
        termux = 'https://packages.invalid/pool/' + digest
        item = dict(name='example', size=len(payload), sha256=digest,
                    urls=[termux, mirror], prefer_mirror=True)
        calls = []
        mirror_attempts = 0

        def get(url):
            nonlocal mirror_attempts
            calls.append(url)
            if url == mirror:
                mirror_attempts += 1
                if mirror_attempts == 1:
                    raise urllib.error.URLError('transient connection reset')
                return io.BytesIO(payload)
            # Termux fallback must not be reached once the mirror retries succeed.
            raise urllib.error.HTTPError(url, 404, 'not found', {}, None)

        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp)
            result = m1_inputs.acquire(store, item, get, sleep=lambda _: None)
            self.assertEqual(result, mirror)
            self.assertEqual(calls, [mirror, mirror])
            self.assertEqual((store / digest).read_bytes(), payload)

    def test_acquire_retries_transient_errors_but_bounds_attempts(self):
        payload = b'exact archive'
        digest = hashlib.sha256(payload).hexdigest()
        urls = ['https://mirror.invalid/' + digest]
        item = dict(name='bounded', size=len(payload), sha256=digest, urls=urls)
        calls = []

        def get(url):
            calls.append(url)
            raise urllib.error.URLError('still down')

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, 'unavailable'):
                m1_inputs.acquire(Path(tmp), item, get, sleep=lambda _: None)
        self.assertGreater(len(calls), 1, 'transient error was not retried')
        self.assertLessEqual(len(calls), 3, 'retry is not bounded to 3 attempts')

    def test_web_tools_use_pinned_linux_arm64_not_android_or_x64(self):
        expected = {'node': ('26.15.1', '47740c479c839dec174bfffccda8207540211c4d33031759fa168472f2fa6420'),
                    'pnpm': ('12.15.0', '8117d65f28e627e949d5fc65d63342266326826a56fa374317bf13fe1166a50e')}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'pm').mkdir()
            tools = {}
            for key, (version, digest) in expected.items():
                main = {'sha256': digest, 'url': 'https://example.invalid/' + key}
                tools[key] = {'version': version, 'artifacts': {
                    'linux-arm64': main if key == 'node' else [main, {'sha256': 'f'*64}],
                    'linux-x64': {'sha256': '1'*64}, 'linux-arm64-bionic': {'sha256': '2'*64}}}
            (root/'pm/lock.json').write_text(json.dumps({'packages': tools}))
            self.assertEqual({k: (v, obj['sha256']) for k, v, obj in recipe.web_tools(root)}, expected)
        rows = [r for r in m1_inputs.inventory() if r['roles'] == ['web-build']]
        self.assertEqual(len(rows), len(expected))
        self.assertEqual({r['name']: (r['version'], r['sha256']) for r in rows}, expected)
        for row in rows:
            self.assertEqual(row['abi'], 'linux-arm64')
            self.assertIn('linux-arm64', row['urls'][0])
            self.assertEqual(row['source'], 'pm/lock.json')

    def test_pinned_inventory_covers_recipe_inputs_without_version_fallback(self):
        self.assertTrue(LOCK.is_file(), 'missing independent material lock')
        lock = json.loads(LOCK.read_bytes())
        self.assertEqual(lock['upstream'], PINS['upstream'])
        rows = lock['materials']
        by_digest = {r['sha256']: r for r in rows}
        self.assertEqual(len(by_digest), len(rows))
        for r in rows:
            for k in ('name', 'version', 'abi', 'license', 'source', 'roles', 'urls'):
                self.assertTrue(r[k], (k, r['name']))
            self.assertRegex(r['sha256'], '^[a-f0-9]{64}$')
            self.assertGreater(r['size'], 0)
            self.assertTrue(all(u.startswith('https://') for u in r['urls']))
        donor = PINS['canary']
        self.assertEqual(by_digest[donor['SHA256']]['size'], int(donor['Size']))
        tools = {r['name']: r['version'] for r in rows if 'tool' in r['roles']}
        self.assertEqual(tools, {'python': '3.14.6-1', 'node': '26.4.0-1', 'npm': '12.2.2',
                                 'uv': '0.12.23', 'ffmpeg': '8.1.3', 'ripgrep': '15.2.0'})
        self.assertEqual(sum('library' in r['roles'] for r in rows), 84)
        for item in PINS['build_wheels']:
            self.assertIn('build', by_digest[item['hash'][7:]]['roles'])
        python = {r['name']: r for r in rows if 'python' in r['roles']}
        self.assertEqual(python.keys(), PINS['dependencies'].keys())
        for key, (_, version, mode) in PINS['dependencies'].items():
            self.assertEqual(python[key]['version'], version)
            if mode not in ('git', 'reuse'):
                self.assertTrue(python[key]['urls'][0].endswith('/' + mode), key)
        self.assertIn(PINS['psutil'], python['psutil']['urls'][0])
