"""Behavior at the M1 material, offline verification and replacement boundaries."""
import base64
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

import m1_inputs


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
