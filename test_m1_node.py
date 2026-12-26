"""Offline contract checks. No Android binaries run on the build host."""
import importlib.util
import ctypes.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import m1_node

HERE = Path(__file__).resolve().parent
PRELOAD = ctypes.util.find_library('c') or 'libc.so.6'


def temporary():
    work = HERE/'.work'
    work.mkdir(exist_ok=True)
    return tempfile.TemporaryDirectory(dir=work)


class NoticeDownloadTests(unittest.TestCase):
    def setUp(self):
        tmp = temporary()
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name)
        self.record = json.loads((HERE/'node.lock.json').read_bytes())['notice_sources']['NCSA']
        self.record.update(size=4, sha256=m1_node.sha(b'text'))

    def test_notice_503_uses_same_commit_raw_api_once(self):
        responses = [subprocess.CompletedProcess([], 22, b'503'),
                     subprocess.CompletedProcess([], 0, b'text200')]
        with patch.object(subprocess, 'run', side_effect=responses) as curl:
            m1_node.download(self.store, 'notice:NCSA', self.record)
        first, second = [call.args[0] for call in curl.call_args_list]
        self.assertEqual(first[-1], self.record['url'])
        self.assertEqual(second, first[:-1] + ['-H', 'Accept: application/vnd.github.raw+json',
            'https://api.github.com/repos/termux/termux-packages/contents/packages/'
            'termux-licenses/LICENSES/NCSA.txt?ref=650a211d92140af9a74af6c4a01b2c843cd3931d'])
        self.assertEqual(m1_node.cached(self.store, 'notice:NCSA', self.record), b'text')

    def test_fail_closed_on_either_endpoint(self):
        for prefix in ([], [subprocess.CompletedProcess([], 22, b'503')]):
            for code, body in [(22, b'404'), (0, b'text302'), (0, b'bad200'), (0, b'fake200')]:
                with self.subTest(api=bool(prefix), body=body):
                    responses = prefix + [subprocess.CompletedProcess([], code, body)]
                    with patch.object(subprocess, 'run', side_effect=responses) as curl:
                        with self.assertRaisesRegex(ValueError, 'integrity' if body.endswith(b'200') else 'fetch'):
                            m1_node.download(self.store, 'notice:NCSA', self.record)
                    self.assertEqual(curl.call_count, len(responses))
                    self.assertFalse(list(self.store.iterdir()))

    def test_503_requires_matching_pinned_termux_notice(self):
        url = self.record['url']
        for name, source in [('NCSA', url), ('notice:other', url),
                             ('notice:NCSA', url.replace(url.split('/')[5], 'main')),
                             ('notice:NCSA', url.replace('/termux/', '/other/')),
                             ('notice:NCSA', url + '?ref=main')]:
            with self.subTest(name=name, source=source):
                with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 22, b'503')) as curl:
                    with self.assertRaisesRegex(ValueError, 'fetch'):
                        m1_node.download(self.store, name, dict(self.record, url=source))
                curl.assert_called_once()


class NodeTests(unittest.TestCase):
    def test_authenticated_lock_works_on_readonly_recipe_tree(self):
        # Regression for Actions run 51708732935 (ci/cold.sh, first cold
        # assemble): the jail mounts /recipe read-only with no .work, so
        # signed_packages must not create HERE/.work or scratch under it.
        # Old code did TemporaryDirectory(dir=HERE/'.work') and mkdir'd it,
        # which raises PermissionError on the ro mount. Assert the fix uses
        # system temp: pre-seed HERE/.work with no writable subdir creation
        # is not enough on a writable host, so also assert no new temp entry
        # appears under HERE/.work during authenticated_lock(base).
        import m1_node as node
        work = HERE / '.work'
        work.mkdir(exist_ok=True)
        before = set(work.iterdir())
        try:
            lock = node.authenticated_lock()
            self.assertEqual(lock['fingerprint'], node.SIGNER)
            self.assertEqual(set(work.iterdir()), before,
                             'auth created scratch under HERE/.work (fails on ro /recipe in jail)')
        finally:
            pass

    def test_authenticated_node_closure(self):
        self.assertIsNotNone(importlib.util.find_spec('m1_node'), 'missing independent Node recipe')
        import m1_node as node
        lock = node.authenticated_lock()
        self.assertEqual(lock['fingerprint'], 'CC72CF8BA7DBFA0182877D045A897D96E57CF20C')
        self.assertEqual(set(lock['packages']), {'nodejs', 'libc++', 'libicu', 'libsqlite',
                         'libffi', 'c-ares', 'zlib', 'openssl', 'openssl3', 'ca-certificates', 'resolv-conf'})
        pkg = lock['packages']['nodejs']
        self.assertEqual((pkg['version'], pkg['architecture'], pkg['size']), ('26.15.1', 'aarch64', 10673880))
        self.assertEqual(pkg['sha256'], 'bd130fc00e08c570b8e4f0041b884fc949e359ce259981417a954588e27f94c5')
        self.assertEqual(lock['npm']['version'], '12.2.2')
        self.assertEqual(lock['npm']['sha256'], '07fecbf753e2c3bc10ebeb3e9ed8738f6a0cc1292998b79e2e9f1dd2a5525e0c')

    def test_snapshot_and_lock_tampering(self):
        import m1_node as node
        with temporary() as tmp:
            base = Path(tmp)
            shutil.copytree(HERE/'trust/node', base/'trust/node')
            shutil.copyfile(HERE/'node.lock.json', base/'node.lock.json')
            for file in (base/'node.lock.json', *(base/'trust/node').iterdir()):
                original = file.read_bytes()
                file.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
                with self.subTest(name=file.name), self.assertRaises(ValueError):
                    node.authenticated_lock(base)
                file.write_bytes(original)

    def test_fetch_refuses_damaged_cache_before_network(self):
        lock = json.loads((HERE/'node.lock.json').read_bytes())
        with temporary() as tmp:
            store = Path(tmp)/'cold cache'
            store.mkdir()
            bad = store/lock['packages']['nodejs']['sha256']
            bad.write_bytes(b'truncated')
            proc = subprocess.run([sys.executable, '-B', 'm1_node.py', 'fetch', store],
                                  cwd=HERE, capture_output=True, timeout=15)
            self.assertNotEqual(proc.returncode, 0, 'fetch ignored broken Node archive')
            self.assertIn(b'integrity: nodejs', proc.stderr)
            self.assertEqual(list(store.iterdir()), [bad])
            self.assertEqual(bad.read_bytes(), b'truncated')

    def test_install_rejects_damage_without_touching_candidate(self):
        lock = json.loads((HERE/'node.lock.json').read_bytes())
        with temporary() as tmp:
            store, root = Path(tmp)/'cache', Path(tmp)/'candidate with space'
            store.mkdir()
            tools = root/'tools'
            tools.mkdir(parents=True)
            pkg = lock['packages']['c-ares']
            (store/pkg['sha256']).write_bytes(bytes(pkg['size']))
            proc = subprocess.run([sys.executable, '-B', 'm1_node.py', 'install', store, root],
                                  cwd=HERE, capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(b'integrity: c-ares', proc.stderr)
            self.assertEqual(list(root.rglob('*')), [tools])

    def test_install_rejects_existing_entry(self):
        with temporary() as tmp:
            store, root = Path(tmp)/'cache', Path(tmp)/'candidate'
            (root/'tools').mkdir(parents=True)
            (root/'bin').mkdir()
            sentinel = root/'bin/npm'
            sentinel.write_bytes(b'already occupied')
            proc = subprocess.run([sys.executable, '-B', 'm1_node.py', 'install', store, root],
                                  cwd=HERE, capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(b'occupied', proc.stderr)
            self.assertEqual(sentinel.read_bytes(), b'already occupied')

    def test_isolated_public_entrypoints(self):
        import m1_node as node
        with temporary() as tmp:
            root = Path(tmp)/'root with spaces'
            exe = root/'tools/node/data/data/com.termux/files/usr/bin/node'
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b'#!/bin/sh\nprintf "%s\\n" "${LD_LIBRARY_PATH-clean}" "${LD_PRELOAD-clean}" "$HERMES_NODE" "$@"\n')
            exe.chmod(0o755)
            self.assertTrue(hasattr(node, 'entrypoints'), 'missing public launchers')
            node.entrypoints(root)
            for cmd in ('node', 'npm', 'npx'):
                out = subprocess.check_output(['sh', './bin/'+cmd, 'two words'], cwd=root, text=True,
                    env={**os.environ, 'LD_LIBRARY_PATH':'/work/old', 'LD_PRELOAD':PRELOAD,
                         'HFT_HOME':'/isolated/home'})
                lines = out.splitlines()
                self.assertEqual(lines[0], 'clean')
                self.assertEqual(lines[1], 'clean')
                self.assertTrue(lines[2].endswith('/root with spaces/bin/node'))
                self.assertEqual(lines[-1], 'two words')
                if cmd != 'node':
                    self.assertTrue(lines[-2].endswith('/tools/npm/lib/node_modules/npm/bin/'+cmd+'-cli.js'))

    def test_lifecycle_node_resolves_local_commands(self):
        import m1_node as node
        with temporary() as tmp:
            root = Path(tmp)/'payload with spaces'
            workspace = Path(tmp)/'workspace with spaces'
            project = workspace/'packages/app'
            local = project/'node_modules/.bin'
            parent = workspace/'node_modules/.bin'
            exe = root/'tools/node'/node.PREFIX.lstrip('/')/'bin/node'
            cli = root/'tools/npm/lib/node_modules/npm/bin/npm-cli.js'

            def executable(path, body):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('#!/bin/sh\nset -eu\n'+body+'\n')
                path.chmod(0o755)

            # Run the generated public shell launcher, substituting only the
            # private Android executable. Its child must resolve both tools by name.
            executable(exe, 'printf "%s\\n" "$PATH" "$(command -v node)" "${LD_LIBRARY_PATH-clean}"\n'
                            'exec hft-local "two words"')
            executable(local/'node', 'exit 99')
            for tool in ('getconf', 'od'):
                executable(local/tool, ': >"$HFT_HOME/shadowed"; echo 16384')
            executable(local/'hft-local', 'printf "%s\\n" "$0" "$1"\nexec hft-parent')
            executable(parent/'hft-parent', 'printf "%s\\n" "$0"')
            (project/'package.json').write_text('{}')
            node.entrypoints(root)
            extra = Path(tmp)/'other/node_modules/.bin'
            extra.mkdir(parents=True)
            (project.parent/'node_modules/.bin').mkdir(parents=True)  # not injected
            alias = Path(tmp)/'node_modules/.bin'
            alias.parent.mkdir()
            alias.symlink_to(extra, target_is_directory=True)
            inherited = (f'{local}:{parent}:{extra}:{alias}::.:node_modules/.bin:/old/bin:'
                         f'{workspace}/pack*/node_modules/.bin:{workspace}/$(printf packages)/node_modules/.bin')
            env = dict(PATH=inherited, HFT_HOME=tmp, LD_LIBRARY_PATH='/old/lib',
                       npm_package_json=str(project/'package.json'), npm_lifecycle_event='smoke',
                       npm_node_execpath=str(exe), npm_execpath=str(cli))
            tools = [str(local/'hft-local'), 'two words', str(parent/'hft-parent')]
            self.assertEqual(subprocess.check_output(['hft-local', 'two words'], cwd=project,
                             env=env, text=True, timeout=5).splitlines(), tools)

            def run(cmd, **changes):
                return subprocess.run(['/bin/sh', root/'bin'/cmd], cwd=project, env={**env, **changes},
                                      text=True, capture_output=True, timeout=5)

            system = node.PREFIX+'/bin:/system/bin'
            identity = [str(root/'bin/node'), 'clean']
            # npx delegates to npm exec: both export npm-cli.js, not npx-cli.js.
            for event in ('smoke', 'npx'):
                with self.subTest(event=event):
                    child = run('node', npm_lifecycle_event=event)
                    self.assertEqual(child.returncode, 0, child.stderr)
                    self.assertEqual(child.stdout.splitlines(),
                                     [f'{root}/bin:{local}:{parent}:{system}', *identity, *tools])

            for cmd, changes in [('node', {'npm_lifecycle_event': ''}),
                                 ('node', {'npm_node_execpath': str(root/'bin/node')}),
                                 ('node', {'npm_execpath': str(cli.with_name('npx-cli.js'))}),
                                 ('node', {'npm_package_json': 'app/package.json'}),
                                 ('node', {'PATH': f'{extra}::node_modules/.bin:/old/bin'}),
                                 ('npm', {}), ('npx', {})]:
                with self.subTest(cmd=cmd, changed=list(changes)):
                    child = run(cmd, **changes)
                    self.assertEqual(child.stdout.splitlines(), [f'{root}/bin:{system}', *identity])
                    self.assertEqual(child.returncode, 127, 'unexpected local command resolution')
            self.assertFalse((Path(tmp)/'shadowed').exists(), 'lifecycle PATH shadowed page probe')

    def test_probe_rejects_host_before_network(self):
        self.assertTrue((HERE/'node_probe.cjs').is_file(), 'missing Node probe')
        if shutil.which('node'):
            result = subprocess.run(['node', 'node_probe.cjs', 'online'], cwd=HERE,
                                    capture_output=True, timeout=10, env={k:v for k,v in os.environ.items()
                                    if k in ('PATH','SystemRoot','SYSTEMROOT','COMSPEC')})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'platform', result.stderr)

    if os.environ.get('HFT_NODE_STORE'):
        def test_real_offline_install(self):
            # Explicit integration gate: the SHA store is mandatory here. This
            # runs only the host recipe/readelf, never the downloaded binaries.
            store = Path(os.environ['HFT_NODE_STORE']).resolve(strict=True)
            with temporary() as tmp:
                root = Path(tmp)/'test root'
                (root/'tools').mkdir(parents=True)
                sentinel = root/'tools/python'
                sentinel.write_bytes(b'no changes')
                proc = subprocess.run(['python3', '-B', 'm1_node.py', 'install', store, root],
                                      cwd=HERE, text=True, capture_output=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                result = json.loads(proc.stdout)['result']
                self.assertEqual(result['node']['version'], '26.15.1')
                self.assertEqual(result['npm']['version'], '12.2.2')
                self.assertEqual(sentinel.read_bytes(), b'no changes')
                prefix = root/'tools/node/data/data/com.termux/files/usr'
                import hashlib
                notices = result['notices']
                self.assertEqual(len(notices), 11)
                for package, row in notices.items():
                    self.assertNotIn('unresolved', row, package)
                    notice = prefix/row['file']
                    self.assertTrue(notice.is_file() and not notice.is_symlink())
                    self.assertEqual(hashlib.sha256(notice.read_bytes()).hexdigest(), row['sha256'])
                self.assertEqual(notices['libicu']['sha256'],
                                 'e09827667e0bb3c808b2a463548ba814a5e6249b67353234d70c8dfc2bcc417d')
                self.assertEqual(notices['openssl']['sha256'], notices['openssl3']['sha256'])
                self.assertEqual({p.name for p in (prefix/'lib').iterdir()}, {
                    'libc++_shared.so', 'libffi.so', 'libcares.so', 'libz.so.1', 'libsqlite3.so',
                    'libcrypto.so.4', 'libssl.so.4', 'libicudata.so.79', 'libicuuc.so.79', 'libicui18n.so.79'})
                for path in [prefix/'bin/node', *(prefix/'lib').iterdir()]:
                    out = subprocess.check_output(['readelf', '-dW', path], text=True,
                                                  env={**os.environ, 'LC_ALL': 'C'})
                    self.assertNotIn('/data/data/', out)
                    if path.name != 'libc++_shared.so':
                        self.assertIn('[$ORIGIN/../lib]' if path.name == 'node' else '[$ORIGIN]', out)
                self.assertTrue((prefix/'etc/tls/cert.pem').read_bytes().count(b'BEGIN CERTIFICATE') > 1)
                self.assertEqual(len(list((root/'tools/npm/lib/node_modules/npm').rglob('npm-cli.js'))), 1)