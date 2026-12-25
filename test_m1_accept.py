"""Local contract tests. Never start a Gateway, access a profile or call a model."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import m1_accept as accept


HERE = Path(__file__).resolve().parent
ROUTES = ('foreground', 'background', 'pty', 'execute_code')


def python_reports(*, external=True):
    """Serialized child-probe fixtures shared with the host CI command tests."""
    base = 'tools/python/data/data/com.termux/files/usr/'
    std = base+'lib/python3.14/'
    dyn = std+'lib-dynload/'
    inside = {'ssl': std+'ssl.py', 'sqlite3': std+'sqlite3/__init__.py',
              'array': dyn+'array.cpython-314.so', '_sqlite3': dyn+'_sqlite3.so',
              '_ssl': dyn+'_ssl.cpython-314-aarch64-linux-android.so',
              'anydoc._anydoc': 'venv/lib/python3.14/site-packages/anydoc/_anydoc.abi3.so'}
    outside = {'ssl': 'lib/python3.13/ssl.py', 'sqlite3': 'lib/python3.13/sqlite3/__init__.py',
               'array': 'built-in', '_sqlite3': 'lib/python3.13/lib-dynload/_sqlite3.cpython-313.so',
               '_ssl': 'lib/python3.13/lib-dynload/_ssl.so'}
    internal = dict(version='3.14.6', python=['libpython3.14.so', 'libpython3.so'],
                    imports=['array', 'ssl', 'sqlite3', 'anydoc'])
    host = (dict(status='verified', version='3.13.5', python=['libpython3.13.so'],
                 imports=['array', 'ssl', 'sqlite3']) if external else {'status':'not-installed'})
    shared = ['runtime-libs/lib/libssl.so.3', 'runtime-libs/lib/libcrypto.so.3',
              'runtime-libs/lib/libsqlite3.so', base+'lib/libpython3.14.so', base+'lib/libpython3.so']
    system = ['lib/libssl.so.3.1', 'lib/libcrypto.so.3', 'lib/libsqlite3.so', 'lib/libpython3.13.so']
    paths = dict(upstream='a6a705983d77be85fa50121eb5f7768f4f6c321d', complete=external)
    for route in ROUTES:
        extra = {}
        if route in ('background', 'pty'):
            extra = dict(process_status=['running', 'exited'])
        if route == 'execute_code':
            extra = dict(cell_status='success', kernel_ended=True)

        def proof(control, exe, modules, libs):
            mapped = sorted(libs + [p for p in modules.values() if p.endswith('.so')])
            return deepcopy(dict(control, exe=exe, modules=modules, libraries=mapped, isatty=route == 'pty',
                                 exit_code=0, challenge_verified=True, child_verified=True, status='verified', **extra))

        paths[route] = dict(internal=proof(internal, base+'bin/python3.14', inside, shared),
                            external_python=proof(host, 'bin/python3.13', outside, system) if external else host.copy())
    return dict(internal=internal, external_python=host, tool_paths=paths)


class Acceptance(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base / 'runtime test'
        self.root.mkdir()
        self.home = self.base / 'private home'
        self.out = self.base / 'reports'

    def private_dirs(self, paths):
        original_stat = accept.Path.stat
        directories = {paths.home, paths.out}

        def private_mode(path, *args, **kwargs):
            result = original_stat(path, *args, **kwargs)
            if path in directories:
                values = list(result)
                values[0] = (result.st_mode & ~0o777) | 0o700
                return os.stat_result(values)
            return result

        return patch.object(accept.Path, 'stat', private_mode)

    def test_refuse_non_termux_before_touching_paths(self):
        env = {'SYSTEMROOT': os.environ.get('SYSTEMROOT', ''), 'HOME': 'private-value'}
        for phase in ('offline', 'online'):
            result = subprocess.run([sys.executable, '-IBS', HERE/'m1_accept.py', phase,
                                     self.root, self.home, self.out], env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b'')
            self.assertEqual(result.stderr.strip(), b'BLOCKED: standard-termux-required')
            self.assertEqual(list(self.base.iterdir()), [self.root])

    def test_only_clean_separate_private_paths(self):
        prefix = self.base / 'prefix'
        prefix.mkdir()
        with patch.multiple(accept, PREFIX=prefix, USER_HOME=self.base):
            def check(root=self.root, home=self.home, out=self.out, **extra):
                with patch.dict(os.environ, {'PATH': str(prefix / 'bin'), **extra}, clear=True):
                    return accept.trial('offline', root, home, out)
            self.assertEqual(check().home, self.home)
            for changed in ({'home': Path('relative')}, {'out': self.root / 'report'},
                            {'out': self.home}, {'home': self.base / '..' / 'escape'},
                            {'HERMES_HOME': 'private'}, {'HFT_HOME': str(self.home)}):
                with self.assertRaises(accept.Blocked):
                    check(**changed)
            for path in (prefix/'lib/hermes-agent', prefix/'bin/hermes', self.base/'.hermes',
                         self.base/'.hermes-ft', self.home/'state.db', self.out/'previous'):
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(b'not-for-the-verifier')
                with self.assertRaises(accept.Blocked):
                    check()
                self.assertEqual(path.read_bytes(), b'not-for-the-verifier')
                path.unlink()
            self.assertEqual(check().root, self.root)
            self.assertEqual(list(self.home.iterdir()), [])
            self.assertEqual(list(self.out.iterdir()), [])

    def test_candidate_covers_payload_and_disallows_escapes(self):
        item = self.root/'one'
        item.write_bytes(b'content')
        original = accept.tree(self.root)
        self.assertRegex(original, r'^[0-9a-f]{64}$')
        item.write_bytes(b'changed')
        self.assertNotEqual(original, accept.tree(self.root))
        item.write_bytes(b'content')
        renamed = item.rename(self.root/'another')
        self.assertNotEqual(original, accept.tree(self.root))
        renamed.rename(item)
        self.assertEqual(original, accept.tree(self.root))
        link = self.root/'extern'
        os.link(item, self.base/'outside')
        with self.assertRaises(accept.Blocked):
            accept.tree(self.root)
        (self.base/'outside').unlink()
        try:
            link.symlink_to('../secret')
        except OSError:
            return  # creating Windows symlinks requires a privilege on some CI hosts
        with self.assertRaises(accept.Blocked):
            accept.tree(self.root)

    def test_candidate_requires_the_official_pair_and_webapp_bytes(self):
        files = {'index.html': b'<script src="a.js"></script>', 'a.js': b'web'}
        head = 'b' * 40
        parts = {'pins.json': {'upstream': accept.AGENT, 'tag': 'v1.0.8'},
                 'app/install-stamp.json': {'commit': accept.AGENT, 'baseVersion': '1.0.8'},
                 'webapp.json': {'upstream': accept.AGENT, 'head': head,
                                 'files': {k: hashlib.sha256(v).hexdigest() for k,v in files.items()}},
                 'manifest.json': {'target': 'linux-arm64-bionic'}}
        for name, value in parts.items():
            (self.root/name).parent.mkdir(exist_ok=True)
            (self.root/name).write_text(json.dumps(value))
        web = self.root/'dist-webapp'
        web.mkdir()
        for name, value in files.items():
            (web/name).write_bytes(value)
        with self.assertRaises(accept.Blocked):
            accept.candidate(self.root)  # no source files matching pinned Git blobs
        with patch.object(accept, 'SOURCES', {}):
            meta = accept.candidate(self.root)
            self.assertEqual(meta['recipe'], head)
            self.assertEqual(meta['web_files'], 2)
            self.assertNotIn(str(self.root), str(meta))
            (web/'a.js').write_bytes(b'changed')
            with self.assertRaises(accept.Blocked):
                accept.candidate(self.root)
            (web/'a.js').write_bytes(b'web')
            (self.root/'app/install-stamp.json').write_text('{}')
            with self.assertRaises(accept.Blocked):
                accept.candidate(self.root)

    def test_network_rejects_any_route_or_unknown_and_latches_reconnect(self):
        import errno
        import socket
        from unittest.mock import Mock
        probes = Mock(side_effect=[errno.ENETUNREACH, errno.ENETUNREACH, 0, errno.ENETUNREACH])
        with patch.object(socket, 'socket') as sockets:
            sockets.return_value.__enter__.return_value.connect_ex = probes
            with self.assertRaisesRegex(accept.Blocked, 'network'):
                with accept.Disconnected() as guard:
                    guard.check()
            self.assertGreaterEqual(probes.call_count, 3)
            for bad in (errno.EPERM, errno.ETIMEDOUT, 0):
                probes.side_effect = [errno.ENETUNREACH, bad]
                with self.assertRaises(accept.Blocked):
                    with accept.Disconnected():
                        self.fail('a timeout or IPv6 route is not offline')
            probes.side_effect = None
            probes.return_value = errno.ENETUNREACH
            with self.assertRaisesRegex(accept.Blocked, 'network'):
                with accept.Disconnected() as guard:
                    guard.check()
                    probes.return_value = 0
                    self.assertTrue(guard.failed.wait(2))
                    probes.return_value = errno.ENETUNREACH

    def probe_reports(self, libc='/apex/com.android.runtime/lib64/bionic/libc.so'):
        # Serialized observations from the three probe contracts, not device results.
        raw = (HERE/'pins.json').read_bytes()
        (self.root/'pins.json').write_bytes(raw)
        pins = json.loads(raw)
        inventory = {k:v[1] for k,v in pins['dependencies'].items()}
        prefix = 'data/data/com.termux/files/usr/'
        base = self.root/'tools/python'/prefix
        site = self.root/'venv/lib/python3.14/site-packages'
        aliases = {'agent-client-protocol':'acp', 'firecrawl-anydoc':'anydoc', 'markdown-it-py':'markdown_it',
                   'pillow':'PIL', 'pyjwt':'jwt', 'pypng':'png', 'python-dateutil':'dateutil',
                   'python-dotenv':'dotenv', 'python-multipart':'multipart', 'ruamel-yaml':'ruamel.yaml'}
        modules = {k:aliases.get(k,k.replace('-', '_')) for k in inventory}
        native = {'pydantic_core._pydantic_core':'pydantic_core/_pydantic_core.cpython-314-aarch64-linux-android.so',
                  'anydoc._anydoc':'anydoc/_anydoc.abi3.so', '_pillow_heif':'_pillow_heif.cpython-314-aarch64-linux-android.so',
                  'psutil._psutil':'psutil/_psutil.abi3.so'}
        origins = {m:site/m.replace('.', '/')/'__init__.py' for m in modules.values()}
        origins.update({m:site/path for m,path in native.items()})
        origins['hermes_cli'] = self.root/'app/hermes_cli/__init__.py'
        extensions = sorted(str(site/p) for p in native.values())
        python = ['libpython3.14.so', 'libpython3.so']
        libraries = [libc, *(str(base/'lib'/p) for p in python),
                     str(self.root/'runtime-libs/lib/libheif.so.1'), *extensions]
        runtime = dict(platform='android', arch='aarch64', upstream=accept.AGENT, python='3.14.6 (fixture)',
                       executable=str(self.root/'venv/bin/python'), base_prefix=str(base),
                       paths=[str(self.root/'app'),str(site)], psutil_source=pins['psutil'],
                       venv=str(self.root/'venv'), home=str(self.home), pm_state=str(self.home/'install-state'),
                       installed=inventory, modules=modules, extensions=extensions,
                       imports={m:dict(path=str(path), sha256='a'*64) for m,path in origins.items()},
                       functional=['integer coercion', 'CSV to Markdown', 'libheif_info', 'process RSS'],
                       libraries=sorted(libraries), bionic=dict(path=libc, sha256='b'*64),
                       libheif={'version':'fixture'}, secret='omit-me')
        node = 'tools/node/'+prefix
        ff = 'tools/ffmpeg/'+prefix+'lib/'
        libs = ['libz.so.1','libcares.so','libsqlite3.so','libffi.so','libcrypto.so.4','libssl.so.4',
                'libicui18n.so.79','libicuuc.so.79','libicudata.so.79','libc++_shared.so']
        private = [node+'lib/'+name for name in libs]
        children = dict(node=sorted(private), node_version='v26.15.1', external_shell='verified',
                        ffmpeg=['runtime-libs/lib/libz.so.1',ff+'libavcodec.so.62',ff+'libavformat.so.62'],
                        gateway='module-help', tools=['rg','uv','ffprobe'], **python_reports())
        offline = dict(ok=True, mode='offline', node='v26.15.1', platform='android', arch='arm64',
                       openssl='4.1.1', icu='79.1', npm='12.2.2', npx='12.2.2',
                       npm_execpath='tools/npm/lib/node_modules/npm/bin/npm-cli.js',
                       local=['npm run smoke','npx hft-local'], maps=dict(private=[node+'bin/node',*private],
                       libc='system'), network=None)
        online = dict(offline, mode='online', network=dict(host='registry.npmjs.org', dns=dict(lookup=2,resolve4=1),
                      tls=dict(protocol='TLSv1.3', authorized=True, wrongNameRejected=True)))
        return {'--verify-runtime':runtime, '--verify-children':children, '--version':b'Hermes 1.0.8',
                'offline':offline, 'online':online}

    def probe_runner(self, reports, seen):
        paths = accept.Trial(self.root, self.home, self.out)
        env = accept.environment(paths)
        def probe(argv, **kwargs):
            seen.append(argv[1:])
            self.assertEqual(kwargs['env'], env)
            self.assertEqual(kwargs['cwd'], self.home/'workspace')
            self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
            self.assertEqual(kwargs['stderr'], subprocess.DEVNULL)
            self.assertEqual(kwargs['stdout'], subprocess.PIPE)
            data = reports[argv[-1]]
            raw = data if isinstance(data, bytes) else json.dumps(data).encode()
            return subprocess.CompletedProcess(argv, 0, raw)
        return patch.object(subprocess, 'run', side_effect=probe)

    def test_required_probes_isolated_order_and_empty_output_fails(self):
        paths = accept.Trial(self.root, self.home, self.out)
        self.home.mkdir()
        with patch.dict(os.environ, {'SENSITIVE_PRIVATE': 'test', 'PYTHONPATH': 'outside',
                                     'LD_LIBRARY_PATH': 'bad', 'HTTP_PROXY': 'do-not-use'}):
            env = accept.environment(paths)
        self.assertFalse({'SENSITIVE_PRIVATE', 'PYTHONPATH', 'HTTP_PROXY', 'LD_LIBRARY_PATH'} & set(env))
        self.assertEqual(env['HFT_HOME'], str(self.home))
        self.assertTrue(Path(env['HOME']).is_relative_to(self.home))
        reports, seen = self.probe_reports(), []
        with self.probe_runner(reports, seen):
            report = accept.probes(paths, 'offline', lambda: None)
            self.assertNotIn('omit-me', str(report))
            self.assertNotIn(str(self.home), str(report))
            self.assertEqual(report.get('tool_paths'), {
                'routes':['foreground', 'background', 'pty', 'execute_code'],
                'complete':True, 'internal':'verified', 'external_python':'verified'})
            self.assertIs(report['tool_paths']['complete'], True)
            self.assertNotIn('libpython', str(report))
            self.assertEqual(seen, [['--verify-runtime'], ['--verify-children'], ['--version'],
                                    [self.root/'node_probe.cjs', 'offline']])
            accept.probes(paths, 'online', lambda: None)
            self.assertEqual(seen[-1], [self.root/'node_probe.cjs', 'online'])
            reports['--verify-runtime']['home'] = 'wrong'
            with self.assertRaises(accept.Blocked):
                accept.probes(paths, 'offline', lambda: None)
        for empty in (b'', b'{}', b'{"ok":false}', b'{"mode":"offline"}'):
            with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, empty)):
                with self.assertRaises(accept.Blocked):
                    accept.probes(paths, 'online', lambda: None)

    def reject_reports(self, reports, key, mutations):
        paths = accept.Trial(self.root, self.home, self.out)
        phase = 'online' if key == 'online' else 'offline'
        for case, bad in mutations.items():
            seen = []
            with self.subTest(probe=key, case=case), self.probe_runner({**reports, key:bad}, seen):
                with self.assertRaises(accept.Blocked) as caught:
                    accept.probes(paths, phase, lambda: None)
                self.assertEqual(seen[-1][-1], key)
                self.assertRegex(str(caught.exception), r'^[a-z-]+$')
                self.assertNotIn('omit-me', str(caught.exception))

    def test_runtime_requires_system_bionic_and_native_evidence(self):
        paths = accept.Trial(self.root, self.home, self.out)
        reports = self.probe_reports('/system/lib64/libc.so')
        with self.probe_runner(reports, []):
            self.assertEqual(accept.probes(paths, 'offline', lambda: None)['mapped_native'], 4)
        runtime = reports['--verify-runtime']
        libc = runtime['bionic']
        libs = runtime['libraries']
        pins = json.loads((HERE/'pins.json').read_bytes())
        image = pins['termux_libc']
        without_libc = [p for p in libs if p != libc['path']]
        self.reject_reports(reports, '--verify-runtime', {
            'image':dict(runtime, bionic=image, libraries=without_libc+[image['path']]),
            'missing-libc':dict(runtime, libraries=without_libc),
            'extra-libc':dict(runtime, libraries=libs+[image['path']]),
            'no-bionic':dict(runtime, bionic={}),
            'hash':dict(runtime, bionic=dict(libc, sha256=True)),
            'module-list':dict(runtime, modules=list(runtime['modules'])),
            'module-names':dict(runtime, modules=dict.fromkeys(runtime['modules'], True)),
            'foreign-import':dict(runtime, imports={**runtime['imports'], 'acp':
                                   dict(runtime['imports']['acp'], path='/work/acp.py')}),
            'source':dict(runtime, psutil_source='wrong'),
            'python-version':dict(runtime, python='3.14.60'),
            'executable':dict(runtime, executable='/work/python'),
            'paths':dict(runtime, paths=runtime['paths']+['/work']),
            'native-digest':dict(runtime, imports={**runtime['imports'], 'anydoc._anydoc':
                                  dict(runtime['imports']['anydoc._anydoc'], sha256='wrong')}),
            'native-list':dict(runtime, extensions=[]),
            'missing-extension':dict(runtime, extensions=runtime['extensions'][1:]),
            'unmapped':dict(runtime, libraries=[p for p in libs if p != runtime['extensions'][0]]),
            'mapping-object':dict(runtime, libraries=dict.fromkeys(libs)),
            'foreign-base':dict(runtime, base_prefix='/work'),
            'libpython':dict(runtime, libraries=[p for p in libs if not p.endswith('/libpython3.so')]),
            'libheif':dict(runtime, libraries=[p for p in libs if 'libheif.so' not in p]),
            'libheif-name':dict(runtime, libraries=[p.replace('libheif.so.1','libheif.so.invalid') for p in libs]),
            'mixed':dict(runtime, libraries=libs+[str(self.root/'tools/node/libssl.so.4')]),
        })

    def test_runtime_binds_each_distribution_to_its_import(self):
        paths = accept.Trial(self.root, self.home, self.out)
        reports = self.probe_reports('/system/lib64/libc.so')
        runtime = reports['--verify-runtime']
        first, second = list(runtime['modules'])[:2]
        modules = dict(runtime['modules'])
        modules[first], modules[second] = modules[second], modules[first]
        reports = {**reports, '--verify-runtime': dict(runtime, modules=modules)}
        with self.probe_runner(reports, []), patch.object(accept.Path, 'is_absolute', return_value=True):
            with self.assertRaisesRegex(accept.Blocked, '^runtime-proof$'):
                accept.probes(paths, 'offline', lambda: None)

    def test_runtime_rejects_swapped_import_origin_records(self):
        paths = accept.Trial(self.root, self.home, self.out)
        reports = self.probe_reports('/system/lib64/libc.so')
        runtime = reports['--verify-runtime']
        imports = dict(runtime['imports'])
        imports['acp'], imports['aiohttp'] = imports['aiohttp'], imports['acp']
        with self.probe_runner({**reports, '--verify-runtime': dict(runtime, imports=imports)}, []):
            with self.assertRaisesRegex(accept.Blocked, '^runtime-proof$'):
                accept.probes(paths, 'offline', lambda: None)

    def test_child_probe_requires_raw_process_observations(self):
        reports = self.probe_reports()
        child = reports['--verify-children']
        external = dict(status='verified', imports=['array','ssl','sqlite3'], version='3.13.5',
                        python=['libpython3.13.so'])
        paths = accept.Trial(self.root, self.home, self.out)
        with self.probe_runner({**reports, '--verify-children':dict(child, external_python=external)}, []):
            self.assertIs(accept.probes(paths, 'offline', lambda: None)['children'], True)
        ff = child['ffmpeg']
        node = child['node']
        self.reject_reports(reports, '--verify-children', {
            'summary':{'ok':True, 'checks':['children']}, 'empty':{}, 'error':dict(child, error=0),
            'shell':dict(child, external_shell=True), 'gateway':dict(child, gateway='skipped'),
            'tools':dict(child, tools=[]), 'node-version':dict(child, node_version='wrong'),
            'internal':dict(child, internal={}), 'python':dict(child, internal=dict(child['internal'], python=[])),
            'imports':dict(child, internal=dict(child['internal'], imports=external['imports'])),
            'external':dict(child, external_python={'status':'verified'}),
            'external-libs':dict(child, external_python=dict(external, python=True)),
            'external-version':dict(child, external_python=dict(external, version='3.13.5 invalid')),
            'external-status':dict(child, external_python=dict(external, status='not-installed')),
            'node-empty':dict(child, node=[]), 'node-map':dict(child, node=dict.fromkeys(node)),
            'node-missing':dict(child, node=[p for p in node if not p.endswith('/libssl.so.4')]),
            'node-foreign':dict(child, node=node+ff), 'ffmpeg-empty':dict(child, ffmpeg=[]),
            'ffmpeg-format':dict(child, ffmpeg=ff[:2]), 'ffmpeg-z':dict(child, ffmpeg=ff[1:]),
            'ffmpeg-foreign':dict(child, ffmpeg=ff+node),
            'ffmpeg-path':dict(child, ffmpeg=[*ff[:2], ff[2]+'/../other.so']),
            'ffmpeg-soname':dict(child, ffmpeg=[*ff[:2], ff[2]+'.other.so']),
            'ffmpeg-z-name':dict(child, ffmpeg=[ff[0]+'.other.so',*ff[1:]]),
        })

    def test_device_requires_exact_tool_matrix_and_both_interpreters(self):
        reports = self.probe_reports()
        child = reports['--verify-children']
        matrix = child['tool_paths']
        absent = python_reports(external=False)
        bad = {'not-installed':dict(child, **absent), 'unexpected-top-level':dict(child, pid=123),
               'extra-control':dict(child, internal=dict(child['internal'], status='verified')),
               'no-external-control':dict(child, external_python=absent['external_python'])}
        for key in matrix:
            bad['missing-'+key] = dict(child, tool_paths={k:v for k,v in matrix.items() if k != key})
        for field, value in [('upstream', 'f'*40), ('complete', 1), ('complete', False), ('other', {}),
                             ('foreground', []), ('execute_code', None)]:
            bad[f'{field}-{value}'] = dict(child, tool_paths=dict(matrix, **{field:value}))
        for route in ROUTES:
            pair = matrix[route]
            for label, wrong in [('internal-only', {'internal':pair['internal']}),
                                 ('external-only', {'external_python':pair['external_python']}),
                                 ('third', dict(pair, other={})), ('absent', absent['tool_paths'][route])]:
                bad[route+'-'+label] = dict(child, tool_paths=dict(matrix, **{route:wrong}))
        self.reject_reports(reports, '--verify-children', bad)

    def test_each_tool_requires_typed_child_completion_and_its_own_lifecycle(self):
        reports = self.probe_reports()
        child = reports['--verify-children']
        matrix = child['tool_paths']
        for route in ROUTES:
            for role, proof in matrix[route].items():
                changes = [('status', 'success'), ('challenge_verified', 1), ('child_verified', 1),
                           ('challenge_verified', False), ('child_verified', False), ('exit_code', True),
                           ('exit_code', False), ('exit_code', 0.0), ('exit_code', 1), ('exit_code', '0'),
                           ('isatty', int(proof['isatty'])), ('isatty', not proof['isatty']),
                           ('version', '3.14.5'), ('imports', proof['imports'][::-1]), ('python', []),
                           ('session_id', 'omit-me'), ('pty_fallback', False), ('error', None)]
                if route in ('background', 'pty'):
                    changes += [('process_status', ['running']), ('process_status', ['exited', 'running']),
                                ('process_status', ['running', 'failed'])]
                else:
                    changes.append(('process_status', ['running', 'exited']))
                if route == 'execute_code':
                    changes += [('cell_status', 'error'), ('kernel_ended', False), ('kernel_ended', 1)]
                else:
                    changes.append(('kernel_ended', True))
                wrong = {f'{k}-{v}':dict(proof, **{k:v}) for k,v in changes}
                wrong.update({'missing-'+k:{a:b for a,b in proof.items() if a != k} for k in proof})
                bad = {}
                for case, item in wrong.items():
                    pair = dict(matrix[route], **{role:item})
                    bad[case] = dict(child, tool_paths=dict(matrix, **{route:pair}))
                with self.subTest(route=route, role=role):
                    self.reject_reports(reports, '--verify-children', bad)

    def test_matching_routes_still_need_real_origins_and_unique_providers(self):
        reports = self.probe_reports()
        child = reports['--verify-children']
        for role, proof in child['tool_paths']['foreground'].items():
            # Corrupt every route together so equality alone is insufficient.
            def replace(**fields):
                wrong = deepcopy(child)
                for key in ('version', 'python', 'imports'):
                    if key in fields:
                        wrong[role][key] = fields[key]
                for route in ROUTES:
                    wrong['tool_paths'][route][role].update(fields)
                return wrong

            mods, libs = proof['modules'], proof['libraries']
            def remap(old, new):
                return sorted(new if p == old else p for p in libs)

            bad = {'absolute':replace(exe='/'+proof['exe']), 'venv':replace(exe='venv/bin/python'),
                   'wrong-exe':replace(exe='bin/python3.12'), 'exe-type':replace(exe=True),
                   'bad-modules':replace(modules=[]), 'extra-module':replace(modules=dict(mods, other='built-in')),
                   'mixed-type':replace(libraries=[*libs, {}]), 'duplicate':replace(libraries=sorted(libs+libs[:1])),
                   'unordered':replace(libraries=libs[::-1]), 'unknown':replace(libraries=sorted(libs+['lib/other.so'])),
                   'bad-version':replace(version=proof['version']+'rc1'), 'imports-order':replace(imports=proof['imports'][::-1])}
            for path in libs:
                bad['missing-'+path] = replace(libraries=[p for p in libs if p != path])
            for name, path in mods.items():
                bad['missing-'+name] = replace(modules={k:v for k,v in mods.items() if k != name})
                bad['type-'+name] = replace(modules=dict(mods, **{name:None}))
                for prefix in ('/', './', 'lib/../', 'tools/node/'):
                    bad[prefix+name] = replace(modules=dict(mods, **{name:prefix+path}),
                                               libraries=remap(path, prefix+path))
            for suffix in ('.cpython-999.so', '.abi3.so', '.so.1', '.so\n', '.cpython-x/alias.so'):
                path = mods['_ssl'].split('_ssl.')[0]+'_ssl'+suffix
                bad[suffix] = replace(modules=dict(mods, _ssl=path), libraries=remap(mods['_ssl'], path))
            bad['builtin-ssl'] = replace(modules=dict(mods, _ssl='built-in'),
                                         libraries=[p for p in libs if p != mods['_ssl']])
            if role == 'internal':
                bad['array-still-mapped'] = replace(modules=dict(mods, array='built-in'))
                bad['unordered-python'] = replace(python=proof['python'][::-1])
                bad['ssl-provider'] = replace(libraries=remap('runtime-libs/lib/libssl.so.3', 'lib/libssl.so.3'))
            else:
                for name in ('libssl.so.3.1', 'libcrypto.so.3', 'libsqlite3.so'):
                    bad['provider-'+name] = replace(libraries=sorted(libs+['lib/'+name+'.1']))
                    bad['suffix-'+name] = replace(libraries=remap('lib/'+name, 'lib/'+name+'.bad'))
                for names in (['libpython3.so'], ['libpython3.14.so'], ['libpython3.13.so.bad'],
                              ['libpython3.13.so', 'libpython3.13.so.1'],
                              ['libpython3.13.so', 'libpython3.so', 'libpython3.so.1']):
                    bad[str(names)] = replace(python=names, libraries=sorted(
                        [p for p in libs if p != 'lib/libpython3.13.so']+['lib/'+p for p in names]))
            with self.subTest(role=role):
                self.reject_reports(reports, '--verify-children', bad)

    def test_valid_provider_variants_must_match_controls_and_all_four_routes(self):
        reports = self.probe_reports()
        child = reports['--verify-children']
        variant = deepcopy(child)
        names = ['libpython3.13.so.1.0', 'libpython3.so.1']
        variant['external_python']['python'] = names
        for route in ROUTES:
            pair = variant['tool_paths'][route]
            inside, host = pair['internal'], pair['external_python']
            inside['libraries'].remove(inside['modules']['array'])
            inside['modules']['array'] = 'built-in'
            host['libraries'].remove('lib/libpython3.13.so')
            host['python'] = names
            host['modules']['array'] = 'lib/python3.13/lib-dynload/array.so'
            host['libraries'] = sorted(host['libraries']+[host['modules']['array']]+['lib/'+p for p in names])
        paths = accept.Trial(self.root, self.home, self.out)
        with self.probe_runner({**reports, '--verify-children':variant}, []):
            self.assertIs(accept.probes(paths, 'offline', lambda: None)['children'], True)
        drift = {'control-only':dict(child, external_python=variant['external_python'])}
        for route in ROUTES:
            item = deepcopy(child)
            item['tool_paths'][route]['internal'] = variant['tool_paths'][route]['internal']
            drift['array-'+route] = item
            item = deepcopy(child)
            libs = item['tool_paths'][route]['external_python']['libraries']
            libs[libs.index('lib/libssl.so.3.1')] = 'lib/libssl.so.3.2'
            drift['ssl-'+route] = item
        self.reject_reports(reports, '--verify-children', drift)

    def test_offline_rejects_legacy_children_even_with_external_control(self):
        reports = self.probe_reports()
        child = reports['--verify-children']
        child.pop('tool_paths', None)
        child['external_python'] = dict(status='verified', imports=['array','ssl','sqlite3'],
                                        version='3.13.5', python=['libpython3.13.so'])
        paths = accept.Trial(self.root, self.home, self.out)
        seen = []
        with self.probe_runner(reports, seen), patch.object(accept, 'confirm'), patch.object(accept, 'free'), \
                patch.object(accept, 'Disconnected'), patch.object(accept, 'gateway') as gateway:
            with self.assertRaises(accept.Blocked):
                accept.offline(paths, {'tree_sha256':accept.tree(self.root)})
            self.assertEqual(seen[-1], ['--verify-children'])
            gateway.assert_not_called()
        self.assertFalse((self.out/'offline.json').exists())
        self.assertFalse((self.home/'.accept-seal').exists())

    def test_invalid_children_stop_before_gateway_and_offline_receipt(self):
        reports = self.probe_reports()
        reports['--verify-children']['node'] = []
        paths = accept.Trial(self.root, self.home, self.out)
        with self.probe_runner(reports, []), patch.object(accept, 'confirm'), patch.object(accept, 'free'), \
                patch.object(accept, 'Disconnected'), patch.object(accept, 'gateway') as gateway:
            with self.assertRaisesRegex(accept.Blocked, '^child-mappings$'):
                accept.offline(paths, {'tree_sha256':accept.tree(self.root)})
            gateway.assert_not_called()
        self.assertFalse((self.out/'offline.json').exists())
        self.assertFalse((self.home/'.accept-seal').exists())

    def test_node_requires_device_mappings_and_local_tools_in_both_modes(self):
        reports = self.probe_reports()
        for phase in ('offline', 'online'):
            node = reports[phase]
            maps = node['maps']
            private = maps['private']
            self.reject_reports(reports, phase, {
                'summary':{'mode':phase, 'version':'v26.15.1'},
                'missing-ok':{k:v for k,v in node.items() if k != 'ok'}, 'numeric-ok':dict(node, ok=1),
                'mode':dict(node, mode=None), 'node':dict(node, node='wrong'),
                'platform':dict(node, platform='linux'), 'arch':dict(node, arch='aarch64'),
                'npm':dict(node, npm='old'), 'npx':dict(node, npx='old'), 'local':dict(node, local=[]),
                'cli':dict(node, npm_execpath='npm'), 'openssl':dict(node, openssl=True), 'icu':dict(node, icu=''),
                'version-flag':dict(node, openssl='true'),
                'empty':dict(node, maps={}), 'image':dict(node, maps=dict(maps, libc='image')),
                'no-exe':dict(node, maps=dict(maps, private=private[1:])),
                'partial':dict(node, maps=dict(maps, private=private[:-1])),
                'duplicate':dict(node, maps=dict(maps, private=private+private[:1])),
                'not-list':dict(node, maps=dict(maps, private=dict.fromkeys(private))),
            })
        offline = reports['offline']
        self.reject_reports(reports, 'offline', {
            'absent':{k:v for k,v in offline.items() if k != 'network'},
            'unexpected':dict(offline, network=reports['online']['network']),
        })

    def test_online_requires_dns_counts_and_verified_tls(self):
        reports = self.probe_reports()
        node = reports['online']
        network = node['network']
        dns, tls = network['dns'], network['tls']
        def changed(**fields):
            return dict(node, network=dict(network, **fields))
        self.reject_reports(reports, 'online', {
            'summary':dict(mode='online', version='v26.15.1', dns=True, tls=True),
            'empty':dict(node, network={}), 'null':dict(node, network=None), 'host':changed(host='wrong'),
            'dns':changed(dns=True), 'empty-dns':changed(dns={}),
            'bool':changed(dns=dict(dns, lookup=True)), 'float':changed(dns=dict(dns, resolve4=1.0)),
            'zero':changed(dns=dict(dns, resolve4=0)), 'tls':changed(tls=True), 'empty-tls':changed(tls={}),
            'protocol':changed(tls=dict(tls, protocol='TLSv1.1')),
            'authorized':changed(tls=dict(tls, authorized=1)),
            'name':changed(tls=dict(tls, wrongNameRejected='true')),
            'no-name-check':changed(tls=dict(protocol='TLSv1.3', authorized=True)),
        })
        tls['protocol'] = 'TLSv1.2'
        with self.probe_runner(reports, []):
            paths = accept.Trial(self.root, self.home, self.out)
            self.assertEqual(accept.probes(paths, 'online', lambda: None), {'node_probe':'online'})

    def test_online_rejects_bound_legacy_offline_before_authorization(self):
        reports = self.probe_reports()
        paths = accept.Trial(self.root, self.home, self.out)
        meta = {'tree_sha256':accept.tree(self.root)}
        with self.probe_runner(reports, []), patch.object(accept, 'confirm'), patch.object(accept, 'free'), \
                patch.object(accept, 'Disconnected'), patch.object(accept, 'gateway'):
            accept.offline(paths, meta)
        prior = self.out/'offline.json'
        receipt = json.loads(prior.read_bytes())
        probes = receipt['probes']
        summary = probes.pop('tool_paths', {})
        incomplete = dict(summary, complete=False, external_python='not-installed')
        for case, wrong in [('legacy', probes), ('partial', dict(probes, tool_paths=incomplete)),
                            ('coerced', dict(probes, tool_paths=dict(summary, complete=1))),
                            ('missing-route', dict(probes, tool_paths=dict(summary, routes=list(ROUTES[:-1])))),
                            ('children-int', dict(probes, children=1, tool_paths=summary))]:
            prior.write_bytes(accept.encode(dict(receipt, probes=wrong)))
            # Test the receipt contract independently of the continuity check.
            (self.home/'.accept-seal').write_bytes(accept.binding(paths, meta))
            with self.subTest(case=case), patch.object(accept, 'confirm', side_effect=accept.Blocked('unexpected-online')) as confirm:
                with self.assertRaisesRegex(accept.Blocked, '^invalid-offline$'):
                    accept.interact(paths, meta)
                confirm.assert_not_called()
        self.assertFalse((self.home/'.online-started').exists())
        self.assertFalse((self.out/'online.json').exists())

    def test_bad_tls_stops_before_challenge_and_online_receipt(self):
        reports = self.probe_reports()
        reports['online']['network']['tls']['authorized'] = False
        paths = accept.Trial(self.root, self.home, self.out)
        meta = {'tree_sha256':accept.tree(self.root)}
        with self.probe_runner(reports, []), patch.object(accept, 'confirm'), patch.object(accept, 'free'), \
                patch.object(accept, 'Disconnected'), patch.object(accept, 'gateway') as gateway:
            accept.offline(paths, meta)
            prior = (self.out/'offline.json').read_bytes()
            self.assertNotIn(b'omit-me', prior)
            self.assertNotIn(b'libpython', prior)
            self.assertIs(json.loads(prior)['probes']['tool_paths']['complete'], True)
            gateway.reset_mock()
            gateway.side_effect = accept.Blocked('unexpected-gateway')
            with self.assertRaisesRegex(accept.Blocked, '^node-network$'):
                accept.interact(paths, meta)
            gateway.assert_not_called()
        self.assertFalse((self.home/'workspace/sample.txt').exists())
        self.assertFalse((self.out/'online.json').exists())
        self.assertEqual((self.out/'offline.json').read_bytes(), prior)

    def test_private_webapp_one_use_and_revocation_require_real_denials(self):
        web = self.root/'dist-webapp'
        web.mkdir()
        html = b'<html><script type="module" src="./assets/app.js"></script></html>'
        (web/'index.html').write_bytes(html)
        paths = accept.Trial(self.root, self.home, self.out)
        session = self.home/'webapp/session-token'
        session.parent.mkdir(parents=True)
        session.write_text('a' * 43)
        session.chmod(0o600)
        origin = 'http://127.0.0.1:9120'
        launch = {'url': origin+'/webapp/launch#ticket='+'b'*43, 'private': True,
                  'expires_in_seconds': 60}
        revoked = {'signed_out': True, 'serving': True, 'sign_in_gate': False, 'connections_closed': 0}
        ticket = '/api/webapp/socket-ticket?socket=gateway'
        exchange = '/webapp/window-session'
        forbidden = (401, b'{"detail":"Unauthorized"}')
        ok = (200, json.dumps({'ticket': 'c'*43, 'ttl_seconds': 30}).encode())
        responses = [(200, html), forbidden, (200, json.dumps({'token':'a'*43}).encode()),
                     (403, b'{}'), ok, forbidden]
        def exercise(table):
            log = []
            def control(verb):
                if verb == 'webapp-launch':
                    return launch
                self.assertEqual(verb, 'webapp-sign-out')
                session.write_text('d'*43)
                return revoked
            def http(method, path, headers):
                log.append((method, path, set(headers)))
                self.assertNotIn('ticket=', path)
                return table[len(log)-1]
            session.write_text('a'*43)
            browser = accept.Browser(paths, control, http)
            browser.verify()
            browser.sign_out()
            return log
        log = exercise(responses)
        self.assertEqual([x[1] for x in log], ['/', ticket, exchange, exchange, ticket, ticket])
        self.assertNotIn('X-Hermes-Session-Token', log[1][2])
        self.assertIn('X-Hermes-Window-Ticket', log[2][2])
        self.assertIn('X-Hermes-Session-Token', log[-1][2])
        for index, value in enumerate([(200, b'<html>other</html>'), ok, (200, b'{}'),
                                       (200, b'{}'), (200, b'{}'), ok]):
            wrong = responses.copy()
            wrong[index] = value
            with self.assertRaises(accept.Blocked):
                exercise(wrong)
        launch['url'] = launch['url'].replace('127.0.0.1', 'localhost')
        with self.assertRaises(accept.Blocked):
            exercise(responses)

    def test_browser_rejects_script_basename_in_body_without_script_element(self):
        web = self.root/'dist-webapp'
        web.mkdir()
        (web/'index.html').write_bytes(b'<html><script type="module" src="./assets/app.js"></script></html>')
        paths = accept.Trial(self.root, self.home, self.out)
        session = self.home/'webapp/session-token'
        session.parent.mkdir(parents=True)
        session.write_text('a' * 43)
        session.chmod(0o600)
        origin = 'http://127.0.0.1:9120'
        launch = {'url': origin+'/webapp/launch#ticket='+'b'*43, 'private': True,
                  'expires_in_seconds': 60}
        forbidden = (401, b'{"detail":"Unauthorized"}')
        ok = (200, json.dumps({'ticket': 'c'*43, 'ttl_seconds': 30}).encode())
        responses = [(200, b'<html><body>app.js</body></html>'), forbidden,
                     (200, json.dumps({'token':'a'*43}).encode()), (403, b'{}'), ok]

        def control(verb):
            self.assertEqual(verb, 'webapp-launch')
            return launch

        def http(method, path, headers):
            return responses.pop(0)

        browser = accept.Browser(paths, control, http)
        with self.assertRaisesRegex(accept.Blocked, '^wrong-html$'):
            browser.verify()

    def test_browser_rejects_commented_out_script_markup(self):
        web = self.root/'dist-webapp'
        web.mkdir()
        (web/'index.html').write_bytes(b'<html><script type="module" src="./assets/app.js"></script></html>')
        paths = accept.Trial(self.root, self.home, self.out)
        session = self.home/'webapp/session-token'
        session.parent.mkdir(parents=True)
        session.write_text('a' * 43)
        session.chmod(0o600)
        launch = {'url': 'http://127.0.0.1:9120/webapp/launch#ticket='+'b'*43, 'private': True,
                  'expires_in_seconds': 60}
        page = [b'']

        def control(verb):
            self.assertEqual(verb, 'webapp-launch')
            return launch

        def http(method, path, headers):
            return 200, page[0]

        browser = accept.Browser(paths, control, http)
        for markup in (b'<html><!-- <script src="./assets/app.js"></script> --></html>',
                       b'<html><!--\n<script type="module" src="./assets/app.js"></script>\n--></html>'):
            page[0] = markup
            with self.subTest(markup=markup), self.assertRaisesRegex(accept.Blocked, '^wrong-html$'):
                browser.verify()

    def test_browser_detects_unquoted_query_and_duplicate_src_scripts(self):
        # Direct extraction contract: browser semantics, first src wins.
        self.assertEqual(accept.page_scripts(b'<script src=evil.js></script>'), [b'evil.js'])
        self.assertEqual(accept.page_scripts(b'<script src="evil.js?x=1"></script>'),
                         [b'evil.js?x=1'])
        self.assertEqual(accept.page_scripts(b'<script src="evil.js" src="./assets/app.js"></script>'),
                         [b'evil.js'])
        self.assertEqual(accept.page_scripts(b"<script src='evil.js?x=1' src='./assets/app.js'></script>"),
                         [b'evil.js?x=1'])
        self.assertEqual(accept.page_scripts(b'<SCRIPT SRC=evil.js></SCRIPT>'), [b'evil.js'])
        self.assertEqual(accept.page_scripts(b'<script src = evil.js ></script>'), [b'evil.js'])
        # End-to-end: served page must not pass when browser would run a foreign script.
        web = self.root/'dist-webapp'
        web.mkdir()
        (web/'index.html').write_bytes(b'<html><script type="module" src="./assets/app.js"></script></html>')
        paths = accept.Trial(self.root, self.home, self.out)
        session = self.home/'webapp/session-token'
        session.parent.mkdir(parents=True)
        session.write_text('a' * 43)
        session.chmod(0o600)
        launch = {'url': 'http://127.0.0.1:9120/webapp/launch#ticket='+'b'*43, 'private': True,
                  'expires_in_seconds': 60}
        page = [b'']

        def control(verb):
            self.assertEqual(verb, 'webapp-launch')
            return launch

        def http(method, path, headers):
            return 200, page[0]

        browser = accept.Browser(paths, control, http)
        for markup in (b'<html><script src=evil.js></script></html>',
                       b'<html><script src="evil.js?x=1"></script></html>',
                       b'<html><script src="evil.js" src="./assets/app.js"></script></html>',
                       b"<html><script src='evil.js?x=1'></script></html>"):
            page[0] = markup
            with self.subTest(markup=markup), self.assertRaisesRegex(accept.Blocked, '^wrong-html$'):
                browser.verify()
        # Pinned dist page itself still passes extraction (no weakening).
        self.assertEqual(accept.page_scripts((web/'index.html').read_bytes()), [b'./assets/app.js'])

    def test_browser_detects_quoted_gt_and_obfuscated_script_urls(self):
        # A '>' inside a quoted attribute does not end the tag in a browser.
        self.assertEqual(
            accept.page_scripts(b'<script data-x=">" src="evil.js"></script>'
                                b'<script src="./assets/app.js"></script>'),
            [b'evil.js', b'./assets/app.js'])
        self.assertEqual(
            accept.page_scripts(b"<script data-x='>' src='evil.js'></script>"),
            [b'evil.js'])
        self.assertEqual(
            accept.page_scripts(b'<script data-x="a>b" src="evil.js" src="./assets/app.js"></script>'),
            [b'evil.js'])
        # Comment-like text inside a quoted attribute is attribute value, not a comment.
        self.assertEqual(
            accept.page_scripts(b'<script data-x="<!--" src="evil.js"></script>'),
            [b'evil.js'])
        # Abruptly closed comments do not hide the script that follows.
        self.assertEqual(accept.page_scripts(b'<!--><script src="evil.js"></script>'), [b'evil.js'])
        # Character references in the attribute value are decoded by the browser.
        self.assertEqual(accept.page_scripts(b'<script src="evil&#46;js"></script>'), [b'evil.js'])
        self.assertEqual(accept.page_scripts(b'<script src="&#x65;vil.js"></script>'), [b'evil.js'])
        self.assertEqual(accept.page_scripts(b'<script src="evil.js&#63;x=1"></script>'),
                         [b'evil.js?x=1'])
        self.assertEqual(accept.page_scripts(b'<script src="evil&period;js"></script>'), [b'evil.js'])
        # URL whitespace handling: tabs/newlines removed, C0/space trimmed at the ends.
        self.assertEqual(accept.page_scripts(b'<script src="evi&#9;l.js"></script>'), [b'evil.js'])
        self.assertEqual(accept.page_scripts(b'<script src=" &#32;evil.js\n"></script>'), [b'evil.js'])
        self.assertEqual(accept.page_scripts(b'<script src="\tevil.js\r\n"></script>'), [b'evil.js'])
        # Commented-out markup still is not executed.
        self.assertEqual(accept.page_scripts(b'<!-- <script src="evil.js"></script> -->'), [])
        # End-to-end: served pages a browser would run must not pass verification.
        web = self.root/'dist-webapp'
        web.mkdir()
        (web/'index.html').write_bytes(b'<html><script type="module" src="./assets/app.js"></script></html>')
        paths = accept.Trial(self.root, self.home, self.out)
        session = self.home/'webapp/session-token'
        session.parent.mkdir(parents=True)
        session.write_text('a' * 43)
        session.chmod(0o600)
        launch = {'url': 'http://127.0.0.1:9120/webapp/launch#ticket='+'b'*43, 'private': True,
                  'expires_in_seconds': 60}
        page = [b'']

        def control(verb):
            self.assertEqual(verb, 'webapp-launch')
            return launch

        def http(method, path, headers):
            return 200, page[0]

        browser = accept.Browser(paths, control, http)
        for markup in (b'<html><script data-x=">" src="evil.js"></script>'
                       b'<script src="./assets/app.js"></script></html>',
                       b'<html><script src="evil&#46;js"></script></html>',
                       b'<html><script src="evi&#9;l.js"></script></html>'):
            page[0] = markup
            with self.subTest(markup=markup), self.assertRaisesRegex(accept.Blocked, '^wrong-html$'):
                browser.verify()

    def test_python_multipart_import_alias(self):
        self.assertEqual(accept.IMPORT_ALIASES.get('python-multipart'), 'multipart')
        # runtime_evidence expectation built from the alias map must use multipart.
        pins = json.loads((HERE/'pins.json').read_bytes())
        self.assertIn('python-multipart', pins['dependencies'])
        expected = {name: accept.IMPORT_ALIASES.get(name, name.replace('-', '_'))
                    for name in pins['dependencies']}
        self.assertEqual(expected['python-multipart'], 'multipart')
        # Fixture (probe_reports) now uses multipart; probes must accept it.
        paths = accept.Trial(self.root, self.home, self.out)
        reports = self.probe_reports('/system/lib64/libc.so')
        self.assertEqual(reports['--verify-runtime']['modules']['python-multipart'], 'multipart')
        with self.probe_runner(reports, []):
            self.assertEqual(accept.probes(paths, 'offline', lambda: None)['mapped_native'], 4)

    def test_gateway_port_and_foreground_process_ownership(self):
        from unittest.mock import Mock
        import signal
        import socket
        paths = accept.Trial(self.root, self.home, self.out)
        self.home.mkdir()
        child = Mock(pid=9274, poll=Mock(return_value=None), wait=Mock(return_value=0))
        owner = dict(kind='hermes-gateway', pid=child.pid, start_time=1204, hermes_home=str(self.home))
        identity = dict(owner, state='ready', runtime_protocol=1, instance_id='f'*32,
                        api_origin='http://127.0.0.1:9120', code_sha=accept.AGENT, code_version='1.0.8')
        status = dict(state='serving', bind_host='127.0.0.1', url=identity['api_origin'])
        for mismatch in ({'pid': 3}, {'hermes_home': 'not-ours'}, {'start_time': 31},
                         {'api_origin': 'http://127.0.0.1:9519'}, {'state': 'draining'},
                         {'code_sha': 'bad'}, {'code_version': 'old'}):
            with self.assertRaises(accept.Blocked):
                accept.owner(paths, child.pid, 1204, owner, {**identity, **mismatch}, status)
        with self.assertRaises(accept.Blocked):
            accept.owner(paths, child.pid, 1204, owner, identity, {**status, 'bind_host':'0.0.0.0'})
        self.assertEqual(accept.owner(paths, child.pid, 1204, owner, identity, status), 'f'*32)
        with patch.object(socket, 'socket') as sock, patch.object(subprocess, 'Popen', return_value=child) as popen:
            sock.return_value.__enter__.return_value.bind.side_effect = OSError('busy')
            with self.assertRaises(accept.Blocked):
                with accept.gateway(paths, lambda: None):
                    self.fail('should not reach a busy port')
            popen.assert_not_called()
            sock.return_value.__enter__.return_value.bind.side_effect = None
            with patch.object(accept.Gateway, 'ready', side_effect=accept.Blocked('wrong-process')):
                with self.assertRaisesRegex(accept.Blocked, 'wrong-process'):
                    with accept.gateway(paths, lambda: None):
                        self.fail('should not admit another process')
            self.assertEqual(popen.call_args.args[0], [self.root/'hermes-ft', 'gateway', 'run',
                                                     '--listen', '127.0.0.1:9120'])
            child.send_signal.assert_called_once_with(signal.SIGINT)
            child.wait.assert_called_once()
            child.kill.assert_not_called()

    def sent_read(self):
        import sqlite3
        self.home.mkdir()
        db = sqlite3.connect(self.home/'state.db')
        self.addCleanup(db.close)
        db.executescript("""
            CREATE TABLE sessions(id,source,created_source);
            CREATE TABLE messages(id INTEGER PRIMARY KEY,session_id,role,content,tool_call_id,tool_calls,tool_name,finish_reason,active DEFAULT 1,timestamp);
            CREATE TABLE session_model_usage(session_id,task,model,api_call_count,output_tokens);
            INSERT INTO sessions VALUES('test','local','desktop');
            INSERT INTO session_model_usage VALUES('test','','example',2,90);
        """)
        def add(role,text,call=None,link=None,name=None,finish=None):
            db.execute('INSERT INTO messages(session_id,role,content,tool_calls,tool_call_id,tool_name,finish_reason,timestamp) VALUES(?,?,?,?,?,?,?,100)',
                       ('test',role,text,call,link,name,finish))
            db.commit()
        target = self.home/'workspace'/'sample.txt'
        value = '1357246802468135'
        def verify(previous=None):
            return accept.conversation(self.home, target, value, 99, previous)
        add('user','请读取 sample.txt')
        with self.assertRaises(accept.Blocked):
            verify()
        add('assistant','', json.dumps([{'id':'one','function':{'name':'read_file','arguments':json.dumps({'path':str(target)})}}]))
        add('tool',json.dumps({'content':'1|'+value,'total_lines':1,'truncated':False}),link='one',name='read_file')
        add('assistant','内容是'+value,finish='stop')
        def resume(first):
            with self.assertRaises(accept.Blocked):
                verify(first)
            add('user','继续，之前的数字是什么？')
            add('assistant','数字是'+value,finish='stop')
            with self.assertRaises(accept.Blocked):
                verify(first)
            db.execute('UPDATE session_model_usage SET api_call_count=3,output_tokens=110')
            db.commit()
        return db, value, verify, resume

    def test_inactive_messages_cannot_hide_extra_tools(self):
        db, _, verify, resume = self.sent_read()
        first = verify()
        for stage, previous in [('initial', None), ('resumed', first)]:
            if previous:
                resume(previous)
            expected = verify(previous)
            with db:
                db.execute('UPDATE messages SET active=0 WHERE id=3')
            with self.subTest(stage=stage, case='inactive-required'), self.assertRaisesRegex(
                    accept.Blocked, '^sent-turns-required$'):
                verify(previous)
            with db:
                db.execute('UPDATE messages SET active=1 WHERE id=3')
                extra = json.dumps([{'id':'extra', 'function':{'name':'other', 'arguments':'{}'}}])
                db.execute("INSERT INTO messages(session_id,role,tool_calls,active,timestamp) "
                           "VALUES('test','assistant',?,0,100)", (extra,))
                db.execute("INSERT INTO messages(session_id,role,tool_call_id,tool_name,content,active,timestamp) "
                           "VALUES('test','tool','extra','other','{}',0,100)")
            with self.subTest(stage=stage, case='extra-pair'), self.assertRaisesRegex(
                    accept.Blocked, '^sent-turns-required$'):
                verify(previous)
            with db:
                db.execute('DELETE FROM messages WHERE active=0')
            self.assertEqual(verify(previous), expected)

    def test_exact_challenge_in_both_answers_and_neither_prompt(self):
        db, value, verify, resume = self.sent_read()
        first = verify()
        def edit(row, content):
            with db:
                db.execute('UPDATE messages SET content=? WHERE id=?', (content, row))
        def parts(*chunks):
            return '\x00json:' + json.dumps([{'type':'text','text':chunk} for chunk in chunks])
        for previous, prompt, answer in [(None, 1, 4), (first, 5, 6)]:
            if previous:
                resume(previous)
            expected = verify(previous)
            original = dict(db.execute('SELECT id,content FROM messages'))
            for case, reply in [('prefix','数字是0'+value), ('suffix','数字是'+value+'9'),
                                ('unicode','数字是'+value+'９'), ('parts',parts('数字是',value,'3')),
                                ('missing','数字是'+value[:-1]), ('no-chinese',value)]:
                edit(answer, reply)
                with self.subTest(row=answer, case=case), self.assertRaisesRegex(accept.Blocked, '^final-answer$'):
                    verify(previous)
            edit(answer, parts('数字是', value[:8], value[8:], '。'))
            self.assertEqual(verify(previous).calls, expected.calls)
            edit(answer, original[answer])
            for case, leak in [('direct',value), ('embedded', '0'+value+'9')]:
                edit(prompt, parts(original[prompt], leak))
                reason = '^not-resumed$' if previous else '^challenge$'
                with self.subTest(row=prompt, case=case), self.assertRaisesRegex(accept.Blocked, reason):
                    verify(previous)
            edit(prompt, original[prompt])
            self.assertEqual(verify(previous), expected)

    def test_sent_read_and_restart_evidence(self):
        db, _, verify, resume = self.sent_read()
        first = verify()
        resume(first)
        self.assertEqual(verify(first).calls, 3)
        mutations = (
            ("UPDATE messages SET tool_call_id='wrong' WHERE role='tool'",
             "UPDATE messages SET tool_call_id='one' WHERE role='tool'"),
            ("UPDATE messages SET content='draft' WHERE id=6",
             "UPDATE messages SET content='数字是1357246802468135' WHERE id=6"),
            ("UPDATE session_model_usage SET task='title_generation'",
             "UPDATE session_model_usage SET task=''"),
            ("UPDATE messages SET session_id='other' WHERE id=6",
             "UPDATE messages SET session_id='test' WHERE id=6"),
        )
        for mutate, restore in mutations:
            db.execute(mutate)
            db.commit()
            try:
                with self.assertRaises(accept.Blocked):
                    verify(first)
            finally:
                db.execute(restore)
                db.commit()

    def test_resume_validates_offline_receipt_before_hashing(self):
        self.home.mkdir()
        self.out.mkdir()
        paths = accept.Trial(self.root, self.home, self.out)
        meta = {'tree_sha256': accept.tree(self.root)}
        receipt = self.out/'offline.json'
        marker = self.home/'.accept-seal'
        original = b'{"phase":"offline"}'
        receipt.write_bytes(original)
        marker.write_bytes(accept.binding(paths, meta))
        outside = self.base/'outside.json'
        outside.write_bytes(original)

        def fail_digest(path, *args, **kwargs):
            if path == receipt:
                raise AssertionError('hashed receipt before validation')
            return original_digest(path, *args, **kwargs)

        original_digest = accept.digest
        for case in ('symlink', 'directory', 'oversized'):
            with self.subTest(case=case):
                if case == 'symlink':
                    receipt.unlink()
                    try:
                        receipt.symlink_to(outside)
                    except OSError:
                        return
                elif case == 'directory':
                    receipt.unlink()
                    receipt.mkdir()
                else:
                    if receipt.is_dir():
                        receipt.rmdir()
                    receipt.write_bytes(b'x' * (1048576 + 1))
                with patch.object(accept, 'digest', side_effect=fail_digest):
                    with self.assertRaisesRegex(accept.Blocked, '^unsafe-file$'):
                        accept.resume(paths, meta)

    def test_online_requires_untouched_offline_binding(self):
        self.home.mkdir()
        self.out.mkdir()
        paths = accept.Trial(self.root, self.home, self.out)
        with self.assertRaises(accept.Blocked):
            accept.resume(paths, {'fixture':1})
        (self.out/'offline.json').write_bytes(b'not-a-receipt')
        with self.assertRaises(accept.Blocked):
            accept.resume(paths, {'fixture':1})
        before = accept.binding(paths, {'fixture':1})
        self.assertNotEqual(before, accept.binding(paths, {'fixture':2}))
        (self.home/'state.db').touch()
        self.assertNotEqual(before, accept.binding(paths, {'fixture':1}))

    def test_binding_includes_home_and_receipt_directory_modes(self):
        self.home.mkdir()
        self.out.mkdir()
        paths = accept.Trial(self.root, self.home, self.out)
        (self.out/'offline.json').write_bytes(b'{}')
        meta = {'fixture': 1}
        for directory in (self.home, self.out):
            before = accept.binding(paths, meta)
            original_stat = accept.Path.stat

            def changed_mode(path, *args, _directory=directory, **kwargs):
                result = original_stat(path, *args, **kwargs)
                if path == _directory:
                    values = list(result)
                    values[0] = (result.st_mode & ~0o777) | ((result.st_mode & 0o777) ^ 0o077)
                    return os.stat_result(values)
                return result

            with patch.object(accept.Path, 'stat', changed_mode):
                changed = accept.binding(paths, meta)
            self.assertNotEqual(before, changed, directory)

    def test_offline_seals_before_publishing_success_receipt(self):
        paths = accept.Trial(self.root, self.home, self.out)
        meta = {'tree_sha256': accept.tree(self.root)}
        receipt = self.out/'offline.json'
        observed = []

        def seal(*args, **kwargs):
            observed.append(receipt.exists())
            raise accept.Blocked('continuity-failed')

        with self.private_dirs(paths), patch.object(accept, 'confirm'), patch.object(accept, 'Disconnected'), \
                patch.object(accept, 'free'), patch.object(accept, 'probes', return_value={'node_probe':'offline'}), \
                patch.object(accept, 'gateway'), patch.object(accept, 'binding', side_effect=seal):
            with self.assertRaisesRegex(accept.Blocked, '^continuity-failed$'):
                accept.offline(paths, meta)
        self.assertEqual(observed, [False])
        self.assertFalse(receipt.exists())

    def test_remove_owned_preserves_replacement_between_check_and_unlink(self):
        path = self.base/'owned'
        owner = {}
        accept.exclusive(path, b'owned', owner)
        original_lstat = accept.Path.lstat

        def raced(target, *args, **kwargs):
            info = original_lstat(target, *args, **kwargs)
            if target == path:
                path.unlink()
                path.write_bytes(b'foreign')
            return info

        with patch.object(accept.Path, 'lstat', raced):
            accept.remove_owned(path, owner)
        self.assertEqual(path.read_bytes(), b'foreign')

    def test_private_handoff_cleans_write_failures_and_preserves_replacement(self):
        from contextlib import contextmanager
        from unittest.mock import Mock

        for index, mode in enumerate(('write-failure', 'replaced')):
            root = self.base/f'root-handoff-{index}'
            root.mkdir()
            home, out = self.base/f'home-handoff-{index}', self.base/f'out-handoff-{index}'
            home.mkdir()
            (home/'workspace').mkdir()
            out.mkdir()
            paths = accept.Trial(root, home, out)
            meta = {'tree_sha256': accept.tree(root)}
            offline = b'{"phase":"offline"}'
            (out/'offline.json').write_bytes(offline)
            prior = hashlib.sha256(offline).hexdigest()
            first = Mock(instance='first')
            first.browser = Mock(session='a'*43)
            first.browser.launch.return_value = accept.LAUNCH + 'b'*43

            @contextmanager
            def fake_gateway(*args, **kwargs):
                yield first

            original_exclusive = accept.exclusive
            page = home/'open.html'

            def page_exclusive(path, data, owner=None):
                result = original_exclusive(path, data, owner)
                if path == page and mode == 'write-failure':
                    raise OSError('page-write')
                return result

            def fake_confirm(word, prompt):
                if word == 'OPEN':
                    if mode == 'replaced':
                        page.unlink()
                        page.write_bytes(b'foreign-page')
                    raise RuntimeError('stop-after-open')

            expected = RuntimeError if mode == 'replaced' else OSError
            with self.subTest(mode=mode), patch.object(accept, 'resume', return_value=prior), \
                    patch.object(accept, 'confirm', side_effect=fake_confirm), \
                    patch.object(accept, 'free'), \
                    patch.object(accept, 'probes', return_value={'node_probe':'online'}), \
                    patch.object(accept, 'gateway', side_effect=fake_gateway), \
                    patch.object(accept, 'exclusive', side_effect=page_exclusive):
                with self.assertRaises(expected):
                    accept.interact(paths, meta)
            if mode == 'replaced':
                self.assertEqual(page.read_bytes(), b'foreign-page')
            else:
                self.assertFalse(page.exists())

    def test_online_receipt_rolls_back_on_write_failure_and_preserves_replacement(self):
        from contextlib import contextmanager
        from unittest.mock import Mock

        for index, replaced in enumerate((False, True)):
            root = self.base/f'root-online-{index}'
            root.mkdir()
            home, out = self.base/f'home-online-{index}', self.base/f'out-online-{index}'
            home.mkdir()
            (home/'workspace').mkdir()
            out.mkdir()
            paths = accept.Trial(root, home, out)
            meta = {'tree_sha256': accept.tree(root)}
            offline = b'{"phase":"offline"}'
            (out/'offline.json').write_bytes(offline)
            prior = hashlib.sha256(offline).hexdigest()
            first, second = Mock(instance='first'), Mock(instance='second')
            first.browser = Mock(session='a'*43)
            second.browser = Mock(session='a'*43)
            first.browser.launch.return_value = accept.LAUNCH + 'b'*43
            gateways = iter((first, second))

            @contextmanager
            def fake_gateway(*args, **kwargs):
                yield next(gateways)

            original_exclusive = accept.exclusive

            def fail_after_write(path, data, owner=None):
                if path == out/'online.json':
                    original_exclusive(path, data, owner)
                    if replaced:
                        path.unlink()
                        path.write_bytes(b'foreign-online')
                    raise OSError('fsync failed')
                return original_exclusive(path, data, owner)

            with self.subTest(replaced=replaced), patch.object(accept, 'resume', return_value=prior), \
                    patch.object(accept, 'confirm'), patch.object(accept, 'free'), \
                    patch.object(accept, 'probes', return_value={'node_probe':'online'}), \
                    patch.object(accept, 'gateway', side_effect=fake_gateway), \
                    patch.object(accept, 'conversation', return_value=accept.Proof('p', 2, 10)), \
                    patch.object(accept, 'exclusive', side_effect=fail_after_write):
                with self.assertRaisesRegex(OSError, '^fsync failed$'):
                    accept.interact(paths, meta)
            online = out/'online.json'
            if replaced:
                self.assertEqual(online.read_bytes(), b'foreign-online')
            else:
                self.assertFalse(online.exists())

    def test_offline_seal_rechecks_directory_privacy_before_accepting(self):
        for index, changed in enumerate(('home', 'out')):
            root = self.base/f'root-{index}'
            root.mkdir()
            home, out = self.base/f'home-{index}', self.base/f'out-{index}'
            paths = accept.Trial(root, home, out)
            meta = {'tree_sha256': accept.tree(root)}
            modes = {home: 0o700, out: 0o700}
            original_stat = accept.Path.stat

            def checked_stat(path, *args, **kwargs):
                result = original_stat(path, *args, **kwargs)
                if path in modes:
                    values = list(result)
                    values[0] = (result.st_mode & ~0o777) | modes[path]
                    return os.stat_result(values)
                return result

            def permissive_during_seal(*args, **kwargs):
                modes[getattr(paths, changed)] = 0o755
                return b'seal'

            with self.subTest(directory=changed), patch.object(accept.Path, 'stat', checked_stat), \
                    patch.object(accept, 'confirm'), patch.object(accept, 'Disconnected'), \
                    patch.object(accept, 'free'), patch.object(accept, 'probes', return_value={'node_probe':'offline'}), \
                    patch.object(accept, 'gateway'), patch.object(accept, 'binding', side_effect=permissive_during_seal):
                with self.assertRaisesRegex(accept.Blocked, '^private-dir$'):
                    accept.offline(paths, meta)
            self.assertFalse((out/'offline.json').exists())
            self.assertFalse((home/'.accept-seal').exists())

    def test_offline_cleanup_preserves_foreign_receipt_on_publish_race(self):
        paths = accept.Trial(self.root, self.home, self.out)
        meta = {'tree_sha256': accept.tree(self.root)}
        receipt = self.out/'offline.json'
        marker = self.home/'.accept-seal'
        foreign = b'foreign-receipt'
        original_exclusive = accept.exclusive

        def raced(path, data, *args, **kwargs):
            if path == receipt:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(foreign)
                raise FileExistsError(path)
            return original_exclusive(path, data, *args, **kwargs)

        with self.private_dirs(paths), patch.object(accept, 'confirm'), patch.object(accept, 'Disconnected'), \
                patch.object(accept, 'free'), patch.object(accept, 'probes', return_value={'node_probe':'offline'}), \
                patch.object(accept, 'gateway'), patch.object(accept, 'binding', return_value=b'seal'), \
                patch.object(accept, 'exclusive', side_effect=raced):
            with self.assertRaises(FileExistsError):
                accept.offline(paths, meta)
        self.assertEqual(receipt.read_bytes(), foreign)
        self.assertFalse(marker.exists())
