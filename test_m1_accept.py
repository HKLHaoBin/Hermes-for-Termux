"""Local contract tests. Never start a Gateway, access a profile or call a model."""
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


class Acceptance(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base / 'runtime test'
        self.root.mkdir()
        self.home = self.base / 'private home'
        self.out = self.base / 'reports'

    def test_refuse_non_termux_before_touching_paths(self):
        env = {'SYSTEMROOT': os.environ.get('SYSTEMROOT', ''), 'HOME': 'private-value'}
        for phase in ('offline', 'online'):
            result = subprocess.run([sys.executable, '-IB', HERE/'m1_accept.py', phase,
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
                   'python-dotenv':'dotenv', 'ruamel-yaml':'ruamel.yaml'}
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
                        internal=dict(version='3.14.6', python=python, imports=['array','ssl','sqlite3','anydoc']),
                        external_python={'status':'not-installed'}, gateway='module-help', tools=['rg','uv','ffprobe'])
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
        for sql in ("UPDATE messages SET tool_call_id='wrong' WHERE role='tool'",
                    "UPDATE messages SET content='draft' WHERE id=6",
                    "UPDATE session_model_usage SET task='title_generation'",
                    "UPDATE messages SET session_id='other' WHERE id=6"):
            db.execute(sql)
            db.commit()
            with self.assertRaises(accept.Blocked):
                verify(first)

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
