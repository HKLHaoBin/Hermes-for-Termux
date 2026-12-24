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

    def test_required_probes_isolated_order_and_empty_output_fails(self):
        paths = accept.Trial(self.root, self.home, self.out)
        self.home.mkdir()
        with patch.dict(os.environ, {'SENSITIVE_PRIVATE': 'test', 'PYTHONPATH': 'outside',
                                     'LD_LIBRARY_PATH': 'bad', 'HTTP_PROXY': 'do-not-use'}):
            env = accept.environment(paths)
        self.assertFalse({'SENSITIVE_PRIVATE', 'PYTHONPATH', 'HTTP_PROXY', 'LD_LIBRARY_PATH'} & set(env))
        self.assertEqual(env['HFT_HOME'], str(self.home))
        self.assertTrue(Path(env['HOME']).is_relative_to(self.home))
        native = ['pydantic_core._pydantic_core', 'anydoc._anydoc', '_pillow_heif', 'psutil._psutil']
        inventory = {k:v[1] for k,v in json.loads((HERE/'pins.json').read_bytes())['dependencies'].items()}
        (self.root/'pins.json').write_bytes((HERE/'pins.json').read_bytes())
        runtime = dict(platform='android', arch='aarch64', upstream=accept.AGENT,
                       venv=str(self.root/'venv'), home=str(self.home), pm_state=str(self.home/'install-state'),
                       installed=inventory, modules={k:k for k in inventory},
                       imports={k: {'path':str(self.root/(k+'.so'))} for k in native},
                       functional=['integer coercion', 'CSV to Markdown', 'libheif_info', 'process RSS'],
                       libraries=[str(self.root/(k+'.so')) for k in native], secret='omit-me')
        seen = []
        def probe(argv, **kwargs):
            seen.append(argv[1:])
            self.assertEqual(kwargs['env'], env)
            self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
            self.assertEqual(kwargs['stderr'], subprocess.DEVNULL)
            self.assertEqual(kwargs['stdout'], subprocess.PIPE)
            data = {'--verify-runtime': json.dumps(runtime), '--version': 'Hermes 1.0.8',
                    '--verify-children': '{"ok":true,"checks":["children"]}',
                    'offline': '{"mode":"offline","version":"v26.15.1"}',
                    'online': '{"mode":"online","version":"v26.15.1","dns":true,"tls":true}'}
            return subprocess.CompletedProcess(argv, 0, data[argv[-1]].encode())
        with patch.object(subprocess, 'run', side_effect=probe):
            report = accept.probes(paths, 'offline', lambda: None)
            self.assertNotIn('omit-me', str(report))
            self.assertNotIn(str(self.home), str(report))
            self.assertEqual(seen, [['--verify-runtime'], ['--verify-children'], ['--version'],
                                    [self.root/'node_probe.cjs', 'offline']])
            accept.probes(paths, 'online', lambda: None)
            self.assertEqual(seen[-1], [self.root/'node_probe.cjs', 'online'])
            runtime['home'] = 'wrong'
            with self.assertRaises(accept.Blocked):
                accept.probes(paths, 'offline', lambda: None)
        for empty in (b'', b'{}', b'{"ok":false}', b'{"mode":"offline"}'):
            with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, empty)):
                with self.assertRaises(accept.Blocked):
                    accept.probes(paths, 'online', lambda: None)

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

    def test_sent_read_and_restart_evidence(self):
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
        first = verify()
        with self.assertRaises(accept.Blocked):
            verify(first)
        add('user','继续，之前的数字是什么？')
        add('assistant','数字是'+value,finish='stop')
        with self.assertRaises(accept.Blocked):
            verify(first)
        db.execute('UPDATE session_model_usage SET api_call_count=3,output_tokens=110')
        db.commit()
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
