"""Two supervised acceptance runs for a pristine standard Termux, not a CI smoke test."""
from dataclasses import dataclass
import hashlib
import json
import re
import errno
import socket
import threading
from contextlib import closing, contextmanager
import http.client
import signal
import struct
import time
import sqlite3
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys


PREFIX = Path('/data/data/com.termux/files/usr')
USER_HOME = PREFIX.parent / 'home'


class Blocked(Exception):
    """Only fixed, public reason codes may be raised here."""


def require(ok, reason):
    if not ok:
        raise Blocked(reason)


def device():
    reason = 'standard-termux-required'
    require(sys.platform == 'android' and platform.machine() == 'aarch64'
            and os.getuid() >= 10000 and os.environ.get('PREFIX') == str(PREFIX)
            and os.environ.get('HOME') == str(USER_HOME) and USER_HOME.stat().st_uid == os.getuid()
            and not Path('/system').is_symlink() and Path('/system/bin/getprop').is_file()
            and not Path('/.dockerenv').exists(), reason)

    def prop(name):
        return subprocess.check_output(['/system/bin/getprop', name], env={}, timeout=5,
                                       stderr=subprocess.DEVNULL).strip()

    require(prop('ro.build.version.sdk').isdigit() and prop('ro.product.cpu.abi') == b'arm64-v8a'
            and all(prop(name) in (b'', b'0') for name in ('ro.kernel.qemu', 'ro.boot.qemu')), reason)


@dataclass(frozen=True)
class Trial:
    root: Path
    home: Path
    out: Path


def present(path):
    # exists() swallows inaccessible nodes and dangling symlinks.
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def trial(phase, root, home, out):
    require(not any(k.startswith(('HERMES_', 'HFT_', 'PROOT_')) for k in os.environ),
            'inherited-installation')
    old = [PREFIX / p for p in ('lib/hermes-agent', 'lib/hermes', 'bin/hermes', 'bin/hermes-ft',
                                'var/lib/dpkg/info/hermes-agent.list', 'opt/hermes-agent')]
    old += [USER_HOME / p for p in ('.hermes', '.hermes-ft', '.local/bin/hermes', 'hermes-agent',
                                  '.config/hermes', '.cache/hermes', '.cache/uv', '.cache/pip',
                                  '.local/share/hermes', 'hermes', 'hermes-ft', '.env')]
    for entry in os.get_exec_path():
        require(Path(entry).is_absolute(), 'unsafe-path')
        old.extend(Path(entry) / name for name in ('hermes', 'hermes-ft', 'hermes-agent'))
    require(not any(map(present, old)), 'old-installation-or-cache')
    paths = root, home, out
    for path in paths:
        require(path.is_absolute() and USER_HOME in path.parents and '..' not in path.parts
                and not any(p in path.parents for p in paths)
                and all(ord(c) >= 32 and c != ':' for c in str(path.relative_to(USER_HOME))), 'unsafe-path')
        for parent in reversed(path.parents):
            if parent == USER_HOME or USER_HOME in parent.parents:
                require(stat.S_ISDIR(parent.lstat().st_mode), 'unsafe-parent')
        if present(path):
            require(stat.S_ISDIR(path.lstat().st_mode), 'not-a-directory')
            if phase == 'offline' and path != root:
                require(not any(path.iterdir()), 'not-fresh')
        else:
            require(phase == 'offline' and path != root, 'missing-directory')
    require(len(set(paths)) == 3, 'overlapping-paths')
    return Trial(*paths)


def encode(obj):
    return json.dumps(obj, separators=(',', ':'), sort_keys=True, allow_nan=False).encode('ascii')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def tree(root):
    """Hash names, kinds, modes, link targets and bytes. Never follow links when walking."""
    total = hashlib.sha256()
    for directory, dirs, files in root.walk(on_error=raise_io):
        dirs.sort()
        for name in sorted(dirs + files):
            path = directory / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                data = os.readlink(path)
                require(not os.path.isabs(data) and path.resolve().is_relative_to(root), 'external-link')
            elif stat.S_ISDIR(info.st_mode):
                data = None
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'unsafe-file')
                data = digest(path)
            total.update(encode([path.relative_to(root).as_posix(), info.st_mode, data]) + b'\n')
    return total.hexdigest()


def raise_io(error):
    raise error


AGENT = 'a6a705983d77be85fa50121eb5f7768f4f6c321d'
# SHA256 of git show <AGENT>:<path>, not of a developer checkout or a donor.
SOURCES = {
    'hermes_cli/main.py': 'd6b016ca6b02fcfc29760018388f5df3f074a8cad751d9b3f952e93f3738de45',
    'gateway/webapp_listener.py': '3b12d6a69af24ee35fd07924710670aa7ee702b11a4743dddb4417175ba90df8',
    'gateway/run_bootstrap.py': '9a618849fd2ad14d58b89b158bb653ca76a298fb7322f27a11b8302321e99f72',
    'hermes_cli/web_routers/webapp.py': '5e2583182a29fea6c1acb058fc97c2ed99cef8be52e348d504f51ff54db60051',
    'persistence/sqlite/_schema_ddl.py': '1e0f3594fdaa7ee8db3523cc971e0880eec71a4a1d3a09781a60db25a52472c8',
}


def document(data):
    def unique(items):
        result = dict(items)
        require(len(result) == len(items), 'ambiguous-json')
        return result
    try:
        value = json.loads(data, object_pairs_hook=unique)
    except (ValueError, TypeError):
        raise Blocked('invalid-json') from None
    require(isinstance(value, dict) and value, 'empty-json')
    return value


def read(path, limit=1048576):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit, 'unsafe-file')
    return path.read_bytes()


def candidate(root):
    require(not any(present(root/name) for name in ('.git', '.env', 'app/.env', 'app/.git',
                                                    '.hermes', 'state.db', 'auth.json')), 'dirty-payload')
    for name in ('app', 'dist-webapp'):
        require((root/name).is_dir() and not (root/name).is_symlink(), 'missing-payload')
    fingerprint = tree(root)
    pins = document(read(root/'pins.json'))
    stamp = document(read(root/'app/install-stamp.json'))
    web = document(read(root/'webapp.json'))
    require(pins.get('upstream') == stamp.get('commit') == web.get('upstream') == AGENT
            and pins.get('tag') == 'v1.0.8' and stamp.get('baseVersion') == '1.0.8'
            and re.fullmatch('[0-9a-f]{40}', web.get('head', '')) and web['head'] != '0'*40
            and document(read(root/'manifest.json')).get('target') == 'linux-arm64-bionic', 'wrong-candidate')
    for name, expected in SOURCES.items():
        path = root/'app'/name
        require(path.is_file() and digest(path) == expected, 'source-mismatch')
    dist = root/'dist-webapp'
    files = {p.relative_to(dist).as_posix(): digest(p) for p in dist.rglob('*') if p.is_file()}
    require('index.html' in files and any(k.endswith('.js') for k in files)
            and files == web.get('files'), 'webapp-mismatch')
    return {'agent': AGENT, 'recipe': web['head'], 'tree_sha256': fingerprint,
            'web_files': len(files), 'verifier_sha256': digest(Path(__file__))}


class Disconnected:
    """Kernel route decisions, not DNS failures. UDP connect does not send a datagram."""
    def __init__(self):
        self.stop = threading.Event()
        self.failed = threading.Event()
        self.monitor = threading.Thread(target=self._watch, daemon=True)

    def check(self):
        require(not self.failed.is_set(), 'network-changed')
        for family, host in ((socket.AF_INET, '1.1.1.1'), (socket.AF_INET6, '2606:4700:4700::1111')):
            with socket.socket(family, socket.SOCK_DGRAM) as udp:
                require(udp.connect_ex((host, 443)) in (errno.ENETUNREACH, errno.EHOSTUNREACH),
                        'network-route-or-unknown')

    def _watch(self):
        try:
            while not self.stop.wait(0.25):
                self.check()
        except Exception:
            self.failed.set()

    def __enter__(self):
        self.check()
        self.monitor.start()
        return self

    def __exit__(self, exc_type, *_):
        self.stop.set()
        self.monitor.join()
        if exc_type is None:
            self.check()


def environment(paths):
    # A new mapping, not a deny-list. Scope PATH, cwd, PM and default data/cache roots.
    home = paths.home
    return {'HOME': str(home/'user'), 'HFT_HOME': str(home), 'PREFIX': str(PREFIX),
            'PATH': f'{PREFIX}/bin:/system/bin', 'TMPDIR': str(home/'tmp'),
            'XDG_RUNTIME_DIR': str(home/'tmp'), 'LANG': 'C.UTF-8', 'TERM': 'dumb',
            'SHELL': str(PREFIX/'bin/sh'), 'PYTHONDONTWRITEBYTECODE': '1',
            'ANDROID_ROOT': '/system', 'ANDROID_DATA': '/data'}


def probes(paths, phase, check):
    root, home = paths.root, paths.home
    def command(*args):
        check()
        done = subprocess.run(list(args), cwd=home/'workspace', env=environment(paths), timeout=240,
                              stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdout=subprocess.PIPE)
        check()
        require(done.returncode == 0 and 0 < len(done.stdout) <= 4*1024*1024, 'probe-failed')
        return done.stdout

    def evidence(*args):
        data = document(command(*args))
        require(len(data) >= 2 and data.get('ok', True) is True and not data.get('error')
                and data.get('success', True) is True, 'probe-no-evidence')
        return data

    report = {}
    if phase == 'offline':
        entry = root/'hermes-ft'
        runtime = evidence(entry, '--verify-runtime')
        packages = document(read(root/'pins.json'))['dependencies']
        require(runtime.get('upstream') == AGENT and runtime.get('platform') == 'android'
                and runtime.get('arch') == 'aarch64' and runtime.get('home') == str(home)
                and runtime.get('venv') == str(root/'venv')
                and runtime.get('pm_state') == str(home/'install-state')
                and len(packages) == 75 and set(runtime.get('modules', ())) == packages.keys()
                and runtime.get('installed') == {k: v[1] for k, v in packages.items()}
                and {'integer coercion', 'CSV to Markdown', 'libheif_info', 'process RSS'}
                <= set(runtime.get('functional', ())), 'runtime-proof')
        for name in ('pydantic_core._pydantic_core', 'anydoc._anydoc', '_pillow_heif', 'psutil._psutil'):
            origin = runtime['imports'][name]['path']
            require(Path(origin).is_relative_to(root) and origin.endswith('.so')
                    and origin in runtime['libraries'], 'native-proof')
        evidence(entry, '--verify-children')
        require(re.search(rb'(?<![0-9.])1\.0\.8(?![0-9.])', command(entry, '--version')), 'cli-version')
        report.update(distributions=len(packages), mapped_native=4, children=True, cli_version='1.0.8')
    node = evidence(root/'bin/node', root/'node_probe.cjs', phase)
    require(node.get('mode') == phase, 'node-mode')
    report['node_probe'] = phase
    return report


HOST, PORT = '127.0.0.1', 9120
ORIGIN = f'http://{HOST}:{PORT}'
TICKET = '/api/webapp/socket-ticket?socket=gateway'
LAUNCH = ORIGIN + '/webapp/launch#ticket='
CAPABILITY = re.compile('[A-Za-z0-9_-]{43}')


class Browser:
    def __init__(self, paths, control, http):
        self.paths = paths
        self.control = control
        self.http = http

    def credential(self):
        folder = self.paths.home / 'webapp'
        path = folder / 'session-token'
        require(not folder.is_symlink() and (os.name != 'posix' or not path.lstat().st_mode & 0o077),
                'unsafe-browser-state')
        value = read(path, 128).decode('ascii').strip()
        require(CAPABILITY.fullmatch(value), 'browser-credential')
        return value

    def launch(self):
        link = self.control('webapp-launch')
        url = link.get('url', '')
        require(link.get('private') is True and link.get('expires_in_seconds') == 60
                and url.startswith(LAUNCH) and CAPABILITY.fullmatch(url[len(LAUNCH):]), 'private-launch')
        return url

    def ticket(self, token=None, *, denied=False):
        headers = {'Origin': ORIGIN}
        if token:
            headers['X-Hermes-Session-Token'] = token
        status, raw = self.http('POST', TICKET, headers)
        if denied:
            require(status == 401 and document(raw).get('detail') == 'Unauthorized', 'expected-401')
        else:
            require(status == 200 and CAPABILITY.fullmatch(document(raw).get('ticket', ''))
                    and document(raw).get('ttl_seconds') == 30, 'socket-ticket')

    def verify(self):
        token = self.credential()
        status, page = self.http('GET', '/', {})
        index = read(self.paths.root/'dist-webapp/index.html')
        scripts = re.findall(rb'<script[^>]+src=["\x27]([^"\x27]+\.js)["\x27]', index)
        require(status == 200 and token.encode() not in page and scripts
                and all(script.split(b'/')[-1] in page for script in scripts), 'wrong-html')
        self.ticket(denied=True)
        headers = {'Origin': ORIGIN, 'X-Hermes-Window-Ticket': self.launch()[len(LAUNCH):]}
        status, data = self.http('POST', '/webapp/window-session', headers)
        require(status == 200 and document(data).get('token') == token, 'handoff')
        require(self.http('POST', '/webapp/window-session', headers)[0] == 403, 'handoff-replay')
        self.ticket(token)
        self.session = token

    def sign_out(self):
        result = self.control('webapp-sign-out')
        require(result.get('signed_out') is True and result.get('serving') is True
                and result.get('sign_in_gate') is False and self.credential() != self.session, 'sign-out')
        self.ticket(self.session, denied=True)


def free(paths):
    # No connect to a possible incumbent. Allow TIME_WAIT from the previous supervised run.
    require(not any(present(paths.home / name) for name in
                    ('gateway.pid', 'gateway.sock', 'gateway.sock.path')), 'existing-gateway')
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind((HOST, PORT))
    except OSError:
        raise Blocked('port-not-free') from None


def owner(paths, pid, ticks, record, identity, web):
    for meta in (record, identity):
        require(meta.get('kind') == 'hermes-gateway' and meta.get('pid') == pid
                and meta.get('start_time') == ticks and ticks > 0
                and meta.get('hermes_home') == str(paths.home.resolve()), 'wrong-process')
    require(identity.get('state') == 'ready' and identity.get('runtime_protocol') == 1
            and identity.get('code_sha') == AGENT and identity.get('code_version') == '1.0.8'
            and re.fullmatch('[0-9a-f]{32}', identity.get('instance_id', ''))
            and web.get('state') == 'serving' and web.get('bind_host') == HOST
            and identity.get('api_origin') == web.get('url') == ORIGIN, 'wrong-gateway')
    return identity['instance_id']


class Gateway:
    def __init__(self, paths, child, check):
        self.paths = paths
        self.child = child
        self.check = check
        self.instance = None
        self.browser = Browser(paths, self.control, self.http)

    def control(self, verb):
        self.check()
        require(self.child.poll() is None, 'gateway-exited')
        path = self.paths.home / 'gateway.sock'
        info = path.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid()
                and not info.st_mode & 0o077, 'unsafe-control')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(5)
            conn.connect(str(path))
            pid, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            require(pid == self.child.pid and uid == os.getuid(), 'foreign-control')
            conn.sendall(encode({'protocol': 1, 'id': 1, 'verb': verb, 'params': {}}) + b'\n')
            with conn.makefile('rb') as stream:
                line = stream.readline(524289)
        require(len(line) <= 524288 and line.endswith(b'\n'), 'control-reply')
        reply = document(line)
        require(reply.get('ok') is True and reply.get('protocol') == reply.get('id') == 1
                and isinstance(reply.get('result'), dict), 'control-refused')
        return reply['result']

    def verify(self, *, starting=False):
        identity = self.control('identify')
        if starting and identity.get('state') == 'starting':
            return False
        proc = Path('/proc') / str(self.child.pid)
        require((proc/'exe').samefile(self.paths.root/'venv/bin/python'), 'foreign-interpreter')
        ticks = int((proc/'stat').read_bytes().rsplit(b')', 1)[1].split()[19])
        record = document(read(self.paths.home/'gateway.pid', 65536))
        current = owner(self.paths, self.child.pid, ticks, record, identity, self.control('webapp-status'))
        require(self.instance in (None, current), 'gateway-changed')
        self.instance = current
        return True

    def ready(self):
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                if self.verify(starting=True):
                    self.browser.verify()
                    return
            except (FileNotFoundError, ConnectionRefusedError):
                if self.instance:
                    raise
            time.sleep(0.25)
        raise Blocked('gateway-timeout')

    def http(self, method, path, headers):
        # No proxy, cookies, redirects, query credentials or retry. Confirm the owner on
        # the private control socket *after* TCP connect, before sending any capability.
        with closing(http.client.HTTPConnection(HOST, PORT, timeout=10)) as client:
            client.connect()
            self.verify()
            client.request(method, path, headers=headers)
            with client.getresponse() as response:
                body = response.read(1048577)
                require(len(body) <= 1048576, 'oversized-response')
                return response.status, body


@contextmanager
def gateway(paths, check):
    check()
    free(paths)
    child = subprocess.Popen([paths.root/'hermes-ft', 'gateway', 'run', '--listen', f'{HOST}:{PORT}'],
                             cwd=paths.home/'workspace', env=environment(paths), start_new_session=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        server = Gateway(paths, child, check)
        server.ready()
        yield server
        server.verify()
    finally:
        # Only signal the unreaped foreground child we created. Neither recorded PIDs
        # nor process groups nor a service manager are a shutdown authority here.
        require(child.poll() is None, 'unexpected-gateway-exit')
        child.send_signal(signal.SIGINT)
        try:
            require(child.wait(timeout=90) == 0, 'gateway-shutdown')
        except subprocess.TimeoutExpired:
            raise Blocked('child-still-running') from None
        free(paths)
        check()


@dataclass(frozen=True, repr=False)
class Proof:
    prefix: str
    calls: int
    output: int


def text(content):
    if isinstance(content, str) and content.startswith('\x00json:'):
        parts = json.loads(content[6:])
        require(isinstance(parts, list) and all(p.get('type') == 'text' for p in parts), 'not-text')
        return ''.join(p['text'] for p in parts)
    return content or ''


def conversation(home, target, value, since, previous=None):
    # Only the fresh trial DB, after user consent. No imports of Hermes or its writers.
    path = home/'state.db'
    for suffix in ('', '-wal', '-shm', '-journal'):
        item = path.with_name(path.name + suffix)
        if not suffix or present(item):
            info = item.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'unsafe-db')
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        rows = db.execute('SELECT id,session_id,role,content,tool_calls,tool_call_id,tool_name,finish_reason,timestamp '
                          'FROM messages WHERE active=1 ORDER BY id LIMIT 7').fetchall()
        require([r[2] for r in rows] == ['user','assistant','tool','assistant'] +
                (['user','assistant'] if previous else []), 'sent-turns-required')
        sid = rows[0][1]
        require(sid and all(r[1] == sid for r in rows) and rows[-2 if previous else 0][8] >= since
                and db.execute('SELECT created_source FROM sessions WHERE id=?', (sid,)).fetchone()
                == ('desktop',), 'session-mismatch')
        calls, output = db.execute("SELECT sum(api_call_count),sum(output_tokens) FROM session_model_usage "
                                   "WHERE session_id=? AND task='' AND model NOT IN ('','unknown')", (sid,)).fetchone()
    require(type(calls) is int and calls >= 2 and type(output) is int and output > 0, 'model-usage')
    request, action, result, answer = rows[:4]
    require(target.name in text(request[3]) and value not in text(request[3]), 'challenge')
    actions = json.loads(action[4] or '[]')
    require(isinstance(actions, list) and len(actions) == 1, 'one-read-only')
    call = actions[0]
    fn = call['function']
    args = fn['arguments']
    args = document(args) if isinstance(args, str) else args
    require(fn['name'] == 'read_file' and args['path'] == str(target)
            and call.get('id') and call['id'] == result[5] and result[6] in (None, 'read_file'), 'tool-link')
    body = document(text(result[3]))
    require(not body.get('error') and body.get('total_lines') == 1 and body.get('truncated') is False
            and body['content'].strip() == '1|' + value, 'read-result')
    for row in rows[3::2]:
        require(not row[4] and row[7] in ('stop', 'end_turn', 'completed') and value in text(row[3])
                and re.search('[一-鿿]', text(row[3])), 'final-answer')
    prefix = hashlib.sha256(encode(rows[:4])).hexdigest()
    if previous:
        require(previous.prefix == prefix and calls > previous.calls and output > previous.output
                and value not in text(rows[4][3]) and '继续' in text(rows[4][3]), 'not-resumed')
    return Proof(prefix, calls, output)


def exclusive(path, data):
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def binding(paths, meta):
    # Local continuity check, not remote attestation. Do not read profile contents.
    dirs = [(str(p), p.stat().st_dev, p.stat().st_ino) for p in (paths.root, paths.home, paths.out)]
    evidence = hashlib.sha256(encode([dirs, meta, digest(paths.out/'offline.json')]))
    for directory, dirs, files in paths.home.walk(on_error=raise_io):
        dirs.sort()
        for name in sorted(dirs + files):
            p = directory/name
            if p == paths.home/'.accept-seal':
                continue
            st = p.lstat()
            require(stat.S_ISDIR(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink == 1), 'profile-link')
            evidence.update(encode([str(p), st.st_mode, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]))
    return evidence.digest()


def resume(paths, meta):
    marker = paths.home/'.accept-seal'
    require(present(marker) and set(paths.out.iterdir()) == {paths.out/'offline.json'}
            and read(marker, 32) == binding(paths, meta), 'offline-required-or-changed')
    prior = document(read(paths.out/'offline.json'))
    require(prior.get('candidate') == meta and prior.get('phase') == 'offline'
            and prior.get('gateway') == GATES and prior.get('routes_absent') is True
            and prior.get('probes') == {'distributions':75, 'mapped_native':4, 'children':True,
                                        'cli_version':'1.0.8', 'node_probe':'offline'}, 'invalid-offline')
    return digest(paths.out/'offline.json')


def confirm(word, prompt):
    require(sys.stdin.isatty() and sys.stdout.isatty(), 'interactive-terminal-required')
    require(input(f'{prompt} [{word}] ').strip() == word, 'not-confirmed')


GATES = {'origin': 'loopback:9120', 'peer_pid_checked': True, 'anonymous': 401,
         'exchange_replay': 403, 'authenticated_ticket': True, 'revoked': 401, 'exited': True}


def offline(paths, meta):
    confirm('OFFLINE', 'Confirm fresh dedicated physical Termux; radios, VPN and tethering off')
    with Disconnected() as guard:
        for folder in (paths.home, paths.out):
            folder.mkdir(mode=0o700, exist_ok=True)
            require(not folder.stat().st_mode & 0o077 and not any(folder.iterdir()), 'private-empty-dir')
        for name in ('user', 'workspace', 'tmp'):
            (paths.home/name).mkdir(mode=0o700)
        free(paths)
        report = probes(paths, 'offline', guard.check)
        with gateway(paths, guard.check) as server:
            server.browser.sign_out()
        require(tree(paths.root) == meta['tree_sha256'], 'runtime-changed')
    receipt = {'phase':'offline', 'candidate':meta, 'routes_absent':True, 'probes':report,
               'gateway':GATES, 'finished':int(time.time())}
    exclusive(paths.out/'offline.json', encode(receipt))
    exclusive(paths.home/'.accept-seal', binding(paths, meta))


def interact(paths, meta):
    import secrets
    prior = resume(paths, meta)
    confirm('ONLINE', 'Authorize online DNS/TLS and manual billable Webapp test in this isolated profile')
    free(paths)
    require(prior == resume(paths, meta), 'offline-changed')
    exclusive(paths.home/'.online-started', b'1')
    report = probes(paths, 'online', lambda: None)
    target = paths.home/'workspace/sample.txt'
    value = ''.join(secrets.choice('0123456789') for _ in range(16))
    exclusive(target, value.encode())
    with gateway(paths, lambda: None) as first:
        # Same private-page pattern as webapp_launcher._open_privately. Never expose
        # even a short-lived launch ticket on stdout, to argv or to a second listener.
        page = paths.home/'open.html'
        confirm('READY', 'Prepare the trusted private browser handoff described in docs/accept.md')
        link = first.browser.launch()
        exclusive(page, ('<meta name="referrer" content="no-referrer"><a rel="noreferrer" href="'
                         + link + '">Open Hermes</a>').encode())
        try:
            confirm('OPEN', 'Open private open.html within 60 seconds. Confirm authenticated Webapp')
        finally:
            page.unlink()
        since = time.time()
        confirm('STREAM', 'Configure authorized provider yourself. Send test 1; confirm live Chinese streaming')
        first.verify()
        initial = conversation(paths.home, target, value, since)
        confirm('REFRESH', 'Refresh browser. Confirm both sent message and final reply still visible')
        require(initial == conversation(paths.home, target, value, since), 'conversation-changed')
        require(read(target, 16) == value.encode(), 'challenge-changed')
        target.unlink()
    with gateway(paths, lambda: None) as second:
        require(first.instance != second.instance and first.browser.session == second.browser.session,
                'restart-or-login-mismatch')
        since = time.time()
        confirm('RESUME', 'Reload same Webapp tab. Continue same session with test 2 and confirm live reply')
        second.verify()
        final = conversation(paths.home, target, value, since, initial)
        require(not present(target), 'unexpected-file')
        second.browser.sign_out()
    require(tree(paths.root) == meta['tree_sha256'] and digest(paths.out/'offline.json') == prior,
            'candidate-or-offline-changed')
    receipt = {'phase':'online', 'candidate':meta, 'offline_sha256':prior, 'gateway':GATES,
               'probes':report, 'gateway_instances':2, 'same_history':True, 'linked_read_file':True,
               'model_calls_before_restart':initial.calls, 'model_calls_after_restart':final.calls,
               'tester_confirmed':['physical-termux','stream','refresh','continuation'], 'finished':int(time.time())}
    exclusive(paths.out/'online.json', encode(receipt))


def main(args):
    os.umask(0o077)
    try:
        require(len(args) == 4 and args[0] in ('offline', 'online'), 'usage: offline|online ROOT HOME_DIR RECEIPT_DIR')
        device()
        paths = trial(args[0], *map(Path, args[1:]))
        require(len(os.fsencode(paths.home/'gateway.sock')) <= 100, 'shorter-home-required')
        meta = candidate(paths.root)
        if args[0] == 'offline':
            offline(paths, meta)
        else:
            interact(paths, meta)
        print(args[0] + ': checks complete')
        return 0
    except Blocked as exc:
        print(f'BLOCKED: {exc}', file=sys.stderr)
    except (Exception, KeyboardInterrupt):
        # Never render subprocess, network, DB or user-input exceptions.
        print('BLOCKED: interrupted-or-unverified', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))