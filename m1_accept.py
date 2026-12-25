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
import tempfile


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
    reserved = tuple(old)
    for path in paths:
        require(not any(path == item or item in path.parents for item in reserved),
                'old-installation-or-cache')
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


# Paths in the device probes are relative to the candidate for child mappings,
# absolute for Python runtime mappings. The verifier ships without the CI tree.
NODE = 'tools/node' + PREFIX.as_posix() + '/'
NODE_LIBS = {NODE+'lib/'+name for name in (
    'libz.so.1', 'libcares.so', 'libsqlite3.so', 'libffi.so', 'libcrypto.so.4', 'libssl.so.4',
    'libicui18n.so.79', 'libicuuc.so.79', 'libicudata.so.79', 'libc++_shared.so')}
FF_LIB = 'tools/ffmpeg' + PREFIX.as_posix() + '/lib/'
SHARED = 'runtime-libs/lib/'
PYTHON_LIBS = {'libpython3.so', 'libpython3.14.so'}
NATIVE = {
    'pydantic_core._pydantic_core': 'pydantic_core/_pydantic_core.cpython-314-aarch64-linux-android.so',
    'anydoc._anydoc': 'anydoc/_anydoc.abi3.so',
    '_pillow_heif': '_pillow_heif.cpython-314-aarch64-linux-android.so',
    'psutil._psutil': 'psutil/_psutil.abi3.so',
}
IMPORT_ALIASES = {
    'agent-client-protocol': 'acp', 'firecrawl-anydoc': 'anydoc', 'markdown-it-py': 'markdown_it',
    'pillow': 'PIL', 'pyjwt': 'jwt', 'pypng': 'png', 'python-dateutil': 'dateutil',
    'python-dotenv': 'dotenv', 'python-multipart': 'multipart', 'ruamel-yaml': 'ruamel.yaml',
}


def mappings(values, reason):
    require(isinstance(values, list) and values and all(isinstance(p, str) and p for p in values)
            and len(values) == len(set(values)), reason)
    return set(values)


def file_observation(record, directory=None):
    if not isinstance(record, dict) or not isinstance(record.get('path'), str):
        return False
    path = Path(record['path'])
    return ((directory is None or directory in path.parents) and '..' not in path.parts
            and isinstance(record.get('sha256'), str) and re.fullmatch('[0-9a-f]{64}', record['sha256']) is not None)


def distribution_origin(module, site):
    stem = module.replace('.', '/')
    return site / (stem + '.py'), site / stem / '__init__.py'


def runtime_evidence(paths, data):
    root, home = paths.root, paths.home
    base = root/'tools/python'/PREFIX.relative_to('/')
    site = root/'venv/lib/python3.14/site-packages'
    pins = document(read(root/'pins.json'))
    packages = pins['dependencies']
    modules, imports = data.get('modules'), data.get('imports')
    search = data.get('paths')
    require(data.get('upstream') == AGENT and data.get('platform') == 'android'
            and data.get('arch') == 'aarch64' and data.get('home') == str(home)
            and isinstance(data.get('python'), str) and data['python'].split()[:1] == ['3.14.6']
            and data.get('executable') == str(root/'venv/bin/python') and data.get('base_prefix') == str(base)
            and data.get('venv') == str(root/'venv') and data.get('pm_state') == str(home/'install-state')
            and isinstance(search, list) and search[:2] == [str(root/'app'), str(site)]
            and all(isinstance(p, str) and Path(p).is_relative_to(root) and '..' not in Path(p).parts for p in search)
            and data.get('psutil_source') == pins['psutil'] and len(packages) == 75
            and data.get('installed') == {k: v[1] for k, v in packages.items()}
            and isinstance(modules, dict)
            and modules == {name: IMPORT_ALIASES.get(name, name.replace('-', '_')) for name in packages}
            and isinstance(imports, dict)
            and len(set(modules.values())) == len(modules)
            and all(isinstance(m, str) and m and file_observation(imports.get(m), site)
                    and Path(imports[m]['path']) in distribution_origin(m, site)
                    for m in modules.values())
            and len({imports[m]['path'] for m in modules.values()}) == len(modules)
            and data.get('functional') == ['integer coercion', 'CSV to Markdown', 'libheif_info', 'process RSS'],
            'runtime-proof')
    libs = mappings(data.get('libraries'), 'native-proof')
    bionic = data.get('bionic')
    require(file_observation(bionic) and bionic['path'] in (
                '/system/lib64/libc.so', '/apex/com.android.runtime/lib64/bionic/libc.so')
            and {p for p in libs if p.endswith('/libc.so')} == {bionic['path']}, 'bionic-proof')
    library_paths = [Path(p) for p in libs]
    require(all(p.is_absolute() and '..' not in p.parts and not p.is_relative_to(PREFIX/'lib')
                and not p.is_relative_to(root/'tools/node') and not p.is_relative_to('/work')
                and 'libc.so.6' not in p.name for p in library_paths)
            and {p for p in library_paths if p.name in PYTHON_LIBS} == {base/'lib'/n for n in PYTHON_LIBS}
            and any(p.is_relative_to(root) and re.fullmatch(r'libheif\.so(?:\.[0-9]+)*', p.name)
                    for p in library_paths), 'native-proof')
    extensions = mappings(data.get('extensions'), 'native-proof')
    require(extensions <= libs and all(Path(p).is_relative_to(site) and p.endswith('.so') for p in extensions),
            'native-proof')
    for name, relative in NATIVE.items():
        record = imports.get(name)
        require(file_observation(record) and record['path'] == str(site/relative)
                and record['path'] in extensions, 'native-proof')
    return len(packages)


TOOL_ROUTES = ('foreground', 'background', 'pty', 'execute_code')
CONTROL_FIELDS = {'version', 'python', 'imports'}
PROOF_FIELDS = CONTROL_FIELDS | {'exe', 'libraries', 'modules', 'status', 'challenge_verified',
                                 'child_verified', 'isatty', 'exit_code'}
NOT_INSTALLED = {'status': 'not-installed'}


def tool_origins(proof, *, internal):
    # Compare wire strings, not normalized filesystem paths: no aliases, absolute
    # paths, extra providers or unrelated system mappings belong in this subset.
    prefix = 'tools/python'+PREFIX.as_posix()+'/' if internal else ''
    minor = proof['version'].split('.')[1]
    interpreter = 'python3.'+minor
    stdlib = prefix+'lib/'+interpreter+'/'
    fixed = {'ssl': stdlib+'ssl.py', 'sqlite3': stdlib+'sqlite3/__init__.py'}
    if internal:
        fixed['anydoc._anydoc'] = 'venv/lib/python3.14/site-packages/'+NATIVE['anydoc._anydoc']
    modules = proof['modules']
    extensions = {'array', '_ssl', '_sqlite3'}
    require(proof['exe'] == prefix+'bin/'+interpreter and isinstance(modules, dict)
            and modules.keys() == fixed.keys() | extensions
            and all(modules[k] == path for k, path in fixed.items()), 'tool-origins')
    for name in extensions:
        origin = modules[name]
        if name == 'array' and origin == 'built-in':
            continue
        stem = stdlib+'lib-dynload/'+name
        require(isinstance(origin, str) and origin.startswith(stem) and re.fullmatch(
            rf'(?:\.cpython-3{minor}[a-z]*(?:-[0-9A-Za-z_]+)*)?\.so', origin[len(stem):]), 'tool-origins')

    libraries = mappings(proof['libraries'], 'tool-libraries')
    expected = {path for path in modules.values() if path.endswith('.so')}
    if internal:
        expected.update(prefix+'lib/'+name for name in PYTHON_LIBS)
        expected.update(SHARED+name for name in ('libssl.so.3', 'libcrypto.so.3', 'libsqlite3.so'))
    else:
        def provider(name, *, optional=False):
            pattern = re.escape('lib/'+name)+r'(?:\.[0-9]+)*'
            matches = {p for p in libraries if re.fullmatch(pattern, p)}
            require(len(matches) == 1 or (optional and not matches), 'tool-libraries')
            return matches

        python = provider('lib'+interpreter+'.so') | provider('libpython3.so', optional=True)
        require(proof['python'] == sorted(p.removeprefix('lib/') for p in python), 'tool-libraries')
        expected.update(python)
        for name in ('libssl.so', 'libcrypto.so', 'libsqlite3.so'):
            expected.update(provider(name))
    require(proof['libraries'] == sorted(expected), 'tool-libraries')


def tool_proof(route, proof, control):
    require(isinstance(proof, dict), 'tool-proof')
    fields = PROOF_FIELDS
    if route in ('background', 'pty'):
        fields = fields | {'process_status'}
        require(proof.get('process_status') == ['running', 'exited'], 'tool-process')
    elif route == 'execute_code':
        fields = fields | {'cell_status', 'kernel_ended'}
        require(proof.get('cell_status') == 'success' and proof.get('kernel_ended') is True, 'tool-kernel')
    require(proof.keys() == fields and proof['status'] == 'verified'
            and proof['challenge_verified'] is True and proof['child_verified'] is True
            and proof['isatty'] is (route == 'pty')
            and type(proof['exit_code']) is int and proof['exit_code'] == 0
            and all(proof[k] == control[k] for k in CONTROL_FIELDS), 'tool-proof')


def tool_summary(complete):
    # Only fixed labels leave the verifier, never a probe-supplied path or ID.
    return {'routes': list(TOOL_ROUTES), 'internal': 'verified', 'complete': complete,
            'external_python': 'verified' if complete else 'not-installed'}


def tool_matrix(data, *, container):
    paths = data['tool_paths']
    complete = data['external_python'] != NOT_INSTALLED
    require(isinstance(paths, dict) and paths.keys() == {'upstream', 'complete', *TOOL_ROUTES}
            and paths['upstream'] == AGENT and paths['complete'] is complete
            and (complete or container), 'tool-paths')
    for route in TOOL_ROUTES:
        pair = paths[route]
        require(isinstance(pair, dict) and pair.keys() == {'internal', 'external_python'}, 'tool-paths')
        for role, proof in pair.items():
            if role == 'external_python' and not complete:
                require(proof == NOT_INSTALLED, 'tool-paths')
                continue
            tool_proof(route, proof, data[role])
            # The direct controls publish only version, imports and libpython
            # names. Validate one full set of origins, then require exact repeats.
            if route == 'foreground':
                tool_origins(proof, internal=role == 'internal')
            else:
                require(all(proof[k] == paths['foreground'][role][k] for k in ('exe', 'libraries', 'modules')),
                        'tool-origins')
    return tool_summary(complete)


def child_evidence(data, *, container=False):
    require(isinstance(data, dict) and data.keys() == {'tools', 'gateway', 'external_shell', 'node_version',
            'node', 'ffmpeg', 'internal', 'external_python', 'tool_paths'}, 'child-proof')
    internal, external = data.get('internal'), data.get('external_python')
    require(data.get('tools') == ['rg', 'uv', 'ffprobe'] and data.get('gateway') == 'module-help'
            and data.get('external_shell') == 'verified' and data.get('node_version') == 'v26.15.1'
            and isinstance(internal, dict) and internal.keys() == CONTROL_FIELDS and internal['version'] == '3.14.6'
            and internal.get('imports') == ['array', 'ssl', 'sqlite3', 'anydoc']
            and internal['python'] == sorted(PYTHON_LIBS), 'child-proof')
    if external != NOT_INSTALLED:
        require(isinstance(external, dict) and external.keys() == CONTROL_FIELDS | {'status'}
                and external['status'] == 'verified'
                and external.get('imports') == ['array', 'ssl', 'sqlite3']
                and isinstance(external.get('version'), str)
                and re.fullmatch(r'3\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)', external['version']), 'child-proof')
    node = mappings(data.get('node'), 'child-mappings')
    require({NODE+'lib/libcrypto.so.4', NODE+'lib/libssl.so.4'} <= node <= NODE_LIBS, 'child-mappings')
    ff = mappings(data.get('ffmpeg'), 'child-mappings')
    require(all(p.startswith((FF_LIB, SHARED)) and Path(p).as_posix() == p and '..' not in Path(p).parts
                and re.search(r'\.so(?:\.[0-9]+)*$', p) for p in ff), 'child-mappings')
    for name in ('libavcodec.so', 'libavformat.so'):
        require(any(re.fullmatch(re.escape(FF_LIB+name)+r'(?:\.[0-9]+)+', p) for p in ff), 'child-mappings')
    require(any(re.fullmatch(r'runtime-libs/lib/libz\.so(?:\.[0-9]+)*', p) for p in ff), 'child-mappings')
    return tool_matrix(data, container=container)


def node_evidence(data, phase):
    require(phase in ('offline', 'online') and data.get('mode') == phase, 'node-mode')
    require(data.get('ok') is True and data.get('node') == 'v26.15.1'
            and data.get('platform') == 'android' and data.get('arch') == 'arm64'
            and data.get('npm') == data.get('npx') == '12.2.2'
            and data.get('local') == ['npm run smoke', 'npx hft-local']
            and data.get('npm_execpath') == 'tools/npm/lib/node_modules/npm/bin/npm-cli.js'
            and all(isinstance(data.get(k), str) and re.fullmatch(r'[0-9]+(?:\.[0-9]+)+(?:[+-][A-Za-z0-9.-]+)?', data[k])
                    for k in ('openssl', 'icu')), 'node-proof')
    maps = data.get('maps')
    require(isinstance(maps, dict) and maps.get('libc') == 'system'
            and mappings(maps.get('private'), 'node-mappings') == NODE_LIBS | {NODE+'bin/node'}, 'node-mappings')
    if phase == 'offline':
        require('network' in data and data['network'] is None, 'node-network')
        return
    network = data.get('network')
    require(isinstance(network, dict) and network.get('host') == 'registry.npmjs.org', 'node-network')
    dns, tls = network.get('dns'), network.get('tls')
    require(isinstance(dns, dict) and all(type(dns.get(k)) is int and dns[k] > 0 for k in ('lookup', 'resolve4'))
            and isinstance(tls, dict) and tls.get('protocol') in ('TLSv1.2', 'TLSv1.3')
            and tls.get('authorized') is True and tls.get('wrongNameRejected') is True, 'node-network')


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
        require('error' not in data and 'errors' not in data and data.get('ok', True) is True
                and data.get('success', True) is True, 'probe-no-evidence')
        return data

    report = {}
    if phase == 'offline':
        entry = root/'hermes-ft'
        distributions = runtime_evidence(paths, evidence(entry, '--verify-runtime'))
        report['tool_paths'] = child_evidence(evidence(entry, '--verify-children'))
        require(re.search(rb'(?<![0-9.])1\.0\.8(?![0-9.])', command(entry, '--version')), 'cli-version')
        report.update(distributions=distributions, mapped_native=len(NATIVE), children=True, cli_version='1.0.8')
    node_evidence(evidence(root/'bin/node', root/'node_probe.cjs', phase), phase)
    report['node_probe'] = phase
    return report


HOST, PORT = '127.0.0.1', 9120
ORIGIN = f'http://{HOST}:{PORT}'
TICKET = '/api/webapp/socket-ticket?socket=gateway'
LAUNCH = ORIGIN + '/webapp/launch#ticket='
CAPABILITY = re.compile('[A-Za-z0-9_-]{43}')


def page_scripts(markup):
    # Browser-accurate-enough tokenization for script URLs: scan tags respecting
    # quoted attribute values (a '>' or '<!--' inside quotes is value text),
    # drop real comments, and keep only the first src of each <script> start
    # tag. Character references in the value are decoded, then URL whitespace
    # handling applies (tab/LF/CR removed, leading/trailing C0-or-space cut).
    import html.entities

    _c1 = {0x80: 0x20AC, 0x82: 0x201A, 0x83: 0x0192, 0x84: 0x201E, 0x85: 0x2026,
           0x86: 0x2020, 0x87: 0x2021, 0x88: 0x02C6, 0x89: 0x2030, 0x8A: 0x0160,
           0x8B: 0x2039, 0x8C: 0x0152, 0x8E: 0x017D, 0x91: 0x2018, 0x92: 0x2019,
           0x93: 0x201C, 0x94: 0x201D, 0x95: 0x2022, 0x96: 0x2013, 0x97: 0x2014,
           0x98: 0x02DC, 0x99: 0x2122, 0x9A: 0x0161, 0x9B: 0x203A, 0x9C: 0x0153,
           0x9E: 0x017E, 0x9F: 0x0178}
    _entities = html.entities.html5

    def decode_refs(value):
        out = bytearray()
        i = 0
        while i < len(value):
            if value[i:i + 1] != b'&':
                out += value[i:i + 1]
                i += 1
                continue
            match = re.match(rb'&#(?:([xX])([0-9A-Fa-f]+)|([0-9]+))(;?)', value[i:])
            if match:
                code = int(match.group(2) or match.group(3),
                           16 if match.group(1) else 10)
                if code == 0 or code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                    code = 0xFFFD
                else:
                    code = _c1.get(code, code)
                out += chr(code).encode('utf-8')
                i += match.end()
                continue
            match = re.match(rb'&([A-Za-z][A-Za-z0-9]*;?)', value[i:])
            if match:
                raw = match.group(1).decode('ascii')
                hit = None
                # Longest named reference; a semicolon-less legacy name is
                # not decoded in an attribute when followed by alnum/'='.
                for end in range(len(raw), 0, -1):
                    name = raw[:end]
                    if name in _entities and (name.endswith(';') or end == len(raw)
                            and not (i + 1 + end < len(value)
                                     and chr(value[i + 1 + end]) in
                                     '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz=')):
                        hit = (name, _entities[name])
                        break
                if hit:
                    out += hit[1].encode('utf-8')
                    i += 1 + len(hit[0])
                    continue
            out += b'&'
            i += 1
        return bytes(out)

    def clean_url(value):
        value = decode_refs(value).translate(None, b'\t\n\r')
        return value.strip(bytes(range(0x21)))

    def scan_tag(start):
        # start at '<' of '<name' or '</name'; return (name, first_src, next_i or None at EOF).
        i = start + (2 if markup[start:start + 2] == b'</' else 1)
        name_start = i
        while i < len(markup) and markup[i:i + 1] not in b' \t\n\f\r/>':
            i += 1
        name = markup[name_start:i].lower()
        src = None
        while True:
            while i < len(markup) and markup[i:i + 1] in b' \t\n\f\r/':
                i += 1
            if i >= len(markup):
                return name, None, None
            if markup[i:i + 1] == b'>':
                return name, src, i + 1
            attr_start = i
            while i < len(markup) and markup[i:i + 1] not in b' \t\n\f\r/>=':
                i += 1
            attr = markup[attr_start:i].lower()
            while i < len(markup) and markup[i:i + 1] in b' \t\n\f\r':
                i += 1
            value = b''
            if i < len(markup) and markup[i:i + 1] == b'=':
                i += 1
                while i < len(markup) and markup[i:i + 1] in b' \t\n\f\r':
                    i += 1
                if i < len(markup) and markup[i:i + 1] in b'"\'':
                    quote = markup[i:i + 1]
                    end = markup.find(quote, i + 1)
                    if end < 0:
                        return name, None, None
                    value = markup[i + 1:end]
                    i = end + 1
                else:
                    value_start = i
                    while i < len(markup) and markup[i:i + 1] not in b' \t\n\f\r>':
                        i += 1
                    value = markup[value_start:i]
            if attr == b'src' and src is None:
                src = value

    scripts = []
    i = 0
    while i < len(markup):
        lt = markup.find(b'<', i)
        if lt < 0:
            break
        following = markup[lt + 1:lt + 2]
        if markup.startswith(b'<!--', lt):
            rest = lt + 4
            if markup.startswith(b'>', rest):
                i = rest + 1
            elif markup.startswith(b'->', rest):
                i = rest + 2
            else:
                match = re.search(rb'--!?>', markup[rest:])
                i = len(markup) if match is None else rest + match.end()
        elif following in b'!?/':
            if following == b'/' and markup[lt + 2:lt + 3].isalpha():
                _, _, i = scan_tag(lt)
                if i is None:
                    break
            else:
                # Bogus comment (declaration, PI, '</' + non-letter): to next '>'.
                end = markup.find(b'>', lt + 2)
                i = len(markup) if end < 0 else end + 1
        elif following.isalpha():
            name, src, i = scan_tag(lt)
            if i is None:
                break
            if name == b'script' and src is not None:
                url = clean_url(src)
                path = re.split(rb'[?#]', url, maxsplit=1)[0]
                if path.lower().endswith(b'.js') and url:
                    scripts.append(url)
        else:
            i = lt + 1
    return scripts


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
        expected = page_scripts(index)
        actual = page_scripts(page)
        require(status == 200 and token.encode() not in page and expected and actual == expected, 'wrong-html')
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
        # Inspect the entire trial, not just the visible transcript. A seventh row
        # already disproves the longest allowed history, even if it is inactive.
        rows = db.execute('SELECT id,session_id,role,content,tool_calls,tool_call_id,tool_name,finish_reason,timestamp,active '
                          'FROM messages ORDER BY id LIMIT 7').fetchall()
        expected = ['user', 'assistant', 'tool', 'assistant'] + (['user', 'assistant'] if previous else [])
        require([r[2] for r in rows] == expected and all(type(r[9]) is int and r[9] == 1 for r in rows),
                'sent-turns-required')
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
    # Digits may touch Chinese text, but not another decimal digit. Prompts
    # still forbid the challenge even as a substring of a longer number.
    challenge = re.compile(r'(?<!\d)' + re.escape(value) + r'(?!\d)')
    for row in rows[3::2]:
        reply = text(row[3])
        require(not row[4] and row[7] in ('stop', 'end_turn', 'completed') and challenge.search(reply)
                and re.search('[一-鿿]', reply), 'final-answer')
    prefix = hashlib.sha256(encode(rows[:4])).hexdigest()
    if previous:
        require(previous.prefix == prefix and calls > previous.calls and output > previous.output
                and value not in text(rows[4][3]) and '继续' in text(rows[4][3]), 'not-resumed')
    return Proof(prefix, calls, output)


def file_stamp(info):
    return (info.st_mode, info.st_uid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def remember_owner(owner, fd):
    info = os.fstat(fd)
    owner['identity'] = info.st_dev, info.st_ino
    owner['stamp'] = file_stamp(info)


def exclusive(path, data, owner=None):
    stream = None
    try:
        stream = path.open('xb')
        if owner is not None:
            remember_owner(owner, stream.fileno())
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
        if owner is not None:
            remember_owner(owner, stream.fileno())
    except BaseException:
        if owner is not None and stream is not None:
            try:
                remember_owner(owner, stream.fileno())
            except OSError:
                pass
        raise
    finally:
        if stream is not None:
            stream.close()


def remove_owned(path, owner):
    identity = owner.get('identity')
    if identity is None:
        return
    stamp = owner.get('stamp')

    def owned(info, moved=False):
        if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and (info.st_dev, info.st_ino) == identity):
            return False
        if stamp is None:
            return True
        expected, actual = (stamp, file_stamp(info))
        if moved:
            expected, actual = expected[:4], actual[:4]
        return actual == expected

    try:
        info = path.lstat()
    except OSError:
        return
    if not owned(info):
        return
    quarantine = None
    try:
        quarantine = Path(tempfile.mkdtemp(prefix='.accept-remove-', dir=str(path.parent)))
        moved = quarantine / 'item'
        os.rename(path, moved)
    except OSError:
        if quarantine is not None:
            try:
                os.rmdir(quarantine)
            except OSError:
                pass
        return
    try:
        info = moved.lstat()
    except OSError:
        info = None
    if info is not None and owned(info, True):
        try:
            moved.unlink()
        except OSError:
            pass
    else:
        # The pathname was replaced before the atomic move: restore it without overwriting.
        try:
            os.link(moved, path)
        except OSError:
            return
        try:
            moved.unlink()
        except OSError:
            pass
    try:
        os.rmdir(quarantine)
    except OSError:
        pass


def binding(paths, meta, receipt_data=None):
    # Local continuity check, not remote attestation. Do not read profile contents.
    dirs = []
    for path in (paths.root, paths.home, paths.out):
        info = path.stat()
        dirs.append((str(path), info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid))
    receipt_sha256 = (digest(paths.out/'offline.json') if receipt_data is None
                      else hashlib.sha256(receipt_data).hexdigest())
    evidence = hashlib.sha256(encode([dirs, meta, receipt_sha256]))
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
    receipt_path = paths.out/'offline.json'
    require(tree(paths.root) == meta.get('tree_sha256'), 'candidate-changed')
    receipt_data = read(receipt_path)
    require(present(marker) and set(paths.out.iterdir()) == {receipt_path}
            and read(marker, 32) == binding(paths, meta, receipt_data), 'offline-required-or-changed')
    prior = document(receipt_data)
    expected = {'candidate':meta, 'phase':'offline', 'gateway':GATES, 'routes_absent':True,
                'probes':{'distributions':75, 'mapped_native':4, 'children':True, 'tool_paths':tool_summary(True),
                          'cli_version':'1.0.8', 'node_probe':'offline'}}
    observed = {k:prior.get(k) for k in expected}
    # Python equality alone would admit 1 for true or 75.0 for an integer.
    require(observed == expected and encode(observed) == encode(expected), 'invalid-offline')
    return hashlib.sha256(receipt_data).hexdigest()


def confirm(word, prompt):
    require(sys.stdin.isatty() and sys.stdout.isatty(), 'interactive-terminal-required')
    require(input(f'{prompt} [{word}] ').strip() == word, 'not-confirmed')


GATES = {'origin': 'loopback:9120', 'peer_pid_checked': True, 'anonymous': 401,
         'exchange_replay': 403, 'authenticated_ticket': True, 'revoked': 401, 'exited': True}


def require_private(paths):
    for folder in (paths.home, paths.out):
        info = folder.stat()
        require(not folder.is_symlink() and stat.S_ISDIR(info.st_mode)
                and not info.st_mode & 0o077, 'private-dir')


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
    receipt_path = paths.out/'offline.json'
    marker = paths.home/'.accept-seal'
    receipt_data = encode(receipt)
    marker_owner, receipt_owner = {}, {}
    try:
        seal = binding(paths, meta, receipt_data)
        require_private(paths)
        exclusive(marker, seal, marker_owner)
        require_private(paths)
        exclusive(receipt_path, receipt_data, receipt_owner)
    except BaseException:
        remove_owned(receipt_path, receipt_owner)
        remove_owned(marker, marker_owner)
        raise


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
        page_owner = {}
        try:
            confirm('READY', 'Prepare the trusted private browser handoff described in docs/accept.md')
            link = first.browser.launch()
            exclusive(page, ('<meta name="referrer" content="no-referrer"><a rel="noreferrer" href="'
                             + link + '">Open Hermes</a>').encode(), page_owner)
            confirm('OPEN', 'Open private open.html within 60 seconds. Confirm authenticated Webapp')
        finally:
            remove_owned(page, page_owner)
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
    online_path = paths.out/'online.json'
    online_owner = {}
    try:
        exclusive(online_path, encode(receipt), online_owner)
    except BaseException:
        remove_owned(online_path, online_owner)
        raise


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