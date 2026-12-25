"""Offline co-existence probe, run via hermes-ft --verify-children on ARM64 Android."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent
PREFIX = Path('/data/data/com.termux/files/usr')
PY = ROOT/'tools/python'/PREFIX.relative_to('/')
FF = ROOT/'tools/ffmpeg'/PREFIX.relative_to('/')
SHARED = ROOT/'runtime-libs/lib'
NODE = ROOT/'tools/node'
SITE = ROOT/'venv/lib/python3.14/site-packages'


def shared_library(path):
    return re.fullmatch(r'.+\.so(?:\.[0-9]+)*(?: \(deleted\))?', Path(path).name) is not None


def check(value, message):
    if not value:
        raise RuntimeError(message)


def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, timeout=45, **kwargs)
    check(result.returncode == 0, Path(args[0]).name+' failed')
    return result.stdout


def mapped(proc):
    # A mapping's path starts AFTER the first five columns. Keep embedded spaces.
    return sorted({p[5] for line in (proc/'maps').read_text().splitlines()
                   if len(p := line.split(None, 5)) == 6 and p[5].startswith('/') and shared_library(p[5])})


def sample(internal):
    """Run inside the measured interpreter, never in lieu of a tool call."""
    import array, sqlite3, ssl, _sqlite3, _ssl
    check(array.array('B', [7])[0] == 7, 'array')
    check(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).check_hostname, 'ssl')
    with closing(sqlite3.connect(':memory:')) as db:
        check(db.execute('select 42').fetchone() == (42,), 'sqlite3')
    imports = ['array', 'ssl', 'sqlite3']
    modules = {m.__name__: m.__file__ for m in (ssl, sqlite3, _ssl, _sqlite3)}
    modules['array'] = ('built-in' if 'array' in sys.builtin_module_names and
                        getattr(array.__spec__, 'origin', None) == 'built-in' else array.__file__)
    if internal:
        import anydoc, anydoc._anydoc
        check('Coexist' in anydoc.to_markdown_bytes(b'key,value\na,Coexist\n', format='csv'), 'anydoc')
        imports.append('anydoc')
        modules['anydoc._anydoc'] = anydoc._anydoc.__file__
    return dict(exe=os.readlink('/proc/self/exe'), prefix=sys.prefix, base=sys.base_prefix,
                modules=modules, version=sys.version.split()[0], imports=imports,
                paths=sys.path, libs=mapped(Path('/proc/self')))


def python_evidence(info, exe, internal, kernel_dir=None):
    """Only publish constrained, root-relative names. No sys.path or raw maps."""
    root, prefix = (ROOT, PY) if internal else (PREFIX, PREFIX)
    version = info['version']
    check(re.fullmatch(r'3\.\d+\.\d+', version), 'Python version')
    minor = 'python'+version.rsplit('.', 1)[0]
    actual = Path(info['exe'])
    check(actual == exe.resolve(strict=True) == prefix/'bin'/minor, 'unexpected interpreter')
    check(Path(info['base']) == prefix and Path(info['prefix']) == (ROOT/'venv' if internal else PREFIX),
          'Python prefixes')
    search = (PY/'lib', ROOT/'venv/lib', ROOT/'app') if internal else (PREFIX/'lib',)
    for entry in info['paths']:
        path = Path(entry)
        check(path.is_absolute() and path.resolve() == path, 'Python path alias')
        if kernel_dir is not None and path == kernel_dir:
            continue  # The single upstream-generated hermes_tools.py directory.
        check(any(path.is_relative_to(d) for d in search) and not path.is_relative_to(PREFIX/'lib/hermes-agent')
              and (internal or not path.is_relative_to(ROOT)), 'Python search path')

    libs = set(map(Path, info['libs']))
    lib = prefix/'lib'
    shared = SHARED if internal else lib
    allowed = (lib, SITE, SHARED) if internal else (lib,)
    system = (Path('/system'), Path('/apex'), PREFIX/'opt/aosp/lib64')
    for path in libs:
        check('..' not in path.parts and not path.name.endswith(' (deleted)'), 'stale mapping')
        if any(path.is_relative_to(d) for d in allowed):
            check(path.resolve(strict=True) == path and not path.is_relative_to(PREFIX/'lib/hermes-agent')
                  and (internal or not path.is_relative_to(ROOT)), 'foreign Python mapping')
        else:
            check(any(path.is_relative_to(d) for d in system), 'outside runtime')
    python = {p for p in libs if p.name.startswith('libpython')}
    if internal:
        check(version == '3.14.6' and python == {lib/'libpython3.so', lib/'libpython3.14.so'}, 'ABI3 binding')
    else:
        check(sum(p.name.startswith('lib'+minor+'.so') for p in python) == 1 and
              sum(p.name.startswith('libpython3.so') for p in python) <= 1 and
              all(p.parent == lib and re.fullmatch(r'lib(?:python3|'+re.escape(minor)+r')\.so(?:\.\d+)*', p.name)
                  for p in python), 'external libpython')
    selected = set(python)
    for stem, name in [('libssl', 'libssl.so.3'), ('libcrypto', 'libcrypto.so.3'), ('libsqlite', 'libsqlite3.so')]:
        matches = [p for p in libs if p.name.startswith(stem)]
        expected = stem+'3' if stem == 'libsqlite' else stem
        check(len(matches) == 1 and matches[0].parent == shared and
              (matches[0].name == name if internal else re.fullmatch(expected+r'\.so(?:\.\d+)*', matches[0].name)),
              'wrong '+stem)
        selected.add(matches[0])

    imports = ['array', 'ssl', 'sqlite3'] + (['anydoc'] if internal else [])
    stdlib = lib/minor
    expected = {'ssl': stdlib/'ssl.py', 'sqlite3': stdlib/'sqlite3/__init__.py'}
    if internal:
        expected['anydoc._anydoc'] = SITE/'anydoc/_anydoc.abi3.so'
    extensions = {'array', '_ssl', '_sqlite3'}
    check(info['imports'] == imports and info['modules'].keys() == expected.keys() | extensions, 'imports')
    modules = {}
    for name, origin in info['modules'].items():
        path = Path(origin)
        if name == 'array' and origin == 'built-in':
            check(not any(p.name.startswith('array.') for p in libs), 'array origin')
            modules[name] = origin
            continue
        if name in extensions:
            check(path.parent == stdlib/'lib-dynload' and
                  re.fullmatch(name+r'(?:\.cpython-[0-9A-Za-z_-]+)?\.so', path.name), 'extension origin')
            check({p for p in libs if p.name.startswith(name+'.')} == {path}, 'unmapped extension')
        else:
            check(path == expected[name], 'module origin')
        check(path.resolve(strict=True) == path, 'module alias')
        if path.suffix == '.so':
            check(path in libs, 'missing extension mapping')
            selected.add(path)
        modules[name] = str(path.relative_to(root))
    return dict(version=version, python=sorted(p.name for p in python), imports=imports,
                exe=str(actual.relative_to(root)), libraries=sorted(str(p.relative_to(root)) for p in selected),
                modules=modules)


def python_child(exe, internal, env=None):
    # Direct controls only. No -I or -E: inherited search-path leaks must be visible.
    code = f"import json, runpy; print(json.dumps(runpy.run_path({__file__!r})['sample']({internal})))"
    info = json.loads(run([exe, '-B', '-P', '-c', code], cwd=PREFIX/'bin', env=env))
    return python_evidence(info, exe, internal)


# Only these pinned files may supply the tool entrypoints and their launchers.
UPSTREAM = 'a6a705983d77be85fa50121eb5f7768f4f6c321d'
TREE = '0226d3eb1179b675d4cc54ea522c58d9244c3b04'
TOOL_SHA256 = {
    'tools/terminal_tool.py': '0d0472d2e4badc558ab082db8065de4622942073ca31c0845f18ff6edf5451b0',
    'tools/code_execution_tool.py': '4e4258b87dd3c3dff884ce25c7e6f6ec96aa8ff1261a0c82c02c41e81bd4e0e3',
    'terminal_backends/process_registry.py': 'f2eb4b794bf74b905bd90075ff4351df4cb60d5d9b2f0d0814f81306b30dc7d3',
    'terminal_backends/local.py': '16ace5583b1a91a7bfd96294b19574ff8ca7b7129571151326120b6faf4c7437',
    'tools/code_kernel.py': '7480e594e411a64f53f0020d51cce93057457f848e804d5b11cb5f3b6c9c44fe',
    'tools/code_execution_env.py': '69e3ae69f8df24810b5a490a17eb1206a8f3b470856f51ffed46c33739b8aa68',
    'tools/terminal_tool_background.py': '474f1f13106b9341b388f11794337d56c26ef50e278bdb4ad84e7671d8562e1c',
    'tools/terminal_tool_result.py': 'dfac42735c880492a617226646a966bfc7d363e7d7e9478878bcd3a45d980bf6',
}


def load_tools():
    app = ROOT/'app'
    pins = json.loads((ROOT/'pins.json').read_bytes())
    stamp = json.loads((app/'install-stamp.json').read_bytes())
    check(pins['upstream'] == stamp['commit'] == UPSTREAM and pins['tree'] == TREE, 'upstream pin')
    for name, digest in TOOL_SHA256.items():
        path = app/name
        check(path.resolve(strict=True) == path and hashlib.sha256(path.read_bytes()).hexdigest() == digest,
              'tool source mismatch')
    import importlib
    for name in TOOL_SHA256:
        module = importlib.import_module(name[:-3].replace('/', '.'))
        check(module.__file__ and Path(module.__file__).resolve(strict=True) == app/name, 'wrong tool origin')
    from tools import terminal_tool, code_execution_tool, code_kernel
    from terminal_backends.hosted_scope import hosted_scope
    from terminal_backends.process_registry import process_registry
    from hermes_constants import get_hermes_home, socket_safe_tmpdir
    check(terminal_tool._get_env_config()['env_type'] == 'local' and hosted_scope() is None and
          code_execution_tool._get_execution_mode() == 'project', 'requires local project mode')
    check(get_hermes_home() == Path(os.environ['HFT_HOME']) and
          socket_safe_tmpdir() == os.environ['TMPDIR'], 'unisolated upstream')
    return terminal_tool, process_registry, code_execution_tool, code_kernel


def publish(path, data):
    staging = path.with_suffix('.new')
    with staging.open('x', encoding='utf-8') as out:
        json.dump(data, out)
    staging.rename(path)


def respond(folder, internal):
    """Hold the measured interpreter alive for independent /proc verification."""
    folder = Path(folder)
    info = sample(internal)
    publish(folder/'ready', dict(info=info, pid=os.getpid(), ppid=os.getppid(),
                                 tty=[os.isatty(fd) for fd in (0, 1, 2)], runner=sys.argv[0]))
    deadline = time.monotonic()+15
    while not (folder/'challenge').exists():
        check(time.monotonic() < deadline and folder.is_dir(), 'challenge expired')
        time.sleep(.03)
    challenge = json.loads((folder/'challenge').read_bytes())
    check(challenge, 'probe cancelled')
    # Keep the response small enough for ProcessRegistry.wait's 2000-char tail.
    print(json.dumps([os.getpid(), challenge]), flush=True)


def identity(proc):
    # comm may itself contain spaces or ')'. Fields 4 and 22: ppid, start time.
    fields = (proc/'stat').read_text().rsplit(')', 1)[1].split()
    return int(fields[1]), int(fields[19])


def witness(folder, route, exe, internal, stopped, tracked=None):
    deadline = time.monotonic()+45
    ready = folder/'ready'
    while not ready.exists():
        check(not stopped.wait(.03) and time.monotonic() < deadline, 'no tool child')
        if tracked:
            check(not tracked.exited, 'background exited early')
    try:
        data = json.loads(ready.read_bytes())
        pid, info = data['pid'], data['info']
        check(type(pid) is int and pid > 0 and pid != os.getpid() and data['ppid'] == os.getpid(),
              'wrong child')
        if tracked:
            check(pid == tracked.pid, 'registry pid')
        proc = Path('/proc')/str(pid)
        parent, start = identity(proc)
        check(parent == os.getpid() and start > 0 and os.readlink(proc/'exe') == info['exe'] and
              mapped(proc) == info['libs'], 'child mappings')
        tty = data['tty']
        check(len(tty) == 3 and all(v is (route == 'pty') for v in tty), 'tty mismatch')
        kernel_dir = None
        if route == 'execute_code':
            runner = Path(data['runner'])
            kernel_dir = runner.parent
            check(runner.name == 'hermes_kernel_runner.py' and kernel_dir.name.startswith('hermes_kernel_')
                  and kernel_dir.parent == Path(tempfile.gettempdir()) and runner.resolve(strict=True) == runner,
                  'kernel runner')
        proof = python_evidence(info, exe, internal, kernel_dir)
        check(identity(proc) == (parent, start), 'child changed')
        # Unknown to the command, argv and environment; never print it to the operator.
        challenge = [secrets.randbits(16) for _ in range(8)]
        publish(folder/'challenge', challenge)
        return proc, start, [pid, challenge], dict(proof, isatty=tty[1])
    except BaseException:
        if not (folder/'challenge').exists():
            publish(folder/'challenge', [])
        raise


def zero(result):
    check(type(result.get('exit_code')) is int and result['exit_code'] == 0 and result.get('error') is None
          and not any(k in result for k in ('cwd_fallback', 'output_cut', 'pty_note', 'full_output_path')),
          'unsuccessful tool call')


def background_result(registry, launch, command, task, route, folder, exe, internal):
    zero(launch)
    sid = launch['session_id']
    check(re.fullmatch(r'proc_[0-9a-f]{12}', sid) and type(launch['pid']) is int and launch['pid'] > 0,
          'background launch')
    session = registry.get(sid)  # get() also accepts prefixes: require full equality.
    check(session and session.id == sid and session.owner_task_id == task and session.command == command
          and session.pid == launch['pid'] and not session.detached, 'background ownership')
    try:
        running = registry.poll(sid)
        check(not session.pty_fallback and (session._pty is not None) == (route == 'pty') and
              running['status'] == 'running' and running['session_id'] == sid and running['pid'] == session.pid,
              'background state')
        evidence = witness(folder, route, exe, internal, threading.Event(), session)
    finally:
        # An owned child aborts on an empty challenge or its own deadline. No PID signalling.
        if not (folder/'challenge').exists():
            publish(folder/'challenge', [])
        done = registry.wait(sid, timeout=25)
    check(done['status'] == done['completion_reason'] == 'exited' and done['termination_source'] == ''
          and done['command'] == command and session.exited, 'background not settled')
    return evidence, done, {'process_status': [running['status'], done['status']]}


def code_result(code_tool, kernels, code, task, internal):
    # Project mode probes $VIRTUAL_ENV/bin/{python,python3}. It can silently
    # fall back to sys.executable: the live interpreter check must still pass.
    check(kernels._resolve_owner(task) == task and 'VIRTUAL_ENV' not in os.environ, 'kernel owner')
    if not internal:
        os.environ['VIRTUAL_ENV'] = str(PREFIX)
    try:
        result = json.loads(code_tool.execute_code(code=code+'\nraise SystemExit(0)', task_id=task,
                                                   enabled_tools=[], reset=False))
    finally:
        if not internal:
            os.environ.pop('VIRTUAL_ENV', None)
        kernels.shutdown_kernels_for_owner(task)
    kernel = result['kernel']
    check(result['status'] == 'success' and type(result['tool_calls_made']) is int and
          result['tool_calls_made'] == 0 and result['stdout_truncated'] is False and
          kernel['mode'] == 'session' and kernel['ended'] is True and kernel['reused'] is False and
          kernel['state_reset'] is False and type(kernel['execution_count']) is int and
          kernel['execution_count'] == 1 and not kernel.get('state_lost'), 'kernel result')
    return result, {'cell_status': result['status'], 'kernel_ended': kernel['ended']}


def _challenge_reply(output):
    # The measured child's reply is one JSON line, but a PTY route echoes the
    # full command (which embeds the space-bearing payload path) ahead of it,
    # and login/snapshot wrappers can add their own lines. Parse the last
    # JSON-array line instead of the whole capture; the exact-equality check
    # in verify_reply still binds it to this child's challenge, so echoed or
    # foreign text can never substitute a different reply.
    try:
        return json.loads(output)
    except ValueError:
        pass
    for line in reversed(str(output).splitlines()):
        line = line.strip()
        if not line.startswith('['):
            continue
        try:
            return json.loads(line)
        except ValueError:
            continue
    raise RuntimeError('challenge mismatch')


def verify_reply(evidence, result, extra):
    proc, start, expected, proof = evidence
    zero(result)
    response = _challenge_reply(result['output'])
    check('session_id' not in result and response == expected and type(response[0]) is int and
          all(type(n) is int for n in response[1]), 'challenge mismatch')
    try:
        check(identity(proc)[1] != start, 'child still present')
    except FileNotFoundError:
        pass
    return dict(proof, **extra, challenge_verified=True, child_verified=True,
                status='verified', exit_code=result['exit_code'])


def tool_child(tools, route, exe, internal):
    terminal, registry, code_tool, kernels = tools
    task = 'hft-'+secrets.token_hex(12)
    with tempfile.TemporaryDirectory(prefix='sample ') as tmp:
        folder = Path(tmp)
        # No interpreter spawned inside a code cell; measure the actual session kernel.
        code = f"import runpy; runpy.run_path({__file__!r})['respond']({tmp!r}, {internal})"
        command = 'exec '+shlex.join([str(exe), '-B', '-P', '-c', code])
        background = route in ('background', 'pty')

        def invoke():
            return json.loads(terminal.terminal_tool(command=command, task_id=task, timeout=45,
                              background=background, pty=route == 'pty', workdir=str(Path.cwd())))

        if background:
            return verify_reply(*background_result(registry, invoke(), command, task, route, folder, exe, internal))
        stopped = threading.Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(witness, folder, route, exe, internal, stopped)
            try:
                if route == 'execute_code':
                    result, extra = code_result(code_tool, kernels, code, task, internal)
                else:
                    check(route == 'foreground', 'invalid route')
                    result, extra = invoke(), {}
                    check('status' not in result and result['error'] is None, 'not foreground')
            finally:
                stopped.set()
            return verify_reply(pending.result(), result, extra)


def tool_paths(external, controls):
    tools = load_tools()
    paths: dict = {'upstream': UPSTREAM, 'complete': external is not None}
    for route in ('foreground', 'background', 'pty', 'execute_code'):
        results = paths[route] = {}
        for role, exe in [('internal', Path(sys.executable)), ('external_python', external)]:
            if exe is None:
                results[role] = {'status': 'not-installed'}
                continue
            proof = tool_child(tools, route, exe, role == 'internal')
            check(all(proof[key] == value for key, value in controls[role].items()), 'differs from control')
            results[role] = proof
    return paths


def external_interpreter():
    selected = None
    for path in (PREFIX/'bin/python3', PREFIX/'bin/python'):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        actual = path.resolve(strict=True)
        check(actual.parent == PREFIX/'bin' and re.fullmatch(r'python3(?:\.\d+)?', actual.name) and
              actual.is_file() and os.access(actual, os.X_OK) and not actual.is_relative_to(ROOT),
              'unsafe external interpreter')
        if selected is None:
            selected = path
        else:
            check(actual == selected.resolve(strict=True), 'ambiguous external interpreters')
    return selected


def offline_only(event, args):
    # Defence in depth in this dedicated CLI, NOT a substitute for --network none
    # or the device acceptance harness's independent offline guard.
    if (event == 'socket.__new__' and args[1] != getattr(socket, 'AF_UNIX', None)) or event.startswith('socket.get'):
        raise PermissionError('offline')


def isolate(folder):
    home = folder/'user'
    profile = home/'.hermes-ft'
    workspace = folder/'empty workspace'
    profile.mkdir(parents=True)
    workspace.mkdir()
    check(len(os.fsencode(folder)) <= 50, 'socket directory too long')
    # No inherited profile, .env, approval switches, prompts or model credentials.
    keep = ('PATH', 'PREFIX', 'HERMES_NODE', 'HERMES_PYTHON', 'HERMES_SITE', 'HERMES_INSTALL_ROOT',
            'HERMES_RUNTIME_DIR', 'HERMES_PYTHON_SRC_ROOT', 'HERMES_WEBAPP_DIST')
    values = {name: os.environ[name] for name in keep}
    os.environ.clear()
    os.environ.update(values, HOME=str(home), HERMES_REAL_HOME=str(home), HERMES_HOME=str(profile),
                      HFT_HOME=str(profile), HERMES_INSTALL_STATE_DIR=str(profile/'install-state'),
                      TMPDIR=str(folder), TMP=str(folder), TEMP=str(folder), XDG_RUNTIME_DIR=str(folder),
                      TERMINAL_TEMP_DIR=str(folder), TERMINAL_ENV='local', TERMINAL_HOME_MODE='real',
                      TERMINAL_CWD=str(workspace), SHELL=str(PREFIX/'bin/bash'), TERM='dumb', LANG='C.UTF-8',
                      ANDROID_ROOT='/system', ANDROID_DATA='/data', PYTHONNOUSERSITE='1',
                      PYTHONDONTWRITEBYTECODE='1', CRYPTOGRAPHY_OPENSSL_NO_LEGACY='1')
    tempfile.tempdir = str(folder)
    os.chdir(workspace)


# Platform/NDK stub libraries that pinned Termux ffmpeg objects DT_NEEDED
# (libavcodec/libavutil need libandroid.so; libavcodec also libmediandk.so).
# Relocation treats them as system libraries and the payload ships neither;
# real Android resolves them from /system/lib64, but the Docker builder
# image only carries them under the Termux prefix lib dir. The probe stages
# exactly those two files, when present, in a private dir used solely as
# ffmpeg's LD_LIBRARY_PATH, so no payload library can be shadowed.
PLATFORM_STUBS = ('libandroid.so', 'libmediandk.so')
# The builder copies of the two stubs above DT_NEEDED this private Termux
# helper and carry an absolute RUNPATH of PREFIX/lib, so Bionic resolves it
# to exactly PREFIX/lib/libtermux-platform-ns.so whenever ffmpeg loads a
# staged stub. It is a builder-image dependency of the stubs alone: no
# payload object needs it, it is never staged or published.
PLATFORM_STUB_DEPS = ('libtermux-platform-ns.so',)


def platform_stub_dir(stack):
    """Stage present platform stubs privately; absent ones stay absent.

    Returns a directory containing symlinks to PREFIX/lib/<stub> for each
    stub that exists there, or None when neither exists (real Android then
    resolves both from its platform default paths). The caller owns cleanup
    through the ExitStack.
    """
    staged = [name for name in PLATFORM_STUBS if (PREFIX/'lib'/name).is_file()]
    if not staged:
        return None
    try:
        folder = Path(tempfile.mkdtemp(prefix='hft-stubs-', dir=str(PREFIX/'tmp')))
    except OSError:
        folder = Path(tempfile.mkdtemp(prefix='hft-stubs-'))
    stack.callback(shutil.rmtree, folder, ignore_errors=True)
    for name in staged:
        (folder/name).symlink_to(PREFIX/'lib'/name)
    return folder


def _is_platform_stub(path, stubs):
    # Exact staged copies (exact SONAMEs directly under the private staging
    # dir) or, when the kernel reports the symlink target, the same two
    # SONAMEs directly under PREFIX/lib. The stubs' own builder dependency
    # is accepted only at its exact PREFIX/lib path, and only when a stub
    # was actually staged (the shape arises solely from loading one).
    # Nothing broader is system-like: other PREFIX/lib libraries, nested
    # lookalikes, other temp dirs and unbound staged shapes stay foreign.
    if path.name in PLATFORM_STUB_DEPS:
        return stubs is not None and path.parent == PREFIX/'lib'
    return path.name in PLATFORM_STUBS and (
        (stubs is not None and path.parent == stubs) or path.parent == PREFIX/'lib')


def reject_foreign(paths, allowed, stubs=None):
    system = (Path('/system'), Path('/apex'), PREFIX/'opt/aosp/lib64')
    for path in paths:
        check('..' not in path.parts and not path.name.endswith(' (deleted)'), 'stale mapping')
        if _is_platform_stub(path, stubs):
            continue  # Staged platform stub (see PLATFORM_STUBS); never published.
        if path.is_relative_to(ROOT):
            check(any(path.is_relative_to(d) for d in allowed), 'cross-tool mapping')
        else:
            check(any(path.is_relative_to(d) for d in system), 'foreign library')


def _stdin_fds(proc):
    """fds of this process that alias fd 0 (same open file description).

    /proc/<pid>/fd symlinks compare by target identity (pipe:[ino],
    socket:[ino], or the path for regular files), which is exactly
    dup()/dup2() aliasing.  ffmpeg's pipe input is dup'ed off fd 0
    before our first sample and the steady read waits on the dup, never
    on fd 0 itself.  Alias identity, not the fd number, is what makes a
    read a stdin read: a blocking read on any descriptor naming the very
    object fd 0 names counts; a read on an unrelated descriptor does
    not, wherever it lives.
    """
    try:
        target = os.readlink(proc/'fd'/'0')
    except OSError:
        return frozenset()
    fds = set()
    try:
        entries = (proc/'fd').iterdir()
    except OSError:
        return frozenset()
    for entry in entries:
        try:
            if os.readlink(entry) == target:
                fds.add(int(entry.name))
        except (OSError, ValueError):
            continue
    return frozenset(fds)


def _fdinfo_watches_stdin(dirpath, fds):
    """True when an fdinfo file under dirpath epoll-watches an aliased fd."""
    fdinfo = dirpath/'fdinfo'
    try:
        names = [p.name for p in fdinfo.iterdir()]
    except OSError:
        return False
    for name in names:
        try:
            if int(name) in fds:
                continue
        except ValueError:
            continue
        try:
            info = (fdinfo/name).read_text()
        except OSError:
            continue
        for line in info.splitlines():
            match = re.match(r'\s*tfd:\s*([0-9]+)\b', line)
            if match and int(match.group(1)) in fds:
                return True
    return False


def _thread_waiting(dirpath, stdin_fds):
    # State S alone also covers startup futex and timer waits. Require the
    # blocked syscall to read a descriptor aliasing fd 0, or to wait in an
    # epoll set watching one (see _stdin_fds).
    if not stdin_fds:
        return False
    fields = (dirpath/'stat').read_text().rsplit(')', 1)[1].split()
    if not fields or fields[0] != 'S':
        return False
    try:
        call = (dirpath/'syscall').read_text().split()
        number, fd = int(call[0]), int(call[1], 0)
    except (OSError, ValueError, IndexError):
        return False
    if number in (0, 19, 63, 65) and fd in stdin_fds:  # x86_64/aarch64 read, readv
        return True
    if number in (22, 232, 281, 441) and fd > 0:  # epoll wait variants
        return _fdinfo_watches_stdin(dirpath, stdin_fds)
    return False


def waiting_for_input(proc):
    # The stdin reader is not always the process leader: ffmpeg reads pipe:0
    # on a worker thread while its main thread waits elsewhere, and Node's
    # libuv loop is likewise a separate thread. Inspect the whole thread
    # group; the leader stays one of the threads under /task.
    stdin_fds = _stdin_fds(proc)
    if _thread_waiting(proc, stdin_fds):
        return True
    try:
        tasks = sorted((proc/'task').iterdir())
    except OSError:
        return False
    return any(_thread_waiting(t, stdin_fds) for t in tasks)


_FAILURE_LABELS = frozenset({
    'array', 'ssl', 'sqlite3', 'anydoc', 'Python version', 'unexpected interpreter',
    'Python prefixes', 'Python path alias', 'Python search path', 'stale mapping',
    'foreign Python mapping', 'outside runtime', 'ABI3 binding', 'external libpython',
    'imports', 'array origin', 'extension origin', 'unmapped extension', 'module origin',
    'module alias', 'missing extension mapping', 'upstream pin', 'tool source mismatch',
    'wrong tool origin', 'requires local project mode', 'unisolated upstream',
    'challenge expired', 'challenge cancelled', 'probe cancelled', 'no tool child',
    'background exited early', 'wrong child', 'registry pid', 'child mappings',
    'tty mismatch', 'kernel runner', 'child changed', 'unsuccessful tool call',
    'background launch', 'background ownership', 'background state',
    'background not settled', 'kernel owner', 'kernel result', 'challenge mismatch',
    'child still present', 'differs from control', 'unsafe external interpreter',
    'ambiguous external interpreters', 'socket directory too long', 'cross-tool mapping',
    'foreign library', 'early child exit', 'child executable or mappings not confirmed',
    'PM Python', 'inherited search paths', 'Node override', 'unexpected PATH selection',
    'host Python differs under launcher', 'external shell mapping', 'FFmpeg frame',
    'Node execution', 'external sh', 'rg', 'uv', 'ffprobe', 'gateway module',
    'requires clean launcher', 'unsafe temporary root', 'invalid route', 'not foreground',
})


def failure_label(error):
    """The audited check NAME for a failure, never a value or path.

    check() messages are fixed literals in this file; a few are composed with
    a tool name ('wrong '+stem, 'unexpected PATH selection: '+name,
    Path(args[0]).name+' failed') or embed an executable name (observe()).
    Only these audited forms publish, by their fixed prefix or tool name.
    Anything else reports just the exception type.
    """
    label = str(error)
    early = re.fullmatch(r'early child exit: ([A-Za-z0-9_.-]+) code=(-?[0-9]+)( missing-library)?', label)
    if early:
        # Tool basename and the child's own exit code only; never stderr
        # text, library paths or any other value from the child.
        return 'early child exit: '+early.group(1)+' code='+early.group(2)+(early.group(3) or '')
    if label in _FAILURE_LABELS:
        return label
    if label.startswith('unexpected PATH selection: '):
        return 'unexpected PATH selection'
    if label.startswith('wrong ') and label[6:] in ('libssl', 'libcrypto', 'libsqlite'):
        return label
    if label.endswith(' failed') and re.fullmatch(r'[A-Za-z0-9_.-]+ failed', label):
        return label
    if label.startswith('child executable or mappings not confirmed'):
        return 'child executable or mappings not confirmed'
    return type(error).__name__


def _early_exit(child, exe, stderr_file):
    """Classify a dead child by exit code alone; stderr text stays private.

    A bounded tail is inspected in-process only for the fixed token
    'missing-library' (a loader 'not found' diagnostic naming a shared
    object). No stderr bytes, paths or library names ever reach the label.
    """
    code = child.poll()
    detail = f'early child exit: {exe.name} code={code}'
    if stderr_file is not None:
        try:
            stderr_file.seek(0, os.SEEK_END)
            size = stderr_file.tell()
            stderr_file.seek(max(0, size-4096))
            tail = stderr_file.read()
        except (OSError, ValueError):
            tail = b''
        if b'.so' in tail and b'not found' in tail:
            detail += ' missing-library'
    return RuntimeError(detail)


def observe(child, exe, allowed, required, stderr_file=None, stubs=None):
    proc = Path('/proc')/str(child.pid)
    deadline = time.monotonic()+20
    previous = None
    stable = 0
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise _early_exit(child, exe, stderr_file)
        libs = {Path(parts[5]) for line in (proc/'maps').read_text().splitlines()
                if len(parts := line.split(None, 5)) == 6 and parts[5].startswith('/') and shared_library(parts[5])}
        if (proc/'exe').resolve() == exe.resolve() and libs and waiting_for_input(proc) and all(any(
                p.name.startswith(name) and p.is_relative_to(directory) for p in libs) for name, directory in required):
            stable = stable + 1 if libs == previous else 0
            previous = libs
            # Only publish a repeated snapshot after the child is waiting for
            # the functional challenge. A runnable/descheduled child may still
            # be loading late dependencies; the 20-second deadline remains the
            # bounded contract, rather than an elapsed-time readiness guess.
            if stable >= 1:
                reject_foreign(libs, allowed, stubs)
                return sorted(str(p.relative_to(ROOT)) for p in libs if p.is_relative_to(ROOT))
        else:
            previous = None
            stable = 0
        time.sleep(0.05)
    raise RuntimeError('child executable or mappings not confirmed: '+exe.name)


def stop(child):
    if child.poll() is None:
        child.kill()
    child.wait(timeout=5)


def platform_stub_env(stubs):
    """Env for a libav* child: inherited env + bound stub dir only.

    None when no stub was staged (real Android resolves from /system),
    preserving the old clean-env behaviour for ffprobe exactly as for
    ffmpeg. Never appends: an inherited LD_LIBRARY_PATH (hermes-ft
    unsets it, but children() asserts that) must not shadow or leak.
    The staging dir exists only inside the caller's ExitStack, so the
    ffprobe invocation below must stay inside that stack.
    """
    if stubs is None:
        return None
    return {**os.environ, 'LD_LIBRARY_PATH': str(stubs)}


def children():
    from pm import environments as pm
    from pm import install
    pm.activate_dependencies(ROOT/'app')
    install.activate(allow_incomplete=True)
    check(pm.project_python(ROOT/'app') == Path(sys.executable) == ROOT/'venv/bin/python', 'PM Python')
    check(not any(os.environ.get(k) for k in ('LD_LIBRARY_PATH','PYTHONPATH','VIRTUAL_ENV','PYTHONHOME')), 'inherited search paths')
    node = ROOT/'bin/node'
    check(os.environ['HERMES_NODE'] == str(node), 'Node override')
    for name, path in {'node':node, 'python':ROOT/'venv/bin/python', 'ffmpeg':FF/'bin/ffmpeg',
                       'uv':ROOT/'tools/uv'/PREFIX.relative_to('/')/'bin/uv', 'rg':ROOT/'tools/ripgrep/rg'}.items():
        check(shutil.which(name) == str(path), 'unexpected PATH selection: '+name)
    report, controls = {}, {}
    external = external_interpreter()
    with ExitStack() as stack:
        errors = {}
        def start(args, env=None):
            # Bounded private stderr capture (anonymous temp file): a loader
            # failure stays diagnosable by exit code without ever publishing
            # child text, and a chatty child cannot deadlock on a pipe.
            err = stack.enter_context(tempfile.TemporaryFile(prefix='hft-child-err-'))
            proc = stack.enter_context(subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                        stderr=err, env=env))
            errors[proc] = err
            stack.callback(stop, proc)
            return proc

        # ffmpeg's pinned objects DT_NEEDED libandroid.so/libmediandk.so,
        # which relocation leaves to platform default paths. Real Android
        # provides both under /system/lib64; the Docker builder image only
        # carries them under PREFIX/lib. Stage exactly those files (when
        # present) for ffmpeg alone -- shell and Node keep the clean env.
        # ffprobe shares libavcodec/libavutil (pinned deb: libavcodec needs
        # both stubs, libavutil libandroid.so), so the tail ffprobe below
        # gets the same video_env; rg/uv keep the clean inherited env.
        stubs = platform_stub_dir(stack)
        video_env = platform_stub_env(stubs)
        shell = start([PREFIX/'bin/sh', '-c', 'read -r x && printf "%s" "$x"'])
        js = start([node, '-e', "process.stdin.once('data', b=>process.stdout.write(JSON.stringify([process.platform,process.arch,process.version,b.toString()])))"])
        video = start(['ffmpeg', '-v', 'error', '-f', 'rawvideo', '-pixel_format', 'rgb24',
                       '-video_size', '2x2', '-i', 'pipe:0', '-frames:v', '1', '-threads', '1',
                       '-c:v', 'rawvideo', '-f', 'rawvideo', 'pipe:1'], env=video_env)
        report['ffmpeg'] = observe(video, FF/'bin/ffmpeg', (FF/'lib', SHARED),
                                   [('libavcodec.so.', FF/'lib'), ('libavformat.so.', FF/'lib'), ('libz.so', SHARED)],
                                   stderr_file=errors[video], stubs=stubs)
        report['node'] = observe(js, NODE/PREFIX.relative_to('/')/'bin/node', (NODE,),
                                 [('libcrypto.so.4', NODE), ('libssl.so.4', NODE)],
                                 stderr_file=errors[js])
        controls['internal'] = python_child(Path(sys.executable), True)
        if external is not None:
            clean = {k:os.environ[k] for k in ('PREFIX','HOME','TMPDIR')}
            clean['PATH'] = str(PREFIX/'bin')+':/system/bin'
            direct = python_child(external, False, clean)
            check(direct == python_child(external, False), 'host Python differs under launcher')
            controls['external_python'] = direct
        else:
            report['external_python'] = {'status':'not-installed'}
        for role, data in controls.items():
            report[role] = {k:data[k] for k in ('version', 'python', 'imports')}
        if external is not None:
            report['external_python']['status'] = 'verified'
        # The shell is an external Termux program, not a bundled tool. It may
        # use its own PREFIX/lib but must have no payload objects at all.
        proc = Path('/proc')/str(shell.pid)
        check((proc/'exe').resolve() == (PREFIX/'bin/sh').resolve() and str(ROOT)+'/' not in
              (proc/'maps').read_text(), 'external shell mapping')
        frame = bytes(range(12))
        check(video.communicate(frame, timeout=15)[0] == frame and video.returncode == 0, 'FFmpeg frame')
        data = json.loads(js.communicate(b'proof', timeout=15)[0])
        check(js.returncode == 0 and data[:2] == ['android','arm64'] and data[3] == 'proof', 'Node execution')
        report['node_version'] = data[2]
        check(shell.communicate(b'proof\n', timeout=10)[0] == b'proof' and shell.returncode == 0, 'external sh')
        report['external_shell'] = 'verified'
        # ffprobe needs the same staged platform stubs as ffmpeg (shared
        # libavcodec/libavutil DT_NEEDED); it must run here, inside the
        # ExitStack that owns the staging dir. rg/uv need no stubs and
        # keep the clean inherited env.
        check(run(['ffprobe','-version'], env=video_env).startswith(b'ffprobe version'), 'ffprobe')
    check(run(['rg', '--no-config', '-Fx', 'Coexist', '-'], input=b'no\nCoexist\n') == b'Coexist\n', 'rg')
    check(run(['uv','--version']).startswith(b'uv 0.12.23'), 'uv')
    # Exercise the detached gateway's module form without starting a service.
    check(run([sys.executable, '-m', 'hermes_cli.main', '--profile', 'default', 'gateway', '--help'],
              cwd=ROOT/'app'), 'gateway module')
    report['tool_paths'] = tool_paths(external, controls)
    return dict(report, gateway='module-help', tools=['rg','uv','ffprobe'])


def main():
    if sys.platform != 'android' or platform.machine() != 'aarch64':
        raise SystemExit('requires ARM64 Bionic')
    # Never forward raw tool output, paths from errors, or diagnostics from an
    # upstream import/exit handler. The only public output is a checked report.
    with os.fdopen(os.dup(1), 'w') as out, os.fdopen(os.dup(2), 'w') as err, open(os.devnull, 'w') as sink:
        os.dup2(sink.fileno(), 1)
        os.dup2(sink.fileno(), 2)
        try:
            sys.addaudithook(offline_only)
            check(sys.flags.isolated and Path(sys.executable) == ROOT/'venv/bin/python'
                  and not (PREFIX/'lib/hermes-agent').exists(), 'requires clean launcher')
            check(not any(os.environ.get(k) for k in ('LD_LIBRARY_PATH', 'PYTHONPATH', 'VIRTUAL_ENV', 'PYTHONHOME')),
                  'inherited search paths')
            tmp = PREFIX/'tmp'
            check(tmp.resolve(strict=True) == tmp and not tmp.is_relative_to(ROOT), 'unsafe temporary root')
            with tempfile.TemporaryDirectory(prefix='hft-', dir=tmp) as name:
                try:
                    isolate(Path(name))
                    report = children()
                finally:
                    os.chdir(PREFIX/'bin')
            print(json.dumps(report, sort_keys=True), file=out)
        except BaseException as error:
            # Only the audited check name (or the exception type) may leave:
            # never exception values, paths or upstream diagnostics.
            print('children verification failed: '+failure_label(error), file=err)
            raise SystemExit(1) from None


if __name__ == '__main__':
    main()
