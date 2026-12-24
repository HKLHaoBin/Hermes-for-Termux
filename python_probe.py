"""Offline co-existence probe, run via hermes-ft --verify-children on ARM64 Android."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
PREFIX = Path('/data/data/com.termux/files/usr')
PY = ROOT/'tools/python'/PREFIX.relative_to('/')
FF = ROOT/'tools/ffmpeg'/PREFIX.relative_to('/')
SHARED = ROOT/'runtime-libs/lib'
NODE = ROOT/'tools/node'
SITE = ROOT/'venv/lib/python3.14/site-packages'


def check(value, message):
    if not value:
        raise RuntimeError(message)


def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, timeout=45, **kwargs)
    check(result.returncode == 0, Path(args[0]).name+' failed')
    return result.stdout


# Same program for clean host, inherited host and venv. Deliberately no -I or
# -E on the host: a test that ignores inherited PYTHONPATH cannot detect leaks.
PY_CHECK = r'''
import array, json, os, sqlite3, ssl, sys, _ssl, _sqlite3
from pathlib import Path
assert array.array('B', [7])[0] == 7
assert ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).check_hostname
assert sqlite3.connect(':memory:').execute('select 42').fetchone() == (42,)
if sys.argv[1] == 'internal':
    import anydoc
    assert 'Coexist' in anydoc.to_markdown_bytes(b'key,value\na,Coexist\n', format='csv')
libs = sorted({p[5] for line in Path('/proc/self/maps').read_text().splitlines()
               if len(p:=line.split(None,5))==6 and p[5].startswith('/') and '.so' in p[5]})
print(json.dumps(dict(exe=os.path.realpath('/proc/self/exe'),prefix=sys.prefix,base=sys.base_prefix,
    origins=[m.__file__ for m in (_ssl,_sqlite3,ssl,sqlite3)],version=sys.version.split()[0],
    paths=sys.path,libs=libs)))
'''


def python_child(exe, internal, env=None):
    info = json.loads(run([exe, '-B', '-P', '-c', PY_CHECK, 'internal' if internal else 'host'],
                          cwd=PREFIX/'bin', env=env))
    check(Path(info['exe']) == exe.resolve(), 'unexpected interpreter')
    libs = set(map(Path, info['libs']))
    python = {p for p in libs if p.name.startswith('libpython')}
    locations = [Path(p).resolve() for p in [*info['paths'], *info['origins'], info['base'], info['prefix']]]
    if internal:
        check(info['version'] == '3.14.6' and Path(info['prefix']) == ROOT/'venv' and
              Path(info['base']) == PY and all(p.is_relative_to(ROOT) for p in locations), 'venv')
        check(python == {PY/'lib/libpython3.so', PY/'lib/libpython3.14.so'} and
              SITE/'anydoc/_anydoc.abi3.so' in libs, 'ABI3 binding')
        for name in ('libssl.so.3', 'libcrypto.so.3', 'libsqlite3.so'):
            check({p for p in libs if p.name == name} == {SHARED/name}, name)
        reject_foreign(libs, (PY/'lib', SITE, SHARED))
    else:
        check(python and all(p.parent == PREFIX/'lib' for p in python), 'external libpython')
        check(all(p.is_relative_to(PREFIX) and not p.is_relative_to(ROOT) for p in locations), 'external Python paths')
        check(not any(p.is_relative_to(ROOT) or p.is_relative_to(PREFIX/'lib/hermes-agent') for p in libs), 'host mixed libraries')
    return {'version':info['version'], 'python':sorted(p.name for p in python),
            'imports':['array', 'ssl', 'sqlite3'] + (['anydoc'] if internal else [])}


def reject_foreign(paths, allowed):
    for path in paths:
        if path.is_relative_to(ROOT):
            check(any(path.is_relative_to(d) for d in allowed), 'cross-tool mapping')
        else:
            check(not path.is_relative_to(PREFIX/'lib') and not path.is_relative_to('/work'), 'foreign library')


def observe(child, exe, allowed, required):
    proc = Path('/proc')/str(child.pid)
    deadline = time.monotonic()+20
    while time.monotonic() < deadline:
        check(child.poll() is None, 'early child exit')
        libs = {Path(parts[5]) for line in (proc/'maps').read_text().splitlines()
                if len(parts := line.split(None, 5)) == 6 and parts[5].startswith('/') and '.so' in parts[5]}
        if (proc/'exe').resolve() == exe.resolve() and libs and all(any(
                p.name.startswith(name) and p.is_relative_to(directory) for p in libs) for name, directory in required):
            reject_foreign(libs, allowed)
            return sorted(str(p.relative_to(ROOT)) for p in libs if p.is_relative_to(ROOT))
        time.sleep(0.05)
    raise RuntimeError('child executable or mappings not confirmed: '+exe.name)


def stop(child):
    if child.poll() is None:
        child.kill()
    child.wait(timeout=5)


def main():
    check(sys.platform == 'android' and platform.machine() == 'aarch64', 'requires ARM64 Bionic')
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
    report = {}
    with ExitStack() as stack:
        def start(args):
            proc = stack.enter_context(subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                        stderr=subprocess.DEVNULL))
            stack.callback(stop, proc)
            return proc

        shell = start([PREFIX/'bin/sh', '-c', 'read -r x && printf "%s" "$x"'])
        js = start([node, '-e', "process.stdin.once('data', b=>process.stdout.write(JSON.stringify([process.platform,process.arch,process.version,b.toString()])))"])
        video = start(['ffmpeg', '-v', 'error', '-f', 'rawvideo', '-pixel_format', 'rgb24',
                       '-video_size', '2x2', '-i', 'pipe:0', '-frames:v', '1', '-threads', '1',
                       '-c:v', 'rawvideo', '-f', 'rawvideo', 'pipe:1'])
        report['ffmpeg'] = observe(video, FF/'bin/ffmpeg', (FF/'lib', SHARED),
                                   [('libavcodec.so.', FF/'lib'), ('libavformat.so.', FF/'lib'), ('libz.so', SHARED)])
        report['node'] = observe(js, NODE/PREFIX.relative_to('/')/'bin/node', (NODE,),
                                 [('libcrypto.so.4', NODE), ('libssl.so.4', NODE)])
        report['internal'] = python_child(Path(sys.executable), True)
        for exe in (PREFIX/'bin/python3', PREFIX/'bin/python'):
            if exe.exists():
                clean = {k:os.environ[k] for k in ('PREFIX','HOME','TMPDIR') if k in os.environ}
                clean['PATH'] = str(PREFIX/'bin')+':/system/bin'
                direct = python_child(exe, False, clean)
                check(direct == python_child(exe, False), 'host Python differs under launcher')
                report['external_python'] = dict(direct, status='verified')
                break
        else:
            report['external_python'] = {'status':'not-installed'}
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
    check(run(['rg', '--no-config', '-Fx', 'Coexist', '-'], input=b'no\nCoexist\n') == b'Coexist\n', 'rg')
    check(run(['uv','--version']).startswith(b'uv 0.12.23'), 'uv')
    check(run(['ffprobe','-version']).startswith(b'ffprobe version'), 'ffprobe')
    # Exercise the detached gateway's module form without starting a service.
    check(run([sys.executable, '-m', 'hermes_cli.main', '--profile', 'default', 'gateway', '--help'],
              cwd=ROOT/'app'), 'gateway module')
    print(json.dumps(dict(report, gateway='module-help', tools=['rg','uv','ffprobe']), sort_keys=True))


if __name__ == '__main__':
    main()
