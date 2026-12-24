"""Offline relocation of an unsealed Termux staging tree. Never run a target ELF."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
PREFIX = 'data/data/com.termux/files/usr'
PY = Path('tools/python') / PREFIX
FF = Path('tools/ffmpeg') / PREFIX
UV = Path('tools/uv') / PREFIX
SITE = Path('venv/lib/python3.14/site-packages')
SHARED = Path('runtime-libs/lib')
EXE = PY/'bin/python3.14'
RG = Path('tools/ripgrep/rg')
SYSTEM = {'libc.so', 'libdl.so', 'libm.so', 'liblog.so', 'libandroid.so', 'libmediandk.so'}


def require(ok, what):
    if not ok:
        raise ValueError(str(what))


def digest(path):
    with path.open('rb') as fp:
        return hashlib.file_digest(fp, 'sha256').hexdigest()


def regular(root, name):
    path = root/name
    require(path.is_file() and path.resolve(strict=True) == path, name)
    return path


def dynamic(path, *, static=False):
    # Use the actual program header table, not just readelf's first LOAD.
    with path.open('rb') as fp:
        size = os.fstat(fp.fileno()).st_size
        ident, kind, machine, version, _, off, _, _, ehsize, stride, count, *_ = struct.unpack(
            '<16sHHI3QI6H', fp.read(64))
        require(ident[:7] == b'\x7fELF\x02\x01\x01' and version == 1 and machine == 183
                and kind == (2 if static else 3), 'not an AArch64 ELF: '+path.name)
        require(ehsize == 64 and off >= 64 and stride == 56 and 0 < count <= 512
                and off + count * stride <= size, 'program headers: '+path.name)
        fp.seek(off)
        alignments = []
        for segment, _, offset, address, _, filesz, memsz, align in struct.iter_unpack(
                '<II6Q', fp.read(stride * count)):
            require(offset + filesz <= size, 'truncated segment: '+path.name)
            if segment == 1:  # PT_LOAD
                require(filesz <= memsz and align >= 4096 and not (align & (align-1))
                        and (address - offset) % align == 0, 'invalid PT_LOAD: '+path.name)
                alignments.append(align)
        require(alignments, 'missing PT_LOAD: '+path.name)
    text = subprocess.check_output(['readelf', '-Wld', path], text=True, env=dict(os.environ, LC_ALL='C'))
    require(re.search(r'^\s*LOAD\s', text, re.M), 'missing LOAD: '+path.name)
    if static:
        require(not re.search(r'^\s*(?:DYNAMIC|INTERP)\s|\(NEEDED\)', text, re.M), 'rg is not static')
        return
    require(re.search(r'^\s*DYNAMIC\s', text, re.M), 'missing DYNAMIC: '+path.name)
    if re.search(r'^\s*INTERP\s', text, re.M):
        require('[Requesting program interpreter: /system/bin/linker64]' in text, 'wrong interpreter')
    tags = {}
    for tag in ('NEEDED', 'SONAME', 'RPATH', 'RUNPATH'):
        values = re.findall(r'\('+tag+r'\).*?\[([^\]\n]*)\]', text)
        require(len(values) == text.count('('+tag+')'), 'invalid '+tag)
        tags[tag] = values
    return tags, alignments


def libraries(root, directory):
    base = root/directory
    require(base.is_dir() and base.resolve() == base, directory)
    for parent, dirs, files in base.walk(on_error=raise_error):
        for name in sorted(files):
            path = parent/name
            if path.is_symlink():
                require(not path.readlink().is_absolute() and path.resolve(strict=True).is_relative_to(base),
                        'unsafe library link: '+name)
                continue
            if re.search(r'\.so(?:\.\d+)*$', name):
                yield path.relative_to(root)


def raise_error(error):
    raise error


def consumers(root):
    # DT_RUNPATH is not transitive. In particular libpython3.so is needed
    # directly by AnyDoc, not necessarily by the Python executable.
    for directory, executables, providers in (
        (PY/'lib', [EXE], (PY/'lib', SHARED)),
        (SITE, [], (PY/'lib', SHARED)),
        (FF/'lib', [FF/'bin/ffmpeg', FF/'bin/ffprobe'], (FF/'lib', SHARED)),
        (SHARED, [], (SHARED,)),
    ):
        for item in sorted([*executables, *libraries(root, directory)]):
            yield item, providers
    for item in ('uv', 'uvx'):
        yield UV/'bin'/item, ()


SITE_HOOK = '''# Loaded only by the payload venv, including sys.executable -m gateway children.
import os
from pathlib import Path
import sys


def _bind():
    root = Path(__file__).resolve().parents[4]
    app = root/'app'
    home = Path(os.environ.get('HFT_HOME') or Path.home()/'.hermes-ft')
    protected = (root, Path.home()/'.hermes', Path('/data/data/com.termux/files/usr/lib/hermes-agent'))
    if (Path(sys.prefix) != root/'venv' or not home.is_absolute() or
            any(home.resolve().is_relative_to(p.resolve()) for p in protected)
            or root.is_relative_to(home.resolve())):
        raise SystemExit('unsafe Hermes home or Python prefix')
    os.environ.update(HERMES_INSTALL_STATE_DIR=str(home/'install-state'),
                      HERMES_INSTALL_ROOT=str(app), HERMES_RUNTIME_DIR=str(root/'tools'),
                      HERMES_PYTHON_SRC_ROOT=str(app), HERMES_PYTHON=str(root/'venv/bin/python'),
                      HERMES_NODE=str(root/'bin/node'), HERMES_WEBAPP_DIST=str(root/'dist-webapp'))
    os.environ.setdefault('HERMES_HOME', str(home))
    sys.path.insert(0, str(app))
    from pm import environments as pm
    activate = pm.activate_dependencies
    front = [str(root/'bin'), str(root/'venv/bin')]

    def pinned(path):
        return os.pathsep.join(dict.fromkeys([*front, *path.split(os.pathsep)]))

    def clean():
        # The code tool may also supply its own helper directory. Keep that.
        keep = [p for p in os.environ.get('PYTHONPATH', '').split(os.pathsep)
                if p and not Path(p).resolve().is_relative_to(root)]
        if keep:
            os.environ['PYTHONPATH'] = os.pathsep.join(keep)
        else:
            os.environ.pop('PYTHONPATH', None)
        os.environ['PATH'] = pinned(os.environ.get('PATH', ''))

    def selected(project_root):
        try:
            activate(project_root)
        finally:
            clean()
        from pm import install
        if not getattr(install.store_first_path, '_hft', False):
            original = install.store_first_path
            def first(path):
                return pinned(original(path))
            first._hft = True
            install.store_first_path = first

    clean()
    pm.activate_dependencies = selected


try:
    _bind()
except Exception as error:
    # site normally swallows a sitecustomize error and tries other paths.
    raise SystemExit('cannot activate packaged Python: '+type(error).__name__) from None
'''


def layout(root):
    manifest = json.loads(regular(root, 'manifest.json').read_bytes())
    runtime = manifest['runtime']
    require((manifest['target'], manifest['repo'], manifest['store'], manifest['venv'],
             runtime['commands']['hermes'], runtime['storePython'], runtime['sitePackages']) ==
            ('linux-arm64-bionic', 'app', 'tools', 'venv', 'hermes-ft', str(EXE), str(SITE)),
            'unexpected PM payload')
    cfg = regular(root, 'venv/pyvenv.cfg').read_text().splitlines()
    require(sorted(cfg) == ['include-system-site-packages = false', 'version = 3.14.6'], 'wrong venv')
    for exe in ('python', 'python3', 'python3.14'):
        link = root/'venv/bin'/exe
        require(link.parent.resolve() == link.parent and link.is_symlink()
                and link.readlink() == (Path('../..')/EXE if exe == 'python' else Path('python'))
                and link.resolve(strict=True) == root/EXE, 'invalid venv link: '+exe)
    for name in ('libpython3.so', 'libpython3.14.so'):
        regular(root, PY/'lib'/name)
    required = {EXE:'libpython3.14.so', PY/'lib/libpython3.so':'libpython3.14.so'}
    for pattern, lib in [('anydoc/_anydoc.abi3.so', 'libpython3.so'),
                         ('_pillow_heif.*.so', 'libpython3.14.so'),
                         ('pydantic_core/_pydantic_core.*.so', 'libpython3.14.so'),
                         ('psutil/_psutil.abi3.so', 'libpython3.14.so')]:
        module, = (root/SITE).glob(pattern)
        required[module.relative_to(root)] = lib
    return required


def rewrite_search_path(src, dest, name, providers, before, alignments):
    """Relocate a fresh copy. Only root-relative names participate in RUNPATH."""
    entries = []
    for directory in providers:
        relative = os.path.relpath(directory, name.parent)
        entries.append('$ORIGIN' if relative == '.' else '$ORIGIN/'+relative)
    expected = [':'.join(entries)] if entries else []
    if before['RUNPATH'] == expected and not before['RPATH']:
        return None
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    args = ['--set-rpath', *expected] if entries else ['--remove-rpath']
    # patchelf 0.18 may grow .dynstr into a new LOAD with a 64 KiB
    # p_align even when the first LOAD only requires 16 KiB.
    page = max(16384, max(alignments))
    subprocess.run(['patchelf', '--page-size', str(page), *args, dest], check=True)
    after, _ = dynamic(dest)
    require(after == dict(before, RPATH=[], RUNPATH=expected), 'relocation mismatch: '+str(name))
    return entries


def replay_extension(member, original):
    """Repeat the install transform from pristine wheel bytes, not the receipt."""
    name = SITE/member
    require(not name.is_absolute() and '..' not in name.parts, 'invalid wheel member')
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp)/name.name
        src.write_bytes(original)
        dest = Path(tmp)/'stage'/name
        entries = rewrite_search_path(src, dest, name, (PY/'lib', SHARED), *dynamic(src))
        return original if entries is None else dest.read_bytes()


def relocate(root, stage):
    required = layout(root)
    dynamic(regular(root, RG), static=True)
    changed = {}
    # This one optional bridge has no consumer and the donor omits Cairo.
    # Never discard a new version or a bridge needed by a retained image.
    bridge = SHARED/'libharfbuzz-cairo.so'
    omit = (root/bridge).is_file() and not (root/SHARED/'libcairo.so.2').is_file()
    if omit:
        require(digest(regular(root, bridge)) == 'e51af19aa6e80f79b058ee3078e53ffcbe98637835db64399d2f9dd184f36240', 'unknown Cairo bridge')
    for name, providers in consumers(root):
        if omit and name == bridge:
            continue
        src = regular(root, name)
        before, alignments = dynamic(src)
        if name in required:
            require(required.pop(name) in before['NEEDED'], 'wrong Python ABI: '+str(name))
        for dep in before['NEEDED']:
            require(not omit or dep != bridge.name, 'Cairo bridge still required')
            if dep in SYSTEM:
                continue
            require(dep and '/' not in dep and sum((root/d/dep).is_file() for d in providers) == 1,
                    f'{name}: missing or ambiguous {dep}')
        dest = stage/name
        entries = rewrite_search_path(src, dest, name, providers, before, alignments)
        if entries is None:
            continue
        changed[str(name)] = {'before':digest(src), 'after':digest(dest), 'runpath':entries}
    require(not required, 'missing native Python image')
    return changed, [bridge] if omit else []


def install(root):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        stage = Path(tmp)
        changed, removed = relocate(root, stage)
        scripts = ['hermes-ft', 'probe.py', 'python_probe.py']
        for script in scripts:
            shutil.copyfile(HERE/script, stage/script)
        (stage/'hermes-ft').chmod(0o755)
        hook = SITE/'sitecustomize.py'
        (stage/hook).parent.mkdir(parents=True, exist_ok=True)
        (stage/hook).write_text(SITE_HOOK)
        link = FF/'share/doc/ffmpeg/copyright'
        license_file = SHARED.parent/'share/LICENSES/GPL-3.0.txt'
        links = []
        if (root/link).is_symlink():
            require((root/link).parent.resolve() == (root/link).parent, 'unsafe FFmpeg doc path')
            require((root/link).readlink() == Path('../../LICENSES/GPL-3.0.txt'), 'unexpected copyright link')
            require(digest(regular(root, license_file)) == '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986', 'wrong GPL text')
            (stage/link).parent.mkdir(parents=True, exist_ok=True)
            (stage/link).symlink_to(os.path.relpath(license_file, link.parent))
            links.append(link)
        for name in [*changed, *links, hook, *scripts]:
            (stage/name).replace(root/name)
        for name in removed:
            (root/name).unlink()
    return {'relocated':changed, 'removed':list(map(str, removed)), 'links':list(map(str, links))}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['install'])
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    print(json.dumps(install(args.root.resolve(strict=True)), sort_keys=True))