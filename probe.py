"""Run only with hermes-ft --verify-runtime, after moving into a clean container."""
import hashlib
import importlib
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import re
import platform
import sys

root = Path(__file__).resolve().parent
site = root / 'venv/lib/python3.14/site-packages'
pins = json.loads((root / 'pins.json').read_bytes())


def check(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def mapped_bionic(libs, system_libc):
    # The pinned Termux Docker image symlinks /system to $PREFIX/opt/aosp.
    # The kernel reports the *physical* target in /proc/self/maps.
    allowed = {'/system/lib64/libc.so', '/apex/com.android.runtime/lib64/bionic/libc.so'}
    if system_libc == pins['termux_libc']['path']:
        allowed.add(system_libc)
    matches = [p for p in libs if p.endswith('/libc.so')]
    return matches[0] if len(matches) == 1 and matches[0] in allowed else None


def foreign_runtime_library(path, root):
    """Reject prefix libraries outside this payload and all Node mappings."""
    candidate = Path(path)
    prefix_lib = Path('/data/data/com.termux/files/usr/lib')
    return ((candidate.is_relative_to(prefix_lib) and
             not candidate.is_relative_to(root)) or
            candidate.is_relative_to(root/'tools/node'))


def main():
    check(sys.platform == 'android' and platform.machine() == 'aarch64', 'not Bionic ARM64')
    check(sys.version_info[:3] == (3, 14, 6), sys.version)
    check(Path(sys.executable).resolve() == (root/'tools/python/data/data/com.termux/files/usr/bin/python3.14').resolve(), sys.executable)
    check(not Path('/work').exists() and not Path('/data/data/com.termux/files/usr/lib/hermes-agent').exists(), 'old installation still visible')
    check(all(Path(p).resolve().is_relative_to(root) for p in sys.path), sys.path)
    from pm import environments as pm
    app, venv = root/'app', root/'venv'
    check(Path(sys.prefix) == venv and Path(sys.base_prefix).is_relative_to(root/'tools/python'), 'Python prefixes')
    check(pm.payload_root(app) == root and pm.committed_venv(app) == venv, 'PM payload selection')
    check(pm.project_python(app) == Path(sys.executable) and pm.site_packages(venv) == site, 'PM Python layout')
    check(pm.install_state_dir(app) == Path(os.environ['HERMES_HOME'])/'install-state', 'PM state')
    pm.activate_dependencies(app)
    check(not any(os.environ.get(k) for k in ('PYTHONPATH', 'PYTHONHOME', 'LD_LIBRARY_PATH', 'VIRTUAL_ENV')), 'PM leaked private paths')
    check(Path(os.environ['HERMES_NODE']) == root/'bin/node', 'wrong Node entry')
    check(sys.path[:2] == [str(app), str(site)] and pm.running_from_selected_environment(app), 'PM activation')
    check(all(Path(p).resolve().is_relative_to(root) for p in sys.path), sys.path)
    print('PM selected', venv, 'base', sys.base_prefix, file=sys.stderr)
    installed = {}
    for dist in metadata.distributions(path=[str(site)]):
        key = re.sub(r'[-_.]+', '-', dist.name.lower())
        check(key not in installed, 'duplicate '+key)
        installed[key] = dist.version
    check(installed == {k:v[1] for k,v in pins['dependencies'].items()}, installed)

    # Import each distribution's actual API, not just its dist-info directory.
    aliases = {'agent-client-protocol':'acp', 'firecrawl-anydoc':'anydoc', 'markdown-it-py':'markdown_it',
               'pillow':'PIL', 'pyjwt':'jwt', 'pypng':'png', 'python-dateutil':'dateutil',
               'python-dotenv':'dotenv', 'ruamel-yaml':'ruamel.yaml'}
    modules = {name:aliases.get(name, name.replace('-', '_')) for name in sorted(installed)}
    files = {}
    for mod in ('pydantic_core._pydantic_core', 'anydoc._anydoc', '_pillow_heif', 'psutil._psutil',
                'charset_normalizer.cd', 'charset_normalizer.md', 'PIL._imaging', 'hermes_cli',
                *modules.values()):
        module = importlib.import_module(mod)
        if not module.__file__:
            raise RuntimeError(mod+' has no origin')
        path = Path(module.__file__).resolve()
        check(path.is_relative_to(root/'app' if mod == 'hermes_cli' else site), str(path))
        files[mod] = {'path':str(path), 'sha256':digest(path)}
        print('import OK', mod, path, file=sys.stderr)

    from pydantic import TypeAdapter
    import anydoc
    import pillow_heif
    import psutil
    import hermes_cli
    from hermes_cli.webapp import webapp_dist_dir
    from hermes_constants import get_hermes_home

    expected_home = Path(os.environ.get('HFT_HOME') or Path.home()/'.hermes-ft')
    check(get_hermes_home() == expected_home, 'unexpected Hermes home')

    check(TypeAdapter(list[int]).validate_json(b'["42"]') == [42], 'pydantic-core validation')
    check('TermuxProof' in anydoc.to_markdown_bytes(b'key,value\nhello,TermuxProof\n', format='csv'), 'anydoc CSV')
    heif = pillow_heif.libheif_info()
    check(heif, 'libheif API')
    check(psutil.Process(os.getpid()).pid == os.getpid() and psutil.Process().memory_info().rss > 0, 'psutil API')
    check(hermes_cli.__version__ == pins['tag'][1:], hermes_cli.__version__)
    stamp = json.loads((root/'app/install-stamp.json').read_bytes())
    check(stamp['commit'] == pins['upstream'] == json.loads((root/'webapp.json').read_bytes())['upstream'], 'mixed commits')
    check(webapp_dist_dir(root/'app') == root/'dist-webapp' and (root/'dist-webapp/index.html').stat().st_size, 'Webapp')
    # PIL._imagingtk needs the optional Tcl/Tk runtime, which this payload
    # deliberately does not ship; PIL itself and PIL._imaging already import
    # above and are verified there. Every other .so must import and map.
    extensions = []
    for file in sorted(site.rglob('*.so')):
        name = '.'.join((*file.relative_to(site).parts[:-1], file.name.split('.')[0]))
        if name == 'PIL._imagingtk':
            check(file.name.startswith('_imagingtk'), 'unexpected imagingtk path: '+str(file))
            print('skip optional tkinter extension', name, file, file=sys.stderr)
            continue
        module = importlib.import_module(name)
        check(Path(module.__file__).resolve() == file and file.resolve() == file, 'wrong extension: '+name)
        extensions.append(str(file))
    libs = sorted({parts[5] for line in Path('/proc/self/maps').read_text().splitlines()
                   if len(parts := line.split(None, 5)) == 6 and parts[5].startswith('/') and '.so' in parts[5]})
    check(set(extensions) <= set(libs), 'native extensions not mapped')
    check(not any(foreign_runtime_library(p, root) for p in libs), 'foreign runtime library')
    for mod in ('pydantic_core._pydantic_core', 'anydoc._anydoc', '_pillow_heif', 'psutil._psutil'):
        check(files[mod]['path'].endswith('.so') and files[mod]['path'] in libs, mod+' not mapped')
    python_lib = root/'tools/python/data/data/com.termux/files/usr/lib'
    for name in ('libpython3.14.so', 'libpython3.so'):
        check([lib for lib in libs if Path(lib).name == name] == [str(python_lib/name)], name)
    check(any(Path(lib).name.startswith('libheif.so') and Path(lib).is_relative_to(root) for lib in libs), 'libheif.so')
    libc = mapped_bionic(libs, str(Path('/system/lib64/libc.so').resolve()))
    if libc is None:
        raise RuntimeError('Bionic libc not mapped: ' + repr([s for s in libs if '/libc.' in s]))
    bionic = {'path':libc, 'sha256':digest(Path(libc))}
    if libc == pins['termux_libc']['path']:
        check(bionic == pins['termux_libc'], 'image libc digest mismatch')
    print('Bionic', bionic, file=sys.stderr)
    check(not any(s.startswith(('/data/data/com.termux/files/usr/lib/hermes-agent/', '/work/')) or 'libc.so.6' in s for s in libs), 'unexpected library')
    print(json.dumps({'upstream':pins['upstream'], 'python':sys.version, 'platform':sys.platform,
                      'arch':platform.machine(), 'executable':sys.executable, 'paths':sys.path, 'installed':installed,
                      'venv':str(venv), 'base_prefix':sys.base_prefix, 'pm_state':str(pm.install_state_dir(app)),
                      'home':str(expected_home), 'modules':modules, 'imports':files, 'libraries':libs, 'bionic':bionic, 'libheif':heif, 'psutil_source':pins['psutil'],
                      'extensions':extensions, 'functional':['integer coercion', 'CSV to Markdown', 'libheif_info', 'process RSS']}, indent=2))

if __name__ == '__main__':
    main()