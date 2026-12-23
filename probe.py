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
site = root / 'site'
pins = json.loads((root / 'pins.json').read_bytes())


def check(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


check(sys.platform == 'android' and platform.machine() == 'aarch64', 'not Bionic ARM64')
check(sys.version_info[:3] == (3, 14, 6), sys.version)
check(Path(sys.executable).resolve() == (root/'tools/python/data/data/com.termux/files/usr/bin/python3.14').resolve(), sys.executable)
check(not Path('/work').exists() and not Path('/data/data/com.termux/files/usr/lib/hermes-agent').exists(), 'old installation still visible')
check(all(Path(p).resolve().is_relative_to(root) for p in sys.path), sys.path)
installed = {}
for dist in metadata.distributions(path=[str(site)]):
    key = re.sub(r'[-_.]+', '-', dist.name.lower())
    check(key not in installed, 'duplicate '+key)
    installed[key] = dist.version
check(installed == {k:v[1] for k,v in pins['dependencies'].items()}, installed)

files = {}
for mod in ('pydantic_core._pydantic_core', 'anydoc._anydoc', '_pillow_heif', 'psutil._psutil',
            'charset_normalizer.cd', 'charset_normalizer.md', 'PIL._imaging', 'defusedxml', 'acp', 'pydantic',
            'fastapi', 'httpx', 'cryptography', 'watchfiles', 'jiter', 'httptools', 'resvg_py', 'cffi', 'hermes_cli'):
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

check(TypeAdapter(list[int]).validate_json(b'["42"]') == [42], 'pydantic-core validation')
check('TermuxProof' in anydoc.to_markdown_bytes(b'key,value\nhello,TermuxProof\n', format='csv'), 'anydoc CSV')
heif = pillow_heif.libheif_info()
check(heif, 'libheif API')
check(psutil.Process(os.getpid()).pid == os.getpid() and psutil.Process().memory_info().rss > 0, 'psutil API')
check(hermes_cli.__version__ == pins['tag'][1:], hermes_cli.__version__)
stamp = json.loads((root/'app/install-stamp.json').read_bytes())
check(stamp['commit'] == pins['upstream'] == json.loads((root/'webapp.json').read_bytes())['upstream'], 'mixed commits')
check(webapp_dist_dir(root/'app') == root/'dist-webapp' and (root/'dist-webapp/index.html').stat().st_size, 'Webapp')
libs = sorted({line.split(None, 5)[5] for line in Path('/proc/self/maps').read_text().splitlines() if '/' in line and '.so' in line})
for mod in ('pydantic_core._pydantic_core', 'anydoc._anydoc', '_pillow_heif', 'psutil._psutil'):
    check(files[mod]['path'].endswith('.so') and files[mod]['path'] in libs, mod+' not mapped')
for name in ('libpython3.14.so', 'libheif.so'):
    check(any(Path(lib).name.startswith(name) and Path(lib).is_relative_to(root) for lib in libs), name)
check(any(s.endswith('/libc.so') and (s.startswith('/system/') or s.startswith('/apex/')) for s in libs), 'Bionic libc not mapped')
check(not any(s.startswith(('/data/data/com.termux/files/usr/lib/hermes-agent/', '/work/')) or 'libc.so.6' in s for s in libs), 'unexpected library')
print(json.dumps({'upstream':pins['upstream'], 'python':sys.version, 'platform':sys.platform,
                  'arch':platform.machine(), 'executable':sys.executable, 'paths':sys.path, 'installed':installed,
                  'imports':files, 'libraries':libs, 'libheif':heif, 'psutil_source':pins['psutil'],
                  'functional':['integer coercion', 'CSV to Markdown', 'libheif_info', 'process RSS']}, indent=2))
