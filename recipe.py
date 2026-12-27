"""Prepare pinned build inputs. Never install the donor package or run its scripts."""
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

HERE = Path(__file__).resolve().parent
P = json.loads((HERE / 'pins.json').read_bytes())
TRUST = HERE / 'trust'
WORK = HERE / '.work'
SOURCE = WORK / 'upstream'
DONOR = 'data/data/com.termux/files/usr/lib/hermes-agent/'
SITE = 'venv/lib/python3.14/site-packages/'
# Bind the signed relative Filename to the original donor, even when offline.
BASE = 'https://hermes-assets.nousresearch.com/releases/termux/canary/'
COMMIT_DATE = 1797748423  # git show -s --format=%ct v1.0.8^{commit}


def require(test, message):
    if not test:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def index_entry(signed, index):
    require(sha(signed) == '6e29db26e57f259f8def708d036a57e3241a4eb4c5b287f35d9b523d111ad5f0', 'wrong InRelease snapshot')
    rows = [s.split() for s in signed.decode().split('SHA256:\n', 1)[1].split('SHA512:', 1)[0].splitlines()]
    require([sha(index), str(len(index)), 'main/binary-aarch64/Packages'] in rows, 'index not signed')
    require(b'\n\n' not in index.strip(), 'ambiguous index')
    entry = dict(line.split(': ', 1) for line in index.decode().splitlines() if line)
    require(all(entry.get(k) == v for k, v in P['canary'].items()), 'unexpected package')
    return entry


def authenticate(work):
    snapshot = (TRUST / 'InRelease').read_bytes()
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        key = Path(tmp) / 'pub.gpg'
        subprocess.run(['gpg', '--batch', '--homedir', tmp, '--dearmor', '-o', str(key),
                        str(TRUST / 'key.asc')], check=True)
        status = subprocess.check_output(['gpgv', '--homedir', '.', '--keyring', './pub.gpg',
                                          '--status-fd=1', '-'], cwd=tmp, input=snapshot).decode('utf-8')
        require([s.split()[2] for s in status.splitlines() if s.startswith('[GNUPG:] VALIDSIG ')]
                == [P['fingerprint']], 'wrong release signer')
    print('VALIDSIG', P['fingerprint'])
    return index_entry(snapshot, (TRUST / 'Packages').read_bytes())


def read_blob(store, digest, size=None):
    require(re.fullmatch('[a-f0-9]{64}', digest), 'invalid CAS key')
    path = store / digest
    require(not store.is_symlink() and not path.is_symlink() and path.is_file()
            and path.stat().st_nlink == 1, 'missing or linked input: '+digest)
    raw = path.read_bytes()
    require(sha(raw) == digest and (size is None or len(raw) == int(size)), 'integrity: '+digest)
    return raw


def git_id(path, rev):
    return subprocess.check_output(['git', '--no-replace-objects', '-C', path, 'rev-parse', '--verify', rev], text=True).strip()


def clean_source(path):
    require(not subprocess.check_output(['git', '-C', path, 'status', '--porcelain',
                                         '--untracked-files=all', '--ignored=matching']), 'dirty source checkout')


def checkout():
    clean_source(SOURCE)
    ref = 'refs/tags/'+P['tag']
    require(git_id(SOURCE, ref) == P['tag_object']
            and git_id(SOURCE, 'HEAD') == git_id(SOURCE, ref+'^{commit}') == P['upstream']
            and git_id(SOURCE, 'HEAD^{tree}') == P['tree'], 'upstream mismatch')
    for name, digest in P['inputs'].items():
        require(sha((SOURCE / name).read_bytes()) == digest, name)
    print('Hermes', P['tag'], P['upstream'])


def canonical(name):
    return re.sub(r'[-_.]+', '-', name.lower())


def selected(lock):
    files = []
    for name, (_, version, mode) in P['dependencies'].items():
        rows = [r for r in lock['package'] if r['name'] == name and r['version'] == version]
        require(len(rows) == 1, 'lock mismatch: '+name)
        row = rows[0]
        if name == 'psutil':
            rev = P['psutil']
            require(mode == 'git' and row['source']['git'] ==
                    f'https://github.com/giampaolo/psutil.git?rev={rev}#{rev}', 'psutil git pin')
        elif mode != 'reuse':
            pool = row.get('wheels', []) + ([row['sdist']] if 'sdist' in row else [])
            matches = [r for r in pool if r['url'].endswith('/'+mode)]
            require(len(matches) == 1, 'unlocked input: '+name)
            files.append(matches[0])
    return files


def anydoc_python_lock(raw):
    # The published Python sdist omits the Node/WASM workspace members, but
    # includes their lock entries. Reproduce Cargo's pruning, not a re-resolve.
    require(sha(raw) == '1994680217dc5faa63b5c5465abb66b1a68133cd0cc3ba94a1350d526f71ec04', 'unexpected AnyDoc Cargo.lock')
    omitted = set((
        'anydoc-node anydoc-wasm convert_case ctor futures futures-channel futures-executor '
        'futures-io futures-macro futures-sink libloading napi napi-build napi-derive '
        'napi-derive-backend napi-sys nohash-hasher rustc-hash semver serde '
        'serde-wasm-bindgen serde_bytes unicode-segmentation '
    ).split())
    header, *blocks = raw.decode().split('[[package]]\n')
    output = [header]
    for block in blocks:
        row = tomllib.loads(block)
        if row['name'] in omitted:
            continue
        if row['name'] == 'futures-util':
            for edge in ('futures-channel','futures-io','futures-macro','futures-sink','memchr'):
                block = block.replace(f' "{edge}",\n', '')
        output += ['[[package]]\n', block]
    result = ''.join(output).encode()
    require(sha(result) == '1096bcd99759ba30ef082fa807529d10000e9c113e6d7c2995ac1f00b55c83ac', 'AnyDoc Python workspace lock mismatch')
    return result


def allowed(name):
    path = PurePosixPath(name)
    require(not path.is_absolute() and '..' not in path.parts, 'unsafe runtime path')
    if name.startswith(('runtime-libs/', 'tools/', SITE)) and not name.endswith(('.pyc', '.pth')):
        return name
    return None


def unpack(raw, root, source):
    # One immutable, authenticated buffer; no package manager or control script.
    require(sha(raw) == P['canary']['SHA256'] and len(raw) == int(P['canary']['Size']), 'donor mismatch')
    payload = subprocess.check_output(['dpkg-deb', '--fsys-tarfile', '-'], input=raw)
    with tarfile.open(fileobj=io.BytesIO(payload), mode='r:') as tar:
        meta = {}
        for item in tar:
            name = item.name.removeprefix('./')
            if not name.startswith(DONOR):
                continue
            sub = name[len(DONOR):]
            if sub in ('app/install-stamp.json', 'app/pm/termux_runtime_libs.json', 'manifest.json'):
                reader = tar.extractfile(item)
                if reader is None:
                    raise ValueError(sub)
                meta[sub] = reader.read()
            if not allowed(sub) or item.isdir():
                continue
            require(item.isfile() or item.issym(), 'unsupported archive member: '+sub)
            item.name = sub
            tar.extract(item, root, filter='data')
    require(json.loads(meta['app/install-stamp.json'])['commit'] == P['old_commit'], 'donor source')
    require(json.loads(meta['manifest.json'])['target'] == 'linux-arm64-bionic', 'donor target')
    require(sha(meta['app/pm/termux_runtime_libs.json']) == P['inputs']['pm/termux_runtime_libs.json'], 'runtime lib lock')
    packages = json.loads((source / 'pm/lock.json').read_bytes())['packages']
    check_tools(json.loads((root / 'tools/facts.json').read_bytes()), packages)
    print('donor', P['old_commit'], sha(raw), sorted(packages))


def check_tools(document, packages):
    facts = document['packages']
    require(set(facts) == {'python', 'uv', 'node', 'npm', 'ffmpeg', 'ripgrep'}, 'donor tools')
    for name, tool in facts.items():
        art = packages[name]['artifacts']['any' if name == 'npm' else 'linux-arm64-bionic']
        require(tool['artifacts'] == [art['sha256']], 'tool mismatch: '+name)


def repair_runtime_icu_notice(root):
    """Replace Termux's invalid ICU 78.3 placeholder with the pinned license."""
    path = root / 'runtime-libs/share/doc/libicu/LICENSE'
    require(path.is_file() and not path.is_symlink(), 'missing runtime ICU license')
    current = path.read_bytes()
    if current == b'404: Not Found':
        materials = json.loads((HERE/'materials.lock.json').read_bytes())['materials']
        rows = [row for row in materials if row.get('name') == 'libicu']
        require(len(rows) == 1 and rows[0].get('version') == '78.3'
                and rows[0].get('sha256') ==
                'f536403f65a08fe0df6e7304184e902d54def77d5c3bd5edfd9109d57601d276',
                'unexpected runtime ICU lock')
        source = HERE/'license-sources/icu-78.3/LICENSE'
        replacement = source.read_bytes()
        require(sha(replacement) ==
                'e55522d81edc687a341a4411e0776e54ca654e90147f354a90458aaced4116af',
                'unexpected ICU 78.3 license source')
        path.write_bytes(replacement)
        current = replacement
    require(current.strip() and current != b'404: Not Found', 'invalid runtime ICU license')


COMPONENT_NOTICE_SPECS = (
    ('tools/npm/lib/node_modules/npm/node_modules/@npmcli/agent/LICENSE',
     'license-sources/component-notices/npm-agent-5.0.2.txt',
     '1480fe7d3c947d1b7d4629d778ffcbe512f6725dc49d0d7793bbcbb470650852'),
    ('tools/npm/lib/node_modules/npm/node_modules/@sigstore/verify/LICENSE',
     'license-sources/component-notices/sigstore-verify-4.1.0.txt',
     'd2a6c25feda9612ca2778549ed96858cf8b9baaaa71c2abbace4a2f642ecb65c'),
    ('tools/npm/lib/node_modules/npm/node_modules/proxy-agent-negotiate/LICENSE',
     'license-sources/component-notices/proxy-agent-negotiate-1.1.0.txt',
     'dd0261d85185c1860da1314584c0183cb849b10ae8fbd135da7d128f5cf943f2'),
    ('tools/npm/lib/node_modules/npm/node_modules/spdx-exceptions/LICENSE',
     'license-sources/component-notices/spdx-exceptions-2.5.0.txt',
     'd405994c917bd90fc249fe5694966d6872f818718dacadd970ec7791aeac3dca'),
    ('tools/npm/lib/node_modules/npm/node_modules/spdx-license-ids/LICENSE',
     'license-sources/component-notices/spdx-license-ids-3.0.23.txt',
     '6d5183480e473057e5ee93a7f7659b0cc0dfc42acfa545cbcbeda225a9bf45cc'),
    ('venv/lib/python3.14/site-packages/fetch_use-0.4.0.dist-info/LICENSE',
     'license-sources/component-notices/fetch-use-0.4.0.txt',
     'cbc0b572099c848cc9f36c5794088b50d3dd3169d2abcdbddac7700e881272bf'),
)


def install_component_notices(root, include_python=True, only_python=False):
    """Add retained package-identity notices where upstream artifacts omit one."""
    require(not (only_python and not include_python),
            'conflicting component notice selection')
    for relative, source_name, digest in COMPONENT_NOTICE_SPECS:
        is_python = relative.startswith('venv/')
        if only_python and not is_python:
            continue
        if not include_python and is_python:
            continue
        source = HERE / source_name
        require(source.is_file() and sha(source.read_bytes()) == digest,
                'unexpected component notice source: ' + source_name)
        destination = root / relative
        require(not destination.exists() and not destination.is_symlink(),
                'component notice already exists: ' + relative)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(source.read_bytes())


def keep_unchanged(root):
    from email.parser import BytesParser
    source = root / SITE
    dest = root / 'site'
    dest.mkdir()
    observed = {}
    for record in source.glob('*.dist-info/RECORD'):
        msg = BytesParser().parsebytes(record.with_name('METADATA').read_bytes())
        name = canonical(msg['Name'])
        require(name not in observed, 'duplicate donor: '+name)
        observed[name] = msg['Version']
        old, version, mode = P['dependencies'][name]
        require(old == msg['Version'], 'unexpected donor: '+name)
        if mode != 'reuse':
            continue
        require(old == version and name != 'psutil', 'not reusable: '+name)
        # Only RECORD-owned files. Never copy the donor venv, activation scripts,
        # entry points, absolute interpreter symlink or editable .pth files.
        for path, _, _ in csv.reader(record.read_text(encoding='utf-8').splitlines()):
            rel = PurePosixPath(path)
            if rel.is_absolute() or '..' in rel.parts or path.endswith(('.pth', '.pyc')):
                continue
            src = source / rel
            if src.is_file():
                require(src.resolve().is_relative_to(source.resolve()), 'escaped site')
                out = dest / rel
                out.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, out)
    require(observed == {k:v[0] for k,v in P['dependencies'].items() if v[0]}, 'donor inventory')
    shutil.rmtree(root / 'venv')
    # PM recognizes a packaged environment via the payload manifest. Rebuild
    # its layout from the retained files, not the donor's launchers or config.
    venv = root / 'venv'
    source.parent.mkdir(parents=True)
    dest.rename(source)
    python = 'tools/python/data/data/com.termux/files/usr/bin/python3.14'
    require((root/python).is_file(), 'missing packaged Python')
    (venv/'bin').mkdir()
    (venv/'bin/python').symlink_to(Path('../..') / python)
    for name in ('python3', 'python3.14'):
        (venv/'bin'/name).symlink_to('python')
    # CPython 3.14 follows the executable symlink when home is omitted.
    (venv/'pyvenv.cfg').write_text('version = 3.14.6\ninclude-system-site-packages = false\n')
    manifest = {'schema':1, 'target':'linux-arm64-bionic', 'repo':'app', 'venv':'venv',
                'store':'tools', 'launchers':['hermes'], 'runtime':{
                    'repoDir':'app', 'toolsDir':'tools', 'storePython':python,
                    'sitePackages':SITE.rstrip('/'), 'commands':{'hermes':'hermes-ft'}}}
    (root/'manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    print('reused installed distributions:', sum(v[2]=='reuse' for v in P['dependencies'].values()))


def prepare(work, store, building):
    root = work/'runtime'
    source = root/'app'
    entry = authenticate(work)
    unpack(read_blob(store, entry['SHA256'], entry['Size']), root, source)
    repair_runtime_icu_notice(root)
    keep_unchanged(root)
    # Python dist-info RECORD ownership is checked by m1_inputs.py immediately
    # after prepare(); install its retained notice only after that replacement.
    install_component_notices(root, include_python=False)
    lock = tomllib.loads((source / 'uv.lock').read_text())
    for sub in ('wheels', 'sources', 'buildtools'):
        (work / sub).mkdir(exist_ok=True)
    for item in selected(lock) + P['build_wheels']:
        url = item['url']
        require(url.startswith('https://files.pythonhosted.org/'), 'unexpected download host')
        name = url.split('/')[-1]
        raw = read_blob(store, item['hash'].removeprefix('sha256:'), item['size'])
        print('verified', name, sha(raw))
        if item in P['build_wheels']:
            if not building:
                continue
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                z.extractall(work / 'buildtools')
        elif name.endswith('.whl'):
            (work / 'wheels' / name).write_bytes(raw)
        elif building:
            with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
                tar.extractall(work / 'sources', filter='data')
    if building:
        cargo = work/'sources/firecrawl_anydoc-0.2.5/Cargo.lock'
        cargo.write_bytes(anydoc_python_lock(cargo.read_bytes()))
        print('AnyDoc Python lock:', sha(cargo.read_bytes()))
        shutil.copy2(source / 'scripts/termux/retag_wheel.py', work)
        shutil.copy2(HERE / 'pins.json', work)
    for name in ('pins.json', 'materials.lock.json', 'node.lock.json', 'python-diff.json',
                 'hermes-ft', 'probe.py'):
        shutil.copyfile(HERE/name, root/name)
    (root/'hermes-ft').chmod(0o755)
    stamp(source)


def stamp(app):
    version = P['tag'][1:]
    subprocess.run([sys.executable, '-B', 'scripts/write_install_stamp.py', '--commit', P['upstream'],
                    '--branch', P['tag'], '--base-version', version, '--display-version', version,
                    '--distance', '0', '--source', 'ci', '--update-mechanism', 'external',
                    '--commit-date', str(COMMIT_DATE), '--output', app/'install-stamp.json'],
                   cwd=app, check=True, env={'PATH': os.environ['PATH'], 'GIT_CEILING_DIRECTORIES': str(app.parent),
                   'HERMES_DESKTOP_VARIANT':'runtime', 'HERMES_PAYLOAD_TAG':P['tag']})
    path = app/'install-stamp.json'
    data = json.loads(path.read_bytes())
    data['builtAt'] = datetime.fromtimestamp(COMMIT_DATE, timezone.utc).isoformat()
    path.write_text(json.dumps(data, indent=2)+'\n')
    check_stamp(app)


def check_stamp(app):
    version = P['tag'][1:]
    expected = dict(schemaVersion=2, commit=P['upstream'], commitDate=COMMIT_DATE,
                    branch=P['tag'], builtAt=datetime.fromtimestamp(COMMIT_DATE, timezone.utc).isoformat(),
                    dirty=False, source='ci', distribution=None, updateMechanism='external',
                    baseVersion=version, displayVersion=version, distance=0, payload='runtime', tag=P['tag'])
    actual = json.loads((app/'install-stamp.json').read_bytes())
    require(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), 'stamp mismatch')


WEB_PLATFORM = 'linux-arm64'  # Linux builder; not Android/Bionic runtime Node.


def web_tools(source):
    packages = json.loads((source/'pm/lock.json').read_bytes())['packages']
    for name in ('node', 'pnpm'):
        spec = packages[name]['artifacts'][WEB_PLATFORM]
        yield name, packages[name]['version'], spec[0] if isinstance(spec, list) else spec


def webapp(source, work, store, out, head):
    env = dict(os.environ)
    for name, version, spec in web_tools(source):
        raw = read_blob(store, spec['sha256'])
        target = work / name
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            tar.extractall(target, filter='data')
        exe, = [p for p in target.rglob(name) if p.is_file() and os.access(p, os.X_OK)]
        env['PATH'] = str(exe.parent)+os.pathsep+env['PATH']
        found = subprocess.check_output([exe, '--version'], env=env, text=True).strip().removeprefix('v')
        require(found == version, name+' '+found)
        print(name, found)
    require(subprocess.check_output(['node', '-p', 'process.platform+"-"+process.arch'], env=env,
                                    text=True).strip() == WEB_PLATFORM, 'Webapp requires '+WEB_PLATFORM)
    subprocess.run(['node', 'apps/desktop/scripts/build-webapp.mjs'], cwd=source, env=env, check=True)
    dist = source / 'apps/desktop/dist-webapp'
    require(not dist.is_symlink() and dist.is_dir()
            and dist.resolve().is_relative_to(source.resolve()), 'Webapp links')
    paths = list(dist.rglob('*'))
    require(not any(p.is_symlink() for p in paths), 'Webapp links')
    require((dist/'index.html').stat().st_size and any(dist.rglob('*.js')), 'empty Webapp')
    out.mkdir()
    shutil.copytree(dist, out/'dist-webapp')
    receipt = {'upstream':P['upstream'], 'head':head,
               'lock':P['inputs']['pnpm-lock.yaml'], 'files':{str(f.relative_to(dist)):sha(f.read_bytes())
               for f in sorted(dist.rglob('*')) if f.is_file()}}
    (out/'webapp.json').write_text(json.dumps(receipt, indent=2)+'\n')
    print('Webapp files', len(receipt['files']), 'source', receipt['upstream'])


if __name__ == '__main__':
    sys.exit('Use offline.py; M1 does not support M0 network preparation.')
