"""M1 acquisition, handoff and cold assembly. Only fetch may download inputs."""
import argparse
import hashlib
import io
import tarfile
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

import m1_inputs
import m1_node
import m1_pm
import provenance
import recipe
import codec_build
import verify_inputs as verify
from recipe import HERE, P, SITE, require, sha


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'))+'\n').encode()


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def windows_reparse(path):
    try:
        is_junction = getattr(path, 'is_junction', None)
        return bool(is_junction is not None and is_junction()) \
            or bool(getattr(path.lstat(), 'st_file_attributes', 0) & 0x400)
    except OSError:
        return True


def inventory(root, links=False):
    """Never descend through a link. Include the root and empty directories."""
    require(not root.is_symlink() and not windows_reparse(root) and root.is_dir(),
            'directory required: '+str(root))
    base = root.resolve()
    result = {}

    def visit(path):
        info = path.lstat()
        mode = info.st_mode
        key = path.relative_to(root).as_posix()
        if stat.S_ISDIR(mode):
            require(not windows_reparse(path), 'reparse directory: '+key)
            content = 'dir'
            for child in sorted(path.iterdir()):
                visit(child)
        elif stat.S_ISLNK(mode):
            target = os.readlink(path)
            require(links and not os.path.isabs(target) and path.resolve().is_relative_to(base),
                    'link escape or forbidden: '+key)
            content = 'link:'+target
        else:
            require(not windows_reparse(path), 'reparse file: '+key)
            require(stat.S_ISREG(mode) and info.st_nlink == 1, 'special or hard link: '+key)
            content = digest(path)
        result[key] = [stat.S_IMODE(mode), content]
    visit(root)
    return result


def compare(first, second):
    require(not first.samefile(second), 'same directory')
    a, b = inventory(first, True), inventory(second, True)
    require(len(a) > 1, 'empty tree')
    if a != b:
        raise ValueError('different: '+next(k for k in sorted(a.keys() | b.keys()) if a.get(k) != b.get(k)))
    return {'entries': len(a), 'tree_sha256': sha(encode(a))}


def git_object(kind, data):
    return hashlib.sha1(f'{kind} {len(data)}\0'.encode()+data).digest()


def extract_git(raw, dest, commit, expected):
    """Verify git archive's complete tree (including executable bits) before use."""
    directories = {'.': []}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tar:
        require(tar.pax_headers.get('comment') == commit, 'archive commit')
        for item in tar:
            path = Path(item.name)
            require(path.parts and path.as_posix() == item.name and not path.anchor
                    and '..' not in path.parts and '.git' not in path.parts, 'unsafe git path')
            if item.isdir():
                require(item.name not in directories, 'duplicate git directory')
                directories[item.name] = []
                continue
            require(item.isfile(), 'unexpected git link or special file')
            stream = tar.extractfile(item)
            if stream is None:
                raise ValueError(item.name)
            data = stream.read()
            mode = b'100755' if item.mode & 0o111 else b'100644'
            directories[path.parent.as_posix()].append((path.name.encode(), mode, git_object('blob', data)))
        for name in reversed(directories):
            records = sorted(directories[name])
            tree = git_object('tree', b''.join(m+b' '+n.rstrip(b'/')+b'\0'+oid for n, m, oid in records))
            if name != '.':
                p = Path(name)
                directories[p.parent.as_posix()].append((p.name.encode()+b'/', b'40000', tree))
        require(tree.hex() == expected, 'archive tree mismatch')
        dest.mkdir()
        tar.extractall(dest, filter='data')


def sealed_index(root):
    files = inventory(root)
    files.pop('manifest.json', None)
    require(len(files) > 1, 'empty inputs')
    return files


def seal(root, metadata):
    manifest = encode({'identity': metadata, 'entries': sealed_index(root)})
    with (root/'manifest.json').open('xb') as stream:
        stream.write(manifest)
    return sha(manifest)


def read_seal(root, fingerprint=None):
    manifest = root/'manifest.json'
    info = manifest.lstat() if manifest.exists() else None
    require(not root.is_symlink() and not windows_reparse(root)
            and info is not None and not manifest.is_symlink() and not windows_reparse(manifest)
            and stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'no seal')
    raw = manifest.read_bytes()
    if fingerprint is not None:
        require(sha(raw) == fingerprint, 'wrong seal')
    return raw


def check_seal(root, fingerprint, metadata):
    raw = read_seal(root, fingerprint)
    require(raw == encode({'identity': metadata, 'entries': sealed_index(root)}), 'snapshot changed')


def archive_git(repo, commit, tree):
    # git archive can apply .gitattributes and core.eol. Archive literal objects,
    # not a checkout (or even an export-subst/export-ignore filtered snapshot).
    require(recipe.git_id(repo, commit+'^{commit}') == commit and recipe.git_id(repo, commit+'^{tree}') == tree,
            'source checkout mismatch')
    git = ['git', '--no-replace-objects', '-C', repo]
    listing = subprocess.check_output([*git, 'ls-tree', '-rtz', commit])
    entries = []
    ids = []
    for line in listing.split(b'\0')[:-1]:
        fields, path = line.split(b'\t', 1)
        mode, kind, oid = fields.split()
        require(mode in (b'040000', b'100755', b'100644'), 'unsupported git entry')
        entries.append((path.decode(), mode, oid))
        if kind == b'blob':
            ids.append(oid+b'\n')
    stream = io.BytesIO(subprocess.check_output([*git, 'cat-file', '--batch'], input=b''.join(ids)))
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', pax_headers={'comment': commit}) as tar:
        for name, mode, oid in entries:
            item = tarfile.TarInfo(name)
            if mode == b'040000':
                item.type, item.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(item)
            else:
                actual, kind, length = stream.readline().split()
                require((actual, kind) == (oid, b'blob'), 'git blob')
                item.mode = int(mode, 8) & 0o777
                item.size = int(length)
                tar.addfile(item, stream)
                require(stream.read(1) == b'\n', 'git batch')
    return out.getvalue()


def check_store(store, lock):
    # The owning CLI enforces required rows/signatures. Additionally reject
    # unrelated, well-named blobs (including exports from earlier builds).
    values = re.findall(r'"(?:sha256:)?([0-9a-f]{64})"', lock.read_text(encoding='utf-8'))
    entries = inventory(store)
    entries.pop('.')
    require(entries and entries.keys() <= set(values) and all(k == v[1] for k, v in entries.items()),
            'empty, damaged or unlocked store: '+store.name)


SCRIPTS = ('offline.py', 'recipe.py', 'm1_pm.py', 'verify_inputs.py', 'verify.sh', 'native.sh', 'codec.sh',
           'codec_build.py', 'pins.json',
           'm1_inputs.py', 'materials.lock.json', 'python-diff.json', 'm1_node.py', 'node.lock.json',
           'node_probe.cjs', 'm1_python.py', 'python_probe.py', 'hermes-ft', 'probe.py', 'm1_audit.py',
           'provenance.py', 'source-provenance.py',
           'license-sources/icu-78.3/LICENSE',
           'license-sources/component-notices/npm-agent-5.0.2.txt',
           'license-sources/component-notices/sigstore-verify-4.1.0.txt',
           'license-sources/component-notices/proxy-agent-negotiate-1.1.0.txt',
           'license-sources/component-notices/spdx-exceptions-2.5.0.txt',
           'license-sources/component-notices/spdx-license-ids-3.0.23.txt',
           'license-sources/component-notices/fetch-use-0.4.0.txt')


def identity(head):
    require(re.fullmatch('[0-9a-f]{40}', head) and P['tag'] == 'v1.0.8', 'recipe revision')
    files = {}
    for name in SCRIPTS:
        path = HERE/name
        require(path.is_file() and not path.is_symlink(), 'missing recipe input: '+name)
        files[name] = digest(path)
    for directory in ('trust', 'policy'):
        files[directory] = sha(encode(inventory(HERE/directory)))
    return {'schema': 1, 'head': head, 'upstream': P['upstream'], 'psutil': P['psutil'], 'code': files}


def checkout_id():
    head = recipe.git_id(HERE, 'HEAD')
    require(os.environ.get('GITHUB_SHA', head) == head, 'wrong runner head')
    # Do not rely on an index refresh (read-only mounts, assume-unchanged,
    # ignored files added under trust/ or policy/). Compare literal HEAD blobs.
    git = ['git', '--no-optional-locks', '--no-replace-objects', '-C', HERE]
    listing = subprocess.check_output([*git, 'ls-tree', '-rz', head, '--', *SCRIPTS, 'trust', 'policy'])
    expected = {}
    for entry in listing.split(b'\0')[:-1]:
        fields, name = entry.split(b'\t', 1)
        mode, kind, oid = fields.split()
        require(kind == b'blob' and mode in (b'100644', b'100755'), 'invalid recipe tree')
        expected[name.decode()] = (mode == b'100755', oid.decode())
    paths = [HERE/name for name in SCRIPTS]
    for directory in ('trust', 'policy'):
        paths.extend(p for p in (HERE/directory).rglob('*') if not p.is_dir())
    actual = {}
    for path in paths:
        require(path.is_file() and not path.is_symlink(), 'missing recipe input: '+path.name)
        actual[path.relative_to(HERE).as_posix()] = (bool(path.stat().st_mode & 0o100),
                                                    git_object('blob', path.read_bytes()).hex())
    require(actual == expected, 'recipe tree does not match HEAD')
    subprocess.run([*git, 'diff', '--exit-code', '--quiet', head, '--', '.'], check=True)
    return identity(head)


def call(script, *args):
    subprocess.run([sys.executable, '-B', HERE/script, *args], cwd=HERE, check=True)


def call_json(script, *args):
    result = subprocess.run([sys.executable, '-B', HERE/script, *args], cwd=HERE,
                            check=True, capture_output=True, text=True)
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    require(lines, 'missing JSON result: '+script)
    try:
        value = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise ValueError('invalid JSON result: '+script) from exc
    require(isinstance(value, dict), 'JSON result must be an object: '+script)
    return value


def reparse_point(path):
    """Reject links and Windows reparse points before copying evidence."""
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, 'is_junction', None)
        if is_junction is not None and is_junction():
            return True
        return bool(getattr(path.lstat(), 'st_file_attributes', 0) & 0x400)
    except OSError:
        return True


def copy_plain_tree(source, target):
    """Copy a source-evidence tree without following links or reparse points."""
    require(source.is_dir() and not reparse_point(source), 'plain source tree required')
    target.mkdir()
    entries = sorted(os.scandir(source), key=lambda entry: entry.name)
    for entry in entries:
        src, dst = Path(entry.path), target/entry.name
        require(not reparse_point(src), 'source tree link or reparse point: '+entry.name)
        if entry.is_dir(follow_symlinks=False):
            copy_plain_tree(src, dst)
        elif entry.is_file(follow_symlinks=False):
            info = src.lstat()
            require(info.st_nlink == 1, 'source tree hard link: '+entry.name)
            fd = os.open(src, os.O_RDONLY | getattr(os, 'O_BINARY', 0))
            try:
                opened = os.fstat(fd)
                require(stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1
                        and opened.st_dev == info.st_dev and opened.st_ino == info.st_ino,
                        'source tree changed while opening: '+entry.name)
                with os.fdopen(fd, 'rb') as source_stream:
                    fd = None
                    with dst.open('wb') as target_stream:
                        shutil.copyfileobj(source_stream, target_stream, 1024 * 1024)
                os.chmod(dst, stat.S_IMODE(info.st_mode))
            finally:
                if fd is not None:
                    os.close(fd)
        else:
            raise ValueError('source tree special entry: '+entry.name)


def collect(materials, node, inputs):
    """Build INPUTS from previously acquired blobs. Never fall back to a URL."""
    source = materials.parent/'source-provenance'
    fresh(inputs, materials, node, source, recipe.SOURCE, recipe.WORK/'psutil')
    require(all(p.is_dir() and not p.is_symlink() for p in (materials, node)), 'source store required')
    # Reject incomplete stores before building or touching a destination. Never
    # copy a directory wholesale: earlier snapshots can contain unrelated files.
    rows = m1_inputs.inventory()
    require(all(m1_inputs.blob_path(materials, item).is_file() for item in rows), 'missing blob')
    require(source.is_dir() and not source.is_symlink(), 'source provenance store required')
    return acquire_inputs(inputs, (materials, node, source))


def fetch(inputs):
    """Only acquisition: no package installation, compilation or donor extraction."""
    fresh(inputs, recipe.SOURCE, recipe.WORK/'psutil')
    return acquire_inputs(inputs, None)


def acquire_inputs(dest, stores):
    meta = checkout_id()
    recipe.checkout()
    psutil = recipe.WORK/'psutil'
    recipe.clean_source(psutil)
    require(recipe.git_id(psutil, 'HEAD') == P['psutil'], 'psutil checkout')
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        inputs = Path(tmp)/'input-set'
        inputs.mkdir()
        recipe.authenticate(inputs)
        if stores is None:
            call('m1_inputs.py', 'fetch', inputs/'materials')
            call('m1_node.py', 'fetch', inputs/'node')
        else:
            materials, node, source = stores
            (inputs/'materials').mkdir()
            (inputs/'node').mkdir()
            for item in m1_inputs.inventory():
                raw = m1_inputs.checked_blob(materials, item)
                (inputs/'materials'/item['sha256']).write_bytes(raw)
            lock = m1_node.authenticated_lock()
            items = {**lock['packages'], 'npm': lock['npm']}
            items.update({'notice:'+k: v for k, v in lock['notice_sources'].items()})
            for name, item in items.items():
                raw = m1_node.cached(node, name, item)
                (inputs/'node'/item['sha256']).write_bytes(raw)
            call('source-provenance.py', 'verify', source)
            copy_plain_tree(source, inputs/'source-provenance')
            call('source-provenance.py', 'verify', inputs/'source-provenance')
        if stores is None:
            # Source evidence is acquired only in the networked fetch path;
            # collect() remains strictly offline and cannot silently download.
            call('source-provenance.py', inputs/'source-provenance')
        call('m1_inputs.py', 'verify', inputs/'materials')
        check_store(inputs/'materials', HERE/'materials.lock.json')
        check_store(inputs/'node', HERE/'node.lock.json')
        store = inputs/'build'
        store.mkdir()
        sources = {}
        for key, repo, tree in [('upstream', recipe.SOURCE, P['tree']), ('psutil', psutil, P['psutil_tree'])]:
            raw = archive_git(repo, P[key], tree)
            sources[key] = sha(raw)
            (store/sources[key]).write_bytes(raw)
        (inputs/'git.json').write_bytes(encode(sources))
        for _, _, spec in recipe.web_tools(recipe.SOURCE):
            # Do not re-download a primary URL after a verified mirror succeeded.
            raw = m1_inputs.read_material(inputs/'materials', spec['url'], spec['sha256'])
            (store/spec['sha256']).write_bytes(raw)
        fingerprint = seal(inputs, meta)
        fresh(dest)
        inputs.rename(dest)
    return {'inputs_sha256': fingerprint}


def check_inputs(inputs, meta):
    raw = read_seal(inputs)
    fingerprint = sha(raw)
    call('source-provenance.py', 'verify', inputs/'source-provenance')
    check_seal(inputs, fingerprint, meta)
    check_store(inputs/'materials', HERE/'materials.lock.json')
    check_store(inputs/'node', HERE/'node.lock.json')
    call('m1_inputs.py', 'verify', inputs/'materials')
    return fingerprint


def sources(inputs, app, psutil=None):
    store = inputs/'build'
    git = json.loads((inputs/'git.json').read_bytes())
    require(git.keys() == {'upstream', 'psutil'}, 'Git inputs')
    extract_git(recipe.read_blob(store, git['upstream']), app, P['upstream'], P['tree'])
    for name, expected in P['inputs'].items():
        require(digest(app/name) == expected, 'upstream lock mismatch: '+name)
    wanted = set(git.values()) | {spec['sha256'] for _, _, spec in recipe.web_tools(app)}
    require({p.name for p in store.iterdir()} == wanted and all(digest(store/k) == k for k in wanted),
            'build inputs')
    if psutil is not None:
        extract_git(recipe.read_blob(store, git['psutil']), psutil, P['psutil'], P['psutil_tree'])


def layout(inputs):
    require({p.name for p in inputs.iterdir()} == {'manifest.json', 'git.json', 'materials', 'node', 'build', 'source-provenance'},
            'unexpected input layout')


def stage(inputs, work, building, codec=None, head=None, inputs_sha256=None):
    root = work/'runtime'
    root.mkdir()
    (work/'sources').mkdir()
    sources(inputs, root/'app', work/'sources/psutil')
    recipe.prepare(work, inputs/'materials', building)
    call('m1_inputs.py', 'replace', inputs/'materials', root)
    if not building:
        require(codec is not None and head is not None and inputs_sha256 is not None,
                'codec part required for frozen assembly')
        codec_build.overlay_bundle(root, codec, expected_head=head, expected_inputs=inputs_sha256)
    return root


def prepare(inputs, work):
    fresh(work, inputs)
    layout(inputs)
    meta = checkout_id()
    check_inputs(inputs, meta)
    work.mkdir()
    stage(inputs, work, True)
    (work/'origin.json').write_bytes(encode({'head': meta['head'], 'inputs': digest(inputs/'manifest.json')}))


def webapp(inputs, out):
    fresh(out, inputs)
    layout(inputs)
    meta = checkout_id()
    check_inputs(inputs, meta)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        work = Path(tmp)
        sources(inputs, work/'agent')
        recipe.webapp(work/'agent', work, inputs/'build', out, meta['head'])
    verify.check_web(out, meta['head'])


def fresh(target, *sources):
    require(not os.path.lexists(target), 'output already exists')
    require(not any(target.resolve().is_relative_to(p.resolve()) for p in sources),
            'output inside inputs')


def validate_parts(parts, meta):
    inputs, native, web, codec = (parts/'inputs', parts/'native', parts/'web', parts/'codec')
    layout(inputs)
    fingerprint = check_inputs(inputs, meta)
    require((inputs/'node'/m1_pm.NODE['sha256']).is_file(), 'missing locked Bionic Node')
    verify.check_native(native, meta['head'], fingerprint)
    require({p.name for p in web.iterdir()} == {'dist-webapp', 'webapp.json'}, 'Webapp layout')
    verify.check_web(web, meta['head'])
    require({p.name for p in codec.iterdir()} == {'codec-build.json', 'codec-bundle.tar'},
            'Codec layout')
    codec_receipt = json.loads((codec/'codec-build.json').read_bytes())
    policy = codec_build.load_builder_policy()
    codec_build.check_receipt_identity(codec_receipt, meta['head'], fingerprint,
                                       policy['commit'], policy['tree'])
    require(codec_receipt.get('bundle_sha256') == digest(codec/'codec-bundle.tar'),
            'Codec bundle hash')
    return fingerprint


def freeze(inputs, native, web, codec, kit):
    layout(inputs)
    fresh(kit, inputs, native, web, codec)
    meta = checkout_id()
    with tempfile.TemporaryDirectory(dir=kit.parent) as tmp:
        work = Path(tmp)
        parts = work/'kit'
        parts.mkdir()
        for name, source in [('inputs', inputs), ('native', native), ('web', web), ('codec', codec)]:
            expected = inventory(source)
            shutil.copytree(source, parts/name, symlinks=True)
            require(inventory(parts/name) == expected, 'changed during freeze: '+name)
        fingerprint = validate_parts(parts, meta)
        # Node owns the signed index checks. Discard the entire validation tree.
        root = stage(parts/'inputs', work, False, parts/'codec', meta['head'], fingerprint)
        call('m1_node.py', 'install', parts/'inputs/node', root)
        # Add retained notices only after all signed replacement/preflight steps;
        # these paths are intentionally outside donor RECORD ownership and the
        # Node tool inventory.
        recipe.install_component_notices(root)
        m1_pm.check_binaries(root)
        sealed = seal(parts, meta)
        fresh(kit)
        parts.rename(kit)
    return {'kit_sha256': sealed, 'inputs_sha256': fingerprint, 'head': meta['head']}


def install_wheels(root, wheels, native):
    expected = {mode for _, _, mode in P['dependencies'].values() if mode.endswith('.whl')}
    require({p.name for p in wheels.iterdir()} == expected, 'incomplete wheel selection')
    hashes = json.loads((native/'build.json').read_bytes())['wheels']
    installed = []
    for directory, names in [(wheels, expected), (native, verify.native_names())]:
        for name in sorted(names):
            raw = (directory/name).read_bytes()
            if directory == native:
                require(sha(raw) == hashes[name], 'native wheel changed')
            installed.append(verify.install_wheel(root/SITE, name, raw))
    return installed


def finalize_pm(root):
    home = root.parent/'pm-home'
    home.mkdir()
    env = {'HOME': str(home), 'HERMES_HOME': str(home/'hermes'), 'PATH': os.environ['PATH'],
           'HERMES_INSTALL_STATE_DIR': str(home/'hermes/install-state')}
    return json.loads(subprocess.check_output([sys.executable, '-I', '-S', '-B', HERE/'m1_pm.py', root],
                                              env=env, cwd=home))


def image_proof(root, wheels):
    images = {}
    for wheel in wheels:
        for member in wheel['images']:
            data = (root/SITE/member).read_bytes()
            images[member] = {'sha256': sha(data), 'text_sha256': verify.elf_text(data)}
    require({path for _, path in verify.NATIVE.values()} <= images.keys(), 'missing native images')
    return images


def assemble(kit, fingerprint, dest):
    fresh(dest, kit)
    read_seal(kit, fingerprint)
    require({p.name for p in kit.iterdir()} == {'inputs', 'native', 'web', 'codec', 'manifest.json'}, 'kit layout')
    meta = checkout_id()
    check_seal(kit, fingerprint, meta)
    inputs = validate_parts(kit, meta)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        work = Path(tmp)
        root = stage(kit/'inputs', work, False, kit/'codec', meta['head'], inputs)
        wheels = install_wheels(root, work/'wheels', kit/'native')
        shutil.copyfile(kit/'native/build.json', root/'build.json')
        shutil.copyfile(kit/'web/webapp.json', root/'webapp.json')
        shutil.copytree(kit/'web/dist-webapp', root/'dist-webapp')
        call('m1_node.py', 'install', kit/'inputs/node', root)
        # Keep the final assembled tree identical to the frozen validation tree:
        # notices must be added after Node's tool inventory in both paths.
        recipe.install_component_notices(root)
        locked = json.loads((root/'materials.lock.json').read_bytes())
        require(isinstance(locked, dict) and isinstance(locked.get('materials'), list),
                'invalid materials lock')
        package_members = provenance.deb_members(locked['materials'], kit/'inputs/materials')
        payload_members = provenance.map_payload(root, package_members)
        original = image_proof(root, wheels)
        relocation = call_json('m1_python.py', 'install', root)
        relocated = image_proof(root, wheels)
        require(all(relocated[p]['text_sha256'] == row['text_sha256'] for p, row in original.items()),
                'changed extension code')
        for name in ('hermes-ft', 'bin/node', 'bin/npm', 'bin/npx'):
            require((root/name).is_file() and os.access(root/name, os.X_OK), 'missing launcher: '+name)
        pm = finalize_pm(root)
        verify.check_web(root, meta['head'])
        for name in ('pins.json', 'node.lock.json', 'materials.lock.json', 'python-diff.json',
                     'node_probe.cjs', 'hermes-ft', 'probe.py', 'python_probe.py'):
            require(digest(root/name) == meta['code'][name], 'missing or changed runtime file: '+name)
        provenance_data = provenance.build_provenance(
            locked['materials'], kit/'inputs/materials', candidate=meta,
            inputs_sha256=inputs, kit_sha256=fingerprint,
            transformations=relocation, payload_members=payload_members,
            codec_build=json.loads((kit/'codec/codec-build.json').read_bytes()))
        with (root/'provenance.json').open('xb') as out:
            out.write(encode(provenance_data))
        provenance_sha256 = digest(root/'provenance.json')
        proof = {'recipe': meta, 'kit_sha256': fingerprint, 'inputs_sha256': inputs, 'pm': pm,
                 'installed': verify.installed_versions(root), 'relocated_images': relocated,
                 'wheels': wheels, 'build_sha256': digest(root/'build.json'),
                 'webapp_sha256': digest(root/'webapp.json'),
                 'codec_build_sha256': digest(kit/'codec/codec-build.json'),
                 'codec_bundle_sha256': digest(kit/'codec/codec-bundle.tar'),
                 'provenance_sha256': provenance_sha256}
        with (root/'assembly.json').open('xb') as out:
            out.write(encode(proof))
        tree = inventory(root, links=True)
        check_seal(kit, fingerprint, meta)
        fresh(dest)
        root.rename(dest)
    return {'entries': len(tree), 'tree_sha256': sha(encode(tree)), 'kit_sha256': fingerprint}


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(required=True)
    for action, fields in ((fetch, 'inputs'), (collect, 'materials node inputs'),
                           (prepare, 'inputs work'), (webapp, 'inputs out'),
                           (freeze, 'inputs native web codec kit'), (assemble, 'kit fingerprint dest')):
        cmd = commands.add_parser(action.__name__)
        for name in fields.split():
            cmd.add_argument(name, type=str if name == 'fingerprint' else lambda arg: Path(arg).absolute())
        cmd.set_defaults(action=action)
    cmd = commands.add_parser('compare')
    cmd.add_argument('first', type=Path)
    cmd.add_argument('second', type=Path)
    cmd.set_defaults(action=compare)
    args = vars(parser.parse_args())
    result = args.pop('action')(**args)
    if result is not None:
        print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
