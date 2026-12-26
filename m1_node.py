"""Acquire and relocate the frozen Android Node tool. Never install a package."""
import argparse
import bz2
from concurrent.futures import ThreadPoolExecutor
import os
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
LOCK_SHA256 = 'b222f87336f759a851712d30e67f2fd12aeba842b24ffaf16c8c33395b866e69'
SIGNER = 'CC72CF8BA7DBFA0182877D045A897D96E57CF20C'
REPO = 'https://packages.termux.dev/apt/termux-main/'
PREFIX = '/data/data/com.termux/files/usr'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked(data, record, name):
    require(len(data) == record['size'] and sha(data) == record['sha256'], 'integrity: ' + name)
    return data


def fields(paragraph):
    row = {}
    for line in paragraph.splitlines():
        if line.startswith((' ', '\t')):
            continue  # No folded fields relevant to these frozen packages.
        key, sep, value = line.partition(':')
        require(sep and key and key not in row, 'invalid control field')
        row[key] = value.strip()
    return row


def signed_packages(lock, trust):
    def read(name):
        return checked((trust/name).read_bytes(), lock['snapshot'][name], name)

    signed = read('InRelease')
    key = read('termux-autobuilds.gpg')
    # Cold assembly mounts the recipe read-only (ci/jail.sh) with no .work, so
    # scratch must come from the system temp dir (TMPDIR), never HERE/.work.
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp)/'key.gpg').write_bytes(key)
        result = subprocess.run(['gpgv', '--homedir', '.', '--keyring', './key.gpg',
                                 '--status-fd=1', '-'], input=signed, capture_output=True, cwd=tmp)
    valid = [s.split()[2] for s in result.stdout.splitlines() if s.startswith(b'[GNUPG:] VALIDSIG ')]
    require(result.returncode == 0 and valid == [SIGNER.encode()] and lock['fingerprint'] == SIGNER,
            'invalid Termux signature')
    body = signed.decode().split('\n\n', 1)[1].split('\n-----BEGIN PGP SIGNATURE-----', 1)[0]
    require('\nSuite: stable\n' in body and '\nComponents: main\n' in body, 'wrong suite')
    hashes = body.split('\nSHA256:\n', 1)[1].split('\nSHA512:', 1)[0].splitlines()
    packed = read('Packages.bz2')
    for filename in ('Packages.bz2', 'Packages'):
        raw = packed if filename.endswith('.bz2') else bz2.decompress(packed)
        name = 'main/binary-aarch64/' + filename
        matches = [s.split() for s in hashes if s.split()[-1:] == [name]]
        require(matches == [[sha(raw), str(len(raw)), name]], 'unsigned index: ' + name)
    return raw.decode().strip().split('\n\n')


def check_control(pkg, name, row):
    for field, key in [('Version', 'version'), ('Architecture', 'architecture'),
                       ('Depends', 'depends'), ('Pre-Depends', 'pre_depends')]:
        require(row.get(field, '') == pkg[key], name + ' ' + field)
    require(row['Package'] == name, 'package identity')


def authenticated_lock(base=HERE):
    # The recipe pins the *entire* reviewed lock, including the external npm
    # artifact and extraction policy. Independently prove the signed APT chain.
    raw = (base/'node.lock.json').read_bytes()
    require(sha(raw) == LOCK_SHA256, 'unexpected Node lock')
    lock = json.loads(raw)
    packages = lock['packages']
    rows = {}
    for block in signed_packages(lock, base/'trust/node'):
        name = block.partition('\n')[0].removeprefix('Package: ')
        if name in packages:
            require(name not in rows, 'ambiguous package: ' + name)
            rows[name] = fields(block)
    pending = ['nodejs']
    seen = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        require(name in rows, 'missing dependency: ' + name)
        row, pkg = rows[name], packages[name]
        check_control(pkg, name, row)
        require(pkg['architecture'] in ('aarch64', 'all') and pkg['filename'] == row['Filename']
                and pkg['url'] == REPO + row['Filename'] and pkg['sha256'] == row['SHA256']
                and str(pkg['size']) == row['Size'], 'package pin: ' + name)
        seen.add(name)
        for key in ('Depends', 'Pre-Depends'):
            if key in row:
                # No alternatives or versioned relationships in this closure.
                pending.extend(row[key].split(', '))
    require(seen == set(packages), 'unreachable package')
    return lock


def cached(store, name, record):
    path = store/record['sha256']
    require(not path.is_symlink() and path.is_file() and path.stat().st_size == record['size'],
            'integrity: ' + name)
    return checked(path.read_bytes(), record, name)


def download(store, name, record):
    # Keep transport retries separate from the single alternate GET. Neither
    # endpoint follows redirects or inherits credentials from curlrc.
    curl = ['curl', '-q', '-fsS', '--proto', '=https', '--max-time', '180',
            '--max-filesize', str(record['size']), '-w', '%{http_code}']
    for attempt in range(3):
        result = subprocess.run(curl + [record['url']], capture_output=True)
        if result.returncode not in (18, 28, 35, 52, 56):
            break
    if result.returncode == 22 and result.stdout in (b'500', b'502', b'503', b'504'):
        pin = re.fullmatch(r'https://raw\.githubusercontent\.com/termux/termux-packages/'
                           r'([0-9a-f]{40})/packages/termux-licenses/LICENSES/'
                           r'([A-Za-z0-9.-]+(?:%20[A-Za-z0-9.-]+)*)\.txt', record['url'])
        if pin and name == 'notice:' + pin[2].replace('%20', ' '):
            api = ('https://api.github.com/repos/termux/termux-packages/contents/'
                   f'packages/termux-licenses/LICENSES/{pin[2]}.txt?ref={pin[1]}')
            result = subprocess.run(curl + ['-H', 'Accept: application/vnd.github.raw+json', api],
                                    capture_output=True)
    require(result.returncode == 0 and result.stdout.endswith(b'200'),
            f'fetch: {name}, curl={result.returncode} HTTP={result.stdout[-3:]!r}')
    raw = checked(result.stdout[:-3], record, name)
    with tempfile.TemporaryDirectory(dir=store) as tmp:
        path = Path(tmp)/'verified'
        path.write_bytes(raw)
        os.link(path, store/record['sha256'])  # publish without replacing existing bytes


def fetch(store, lock):
    store.mkdir(parents=True, exist_ok=True)
    missing = []
    items = dict(lock['packages'], npm=lock['npm'])
    items.update({'notice:'+k: v for k, v in lock['notice_sources'].items()})
    for name, rec in items.items():
        if os.path.lexists(store/rec['sha256']):
            cached(store, name, rec)
        else:
            missing.append((name, rec))
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(download, store, name, rec) for name, rec in missing]
        for future in futures:
            future.result()
    return {name: sha(cached(store, name, rec)) for name, rec in items.items()}


SYSTEM = {'libc.so', 'libm.so', 'libdl.so'}


def dynamic(path):
    out = subprocess.check_output(['readelf', '-W', '-d', '-l', path], text=True,
                                  env={**os.environ, 'LC_ALL': 'C'})
    tags = re.findall(r'\((NEEDED|SONAME|RUNPATH|RPATH)\).*?\[([^\]]*)\]', out)
    interpreter = re.findall(r'\[Requesting program interpreter: ([^\]]+)\]', out)
    require(interpreter == (['/system/bin/linker64'] if path.name == 'node' else []), 'interpreter')
    return tags


def relocate(path, raw):
    require(raw[:6] == b'\x7fELF\x02\x01' and raw[16:20] == b'\x03\x00\xb7\x00', 'not AArch64 ET_DYN')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    tags = dynamic(path)
    name = path.name
    needed = [value for key, value in tags if key == 'NEEDED']
    soname = [value for key, value in tags if key == 'SONAME']
    require(soname == ([] if name in ('node', 'libsqlite3.so') else [name]), 'SONAME: ' + name)
    paths = [(key, value) for key, value in tags if key in ('RPATH', 'RUNPATH')]
    if name == 'libc++_shared.so':
        require(not paths and set(needed) == SYSTEM, 'unexpected libc++ dependencies')
        runpath = None
    else:
        # Exactly one NUL-terminated source slot AND the corresponding dynamic
        # tag, before and after. Never relocate unrelated prefix literals.
        old = PREFIX + '/lib'
        require(len(paths) == 1 and paths[0][0] == 'RUNPATH'
                and paths[0][1] in (old, old + ':' + old), 'unexpected RUNPATH: ' + name)
        before = paths[0][1].encode() + b'\0'
        runpath = '$ORIGIN/../lib' if name == 'node' else '$ORIGIN'
        require(raw.count(before) == 1 and len(runpath) < len(before), 'ambiguous RUNPATH slot')
        updated = raw.replace(before, runpath.encode().ljust(len(before), b'\0'), 1)
        path.write_bytes(updated)
        require(dynamic(path) == [(k, runpath if k == 'RUNPATH' else v) for k, v in tags],
                'dynamic metadata drift: ' + name)
    path.chmod(0o755 if name == 'node' else 0o644)
    return {'needed': needed, 'runpath': runpath, 'source': sha(raw), 'sha256': sha(path.read_bytes())}


def closure(images):
    seen = set()
    pending = ['node']
    while pending:
        name = pending.pop()
        if name in seen or name in SYSTEM:
            continue
        require(name in images, 'missing private provider: ' + name)
        seen.add(name)
        pending.extend(images[name]['needed'])
    require(seen == set(images) and len(seen) > 1, 'unused or empty private closure')


def regular(archive, member):
    item = archive.getmember(member)
    require(item.isreg(), 'not regular: ' + member)
    stream = archive.extractfile(item)
    require(stream is not None, 'missing: ' + member)
    return stream.read()


def stage_deb(prefix, name, pkg, raw, images, notices, texts):
    # Both invocations consume the same checked bytes. No -i, -x, tar.extract,
    # link creation, implicit member name -> output path or maintainer scripts.
    control = subprocess.check_output(['dpkg-deb', '--field', '-'], input=raw)
    check_control(pkg, name, fields(control.decode()))
    payload = subprocess.check_output(['dpkg-deb', '--fsys-tarfile', '-'], input=raw)
    with tarfile.open(mode='r:', fileobj=io.BytesIO(payload)) as archive:
        names = archive.getnames()
        require(len(set(names)) == len(names), 'duplicate member: ' + name)
        for target, spec in pkg.get('images', {}).items():
            source = regular(archive, '.' + PREFIX + '/' + spec['member'])
            require(target not in images and sha(source) == spec['sha256'], 'image: ' + target)
            path = prefix / ('bin' if target == 'node' else 'lib') / target
            images[target] = dict(relocate(path, source), package=name)
        if name == 'ca-certificates':
            ca = regular(archive, '.' + PREFIX + '/etc/tls/cert.pem')
            require(ca.count(b'-----BEGIN CERTIFICATE-----') > 1, 'empty CA store')
            (prefix/'etc/tls').mkdir(parents=True)
            (prefix/'etc/tls/cert.pem').write_bytes(ca)
        # Do not create dangling links into a different package's LICENSES.
        notice = 'share/doc/' + name + ('/LICENSE' if name == 'libicu' else '/copyright')
        member = archive.getmember('.' + PREFIX + '/' + notice)
        origin = 'deb'
        if member.issym():
            # Copy the exact central notice, never follow an archive link.
            key = pkg['license']
            require(key in texts and key != 'libicu' and member.linkname == '../../LICENSES/'+key+'.txt',
                    'unexpected license link: '+name)
            content, origin = texts[key], 'notice:'+key
        else:
            content = regular(archive, member.name)
            if content == b'404: Not Found':
                require(name == 'libicu' and pkg['version'] == '79.1', 'missing license: '+name)
                content, origin = texts['libicu'], 'notice:libicu'
        require(content.strip() and content != b'404: Not Found', 'invalid license: '+name)
        path = prefix/notice
        path.parent.mkdir(parents=True)
        path.write_bytes(content)
        notices[name] = {'file': notice, 'sha256': sha(content), 'bytes': len(content), 'source': origin}


def tree_digest(tree):
    # pm.store.tree_digest for these trees (no links or metadata exclusions).
    digest = hashlib.sha256()
    for file in sorted(tree.rglob('*'), key=lambda p: p.relative_to(tree).as_posix()):
        require(not file.is_symlink(), 'link in tool: ' + tree.name)
        if file.is_dir():
            continue
        require(file.is_file(), 'special file in tool: ' + tree.name)
        digest.update(file.relative_to(tree).as_posix().encode() + b'\0')
        digest.update(file.read_bytes())
    return digest.hexdigest()


def stage_pin(tool, rec, lock):
    pin = {'target': lock['target'], 'sha256': [rec['sha256']]}
    (tool/'.pm-stage-pin.json').write_text(json.dumps(pin, sort_keys=True) + '\n', encoding='utf8')


def npm_tree(tool, raw, lock, existing):
    # Existing M0 npm stays byte-for-byte intact. A fresh staging tree can
    # instead be populated from the same, independently pinned registry tar.
    package = tool/'lib/node_modules/npm'
    seen = set()
    with tarfile.open(mode='r:gz', fileobj=io.BytesIO(raw)) as archive:
        for item in archive:
            name = item.name
            require(name.startswith('package/') and not set(name.split('/')) & {'', '.', '..'}
                    and '\\' not in name and name not in seen and item.isreg(), 'invalid npm archive')
            seen.add(name)
            path = package/name[len('package/'):]
            stream = archive.extractfile(item)
            if stream is None:
                raise ValueError('missing npm member')
            content = stream.read()
            if existing:
                require(path.read_bytes() == content, 'npm file mismatch: ' + name)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
                path.chmod(0o755 if item.mode & 0o111 else 0o644)
    require(len(seen) == 1943 and {'package/bin/npm-cli.js', 'package/bin/npx-cli.js'} <= seen,
            'incomplete npm')
    meta = json.loads((package/'package.json').read_bytes())
    require(meta['name'] == 'npm' and meta['version'] == lock['npm']['version']
            and meta['license'] == lock['npm']['license'], 'unexpected npm')
    if not existing:
        stage_pin(tool, lock['npm'], lock)


def preflight(root, store, lock):
    require(root.is_dir() and not root.is_symlink() and (root/'tools').is_dir()
            and not (root/'tools').is_symlink() and not (root/'bin').is_symlink()
            and (not (root/'bin').exists() or (root/'bin').is_dir()), 'unsafe candidate')
    require(not root.resolve().is_relative_to(store.resolve()) and
            not store.resolve().is_relative_to(root.resolve()), 'store overlaps candidate')
    for name in ('node_probe.cjs', 'bin/node', 'bin/npm', 'bin/npx'):
        require(not os.path.lexists(root/name), 'occupied: ' + name)
    for name, rec in [('node', lock['replaces']), ('npm', lock['npm'])]:
        tool = root/'tools'/name
        if os.path.lexists(tool):
            require(not tool.is_symlink() and tool.is_dir() and tree_digest(tool) == rec['digest'],
                    'unexpected existing tool: ' + name)


def publish(root, tmp, paths):
    # Single-writer offline candidate only. Roll back a failed rename. Never
    # remove a backup if rollback itself failed.
    previous = tmp/'previous'
    old = root/'tools/node'
    moved = []
    try:
        if old.exists():
            old.rename(previous)
        for rel in paths:
            require(not os.path.lexists(root/rel), 'occupied: ' + rel)
            (tmp/rel).rename(root/rel)
            moved.append(rel)
    except BaseException:
        for rel in reversed(moved):
            (root/rel).rename(tmp/rel)
        if previous.exists():
            previous.rename(old)
        raise


def entrypoints(tmp):
    (tmp/'bin').mkdir()
    # Embed the recipe's shell preflight; no runtime dependency on hermes-ft.
    guard, _ = (HERE/'hermes-ft').read_text(encoding='utf-8').split('# End shared page guard\n')
    script = guard + '''unset NODE_OPTIONS NODE_PATH NODE_ICU_DATA NODE_TLS_REJECT_UNAUTHORIZED
unset OPENSSL_CONF OPENSSL_MODULES SSL_CERT_DIR SSL_CERT_FILE NODE_USE_SYSTEM_CA NODE_V8_COVERAGE
unset PYTHONHOME PYTHONPATH VIRTUAL_ENV
root=$(CDPATH='' cd -P -- "${0%/*}/.." && pwd)
export PREFIX=/data/data/com.termux/files/usr
private="$root/tools/node$PREFIX"
cli_bin="$root/tools/npm/lib/node_modules/npm/bin"
search="$root/bin"
# npm 12 sets the same CLI and private Node paths for npm run and npx.
# Recreate only its project-to-parent .bin entries, never split or eval PATH.
lifecycle_bins() {
  [ -n "${npm_lifecycle_event-}" ] && [ "${npm_execpath-}" = "$cli_bin/npm-cli.js" ] &&
    [ "${npm_node_execpath-}" = "$private/bin/node" ] || return 0
  case ${npm_package_json-} in
    *:*|*//*|*/./*|*/../*|*'*'*|*'?'*|*'['*|*[[:cntrl:]]*) return 0 ;;
    /*/package.json) dir=${npm_package_json%/*} ;;
    *) return 0 ;;
  esac
  while [ -n "$dir" ]; do
    candidate="$dir/node_modules/.bin"
    case ":${PATH-}:" in
      *":$candidate:"*)
        if [ -d "$candidate" ] && [ "$(CDPATH='' cd -P -- "$candidate" 2>/dev/null && pwd)" = "$candidate" ]; then
          search="$search:$candidate"
        fi ;;
    esac
    dir=${dir%/*}
  done
}
export HERMES_NODE="$root/bin/node" NODE_EXTRA_CA_CERTS="$private/etc/tls/cert.pem"
case ${0##*/} in
  npm|npx)
    case ${HFT_HOME-} in /*) ;; *) echo 'absolute HFT_HOME required' >&2; exit 2;; esac
    unset NPM_CONFIG_USERCONFIG NPM_CONFIG_GLOBALCONFIG NPM_CONFIG_CACHE NPM_CONFIG_PREFIX
    export npm_config_cache="$HFT_HOME/npm-cache" npm_config_prefix="$HFT_HOME/npm-prefix"
    export npm_config_userconfig="$HFT_HOME/npmrc" npm_config_globalconfig="$HFT_HOME/npm-globalrc"
    export npm_config_script_shell="$PREFIX/bin/sh" npm_config_update_notifier=false
    set -- "$cli_bin/${0##*/}-cli.js" "$@" ;;
  node) lifecycle_bins ;;
  *) exit 2 ;;
esac
export PATH="$search:$PREFIX/bin:/system/bin"
exec "$private/bin/node" --use-bundled-ca --openssl-config=/dev/null "$@"
'''
    for cmd in ('node', 'npm', 'npx'):
        path = tmp/'bin'/cmd
        path.write_bytes(script.encode())
        path.chmod(0o755)
    shutil.copyfile(HERE/'node_probe.cjs', tmp/'node_probe.cjs')


def install(store, root, lock):
    preflight(root, store, lock)
    blobs = {name: cached(store, name, rec) for name, rec in dict(lock['packages'], npm=lock['npm']).items()}
    texts = {key: cached(store, 'notice:'+key, item) for key, item in lock['notice_sources'].items()}
    tmp = Path(tempfile.mkdtemp(prefix='.node-', dir=root))
    success = False
    try:
        node = tmp/'tools/node'
        prefix = node/PREFIX.lstrip('/')
        images, notices = {}, {}
        for name, pkg in lock['packages'].items():
            stage_deb(prefix, name, pkg, blobs[name], images, notices, texts)
        closure(images)
        stage_pin(node, lock['packages']['nodejs'], lock)
        paths = ['tools/node']
        existing = (root/'tools/npm').is_dir()
        npm = (root if existing else tmp)/'tools/npm'
        npm_tree(npm, blobs['npm'], lock, existing)
        if not existing:
            paths.append('tools/npm')
        entrypoints(tmp)
        paths.append('node_probe.cjs')
        paths.extend(['bin/node', 'bin/npm', 'bin/npx'] if (root/'bin').exists() else ['bin'])
        result = {'images': images, 'notices': notices}
        for tool, rec in [(node, lock['packages']['nodejs']), (npm, lock['npm'])]:
            result[tool.name] = {'entry': tool.name, 'version': rec['version'], 'target': lock['target'],
                                 'artifacts': [rec['sha256']], 'digest': tree_digest(tool)}
        publish(root, tmp, paths)
        success = True
        return result
    finally:
        if success or not (tmp/'previous').exists():
            shutil.rmtree(tmp)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(required=True, dest='command')
    sub.add_parser('fetch').add_argument('store', type=Path)
    inst = sub.add_parser('install')
    inst.add_argument('store', type=Path)
    inst.add_argument('root', type=Path)
    args = parser.parse_args()
    lock = authenticated_lock()
    result = fetch(args.store, lock) if args.command == 'fetch' else install(args.store, args.root, lock)
    print(json.dumps({'command': args.command, 'signer': SIGNER, 'result': result}, sort_keys=True))


if __name__ == '__main__':
    main()
