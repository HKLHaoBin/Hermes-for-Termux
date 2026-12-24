"""Host-side M1 gates. Raw probe output and audit details stay on the runner."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from offline import check_seal, identity, read_seal
from recipe import P, SITE, require, sha
from verify_inputs import NATIVE, check_native, check_web, native_names, wheel_files


def digest(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size > 0, 'missing evidence')
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def report(path, mode=None):
    value = json.loads(path.read_bytes())
    require(isinstance(value, dict) and value and value.get('ok', True) is True
            and value.get('success', True) is True and (mode is None or value.get('mode', mode) == mode),
            'invalid probe output')
    return value


def sealed_handoff(work, out, meta):
    # Only the single checksum retained by cold.sh can authorize this KIT.
    checksum = out/'kit.sha256'
    require(checksum.is_file() and checksum.resolve() == checksum.absolute()
            and checksum.stat().st_nlink == 1, 'missing KIT checksum')
    match = re.fullmatch(rb'([0-9a-f]{64})  \.work/kit/manifest\.json\n', checksum.read_bytes())
    if match is None:
        raise ValueError('invalid KIT checksum')
    seal = match[1].decode('ascii')
    kit = work/'kit'
    check_seal(kit, seal, meta)
    entries = json.loads(read_seal(kit, seal))['entries']

    def bound(path, key, error):
        expected = entries[key][1]
        require(path.resolve() == path.absolute() and path.stat().st_nlink == 1
                and digest(path) == expected, error)
        return expected

    native = work/'build/native'
    inputs = bound(work/'inputs/manifest.json', 'inputs/manifest.json', 'native input manifest mismatch')
    web = bound(work/'web/webapp.json', 'web/webapp.json', 'Webapp differs from KIT')
    build = bound(native/'build.json', 'native/build.json', 'native differs from KIT')
    wheels = {name: bound(native/name, 'native/'+name, 'native differs from KIT') for name in native_names()}
    return {'kit': seal, 'inputs': inputs, 'native': build, 'webapp': web}, wheels


def staged(work, head):
    root = work/'first/runtime'
    meta = identity(head)
    hashes, wheels = sealed_handoff(work, work.parent/'out', meta)
    check_web(root, head)
    check_native(work/'build/native', head, hashes['inputs'])
    from m1_python import replay_extension
    from verify_inputs import elf_text
    proof = report(root/'assembly.json')
    require(proof['recipe'] == meta and proof['inputs_sha256'] == hashes['inputs']
            and proof['kit_sha256'] == hashes['kit']
            and proof['build_sha256'] == hashes['native'] == digest(root/'build.json')
            and proof['webapp_sha256'] == hashes['webapp'] == digest(root/'webapp.json'), 'foreign assembly')
    for name, wheel_hash in wheels.items():
        package = name.split('-', 1)[0].replace('_', '-')
        member = NATIVE[package][1]
        path = root/SITE/member
        require(path.resolve(strict=True) == path.absolute() and path.stat().st_nlink == 1,
                'linked native extension')
        raw = (work/'kit/native'/name).read_bytes()
        require(sha(raw) == wheel_hash, 'sealed wheel changed')
        original = wheel_files(name, raw)[member]
        # A pinned input and a self-consistent receipt are not enough: reproduce
        # the exact post-patchelf file, including all non-executable data.
        expected = replay_extension(member, original)
        require(path.read_bytes() == expected and elf_text(original) == elf_text(expected),
                'changed native extension')
        require(proof['relocated_images'][member] == {'sha256': digest(path), 'text_sha256': elf_text(expected)},
                'wrong relocated image proof')
        recorded = [w for w in proof['wheels'] if w['wheel'] == name]
        require(recorded == [{'wheel': name, 'sha256': wheel_hash,
                              'images': {member: sha(original)}}], 'wrong wheel proof')


PREFIX = 'data/data/com.termux/files/usr/'
NODE = 'tools/node/'+PREFIX
FFMPEG = 'tools/ffmpeg/'+PREFIX
NODE_LIBS = {NODE+'lib/'+name for name in (
    'libz.so.1', 'libcares.so', 'libsqlite3.so', 'libffi.so', 'libcrypto.so.4', 'libssl.so.4',
    'libicui18n.so.79', 'libicuuc.so.79', 'libicudata.so.79', 'libc++_shared.so')}


def node_report(path, mode):
    data = report(path, mode)
    require(data['ok'] is True and data['mode'] == mode and data['node'] == 'v26.15.1'
            and data['arch'] == 'arm64' and data['platform'] == 'android'
            and data['npm'] == data['npx'] == '12.2.2'
            and data['local'] == ['npm run smoke', 'npx hft-local'], 'wrong Node tools')
    mapped = data['maps']['private']
    require(data['maps']['libc'] == 'image' and len(mapped) == len(NODE_LIBS)+1
            and set(mapped) == NODE_LIBS | {NODE+'bin/node'}, 'wrong Node mappings')
    if mode == 'offline':
        require(data['network'] is None, 'unexpected online evidence')
    return data


def child_report(path):
    data = report(path)
    require(data['tools'] == ['rg', 'uv', 'ffprobe'] and data['gateway'] == 'module-help'
            and data['external_shell'] == 'verified' and data['node_version'] == 'v26.15.1'
            and data['internal']['version'] == '3.14.6'
            and data['internal']['imports'] == ['array', 'ssl', 'sqlite3', 'anydoc'], 'incomplete child probe')
    external = data['external_python']
    require(external == {'status': 'not-installed'} or (external['status'] == 'verified'
            and external['imports'] == ['array', 'ssl', 'sqlite3']), 'invalid external Python result')
    require({NODE+'lib/libcrypto.so.4', NODE+'lib/libssl.so.4'} <= set(data['node']) <= NODE_LIBS,
            'wrong child Node mappings')
    for lib in (FFMPEG+'lib/libavcodec.so.', FFMPEG+'lib/libavformat.so.', 'runtime-libs/lib/libz.so'):
        require(any(p.startswith(lib) for p in data['ffmpeg']), 'incomplete FFmpeg mappings')
    return data


def offline(out):
    data = report(out/'imports.json')
    installed = {k: v[1] for k, v in P['dependencies'].items()}
    require(data['arch'] == 'aarch64' and data['platform'] == 'android' and data['bionic'] == P['termux_libc']
            and data['upstream'] == P['upstream'] and data['psutil_source'] == P['psutil'], 'wrong runtime')
    require(data['installed'] == installed and len(installed) == 75 and data['modules'].keys() == installed.keys()
            and {'integer coercion', 'CSV to Markdown', 'libheif_info', 'process RSS'} <= set(data['functional']),
            'incomplete runtime probe')
    require(data['venv'] == '/isolated/work/hft test/venv' and data['pm_state'] == data['home']+'/install-state'
            and data['home'] == '/data/data/com.termux/files/home/.hermes-ft', 'unisolated runtime')
    require(re.search(r'(?<![\d.])v?'+re.escape(P['tag'][1:])+r'(?![\d.])', (out/'version.txt').read_text())
            and '--no-open' in (out/'webapp-help.txt').read_text(), 'wrong CLI or Webapp')
    child_report(out/'children.json')
    node_report(out/'node-offline.json', 'offline')


def receipt(work, out, head, run, attempt):
    require(re.fullmatch('[0-9a-f]{40}', head) and all(re.fullmatch('[1-9][0-9]*', n) for n in (run, attempt)),
            'wrong run identity')
    offline(out)
    online = node_report(out/'node-online.json', 'online')['network']
    require(online['host'] == 'registry.npmjs.org'
            and all(type(online['dns'][k]) is int and online['dns'][k] > 0 for k in ('lookup', 'resolve4'))
            and online['tls']['protocol'] in ('TLSv1.2', 'TLSv1.3')
            and online['tls']['authorized'] is True and online['tls']['wrongNameRejected'] is True,
            'incomplete DNS or TLS evidence')
    audit = report(out/'audit.json', 'check')
    require(audit['ok'] is True and audit['mode'] == 'check' and not audit['errors']
            and audit['page_scope'] in ('4K-only', '16K-static-only')
            and re.fullmatch(r'runtime-r[0-9]+-[0-9a-f]{64}', audit['revision'])
            and type(audit['release_ready']) is bool, 'wrong audit status')
    before = report(work/'before.json')
    after = report(out/'installed.json')
    target = {key: row[1] for key, row in P['dependencies'].items()}
    require(before['ok'] is True and not before['errors'] and before['upstream'] == P['upstream']
            and before['git_tree'] == P['psutil_tree'] and before['runtime_checked'] is False
            and before['installed'] == {} and before['distributions'].keys() == target.keys()
            and after == dict(before, runtime_checked=True, installed=after['installed'])
            and {n: row['version'] for n, row in after['installed'].items()} == target,
            'installed dependency evidence differs from signed input resolution')
    tree = report(out/'compare.json')
    require(tree == report(out/'roundtrip.json') and tree['entries'] > 1
            and re.fullmatch('[a-f0-9]{64}', tree['tree_sha256']), 'inconsistent candidate')
    # Only explicit identities, fixed labels and computed hashes may leave this job.
    hashes, _ = sealed_handoff(work, out, identity(head))
    files = {'before': work/'before.json', 'installed': out/'installed.json',
             'archive': out/'hermes-ft-aarch64.tar.gz', 'audit': out/'audit.json',
             'imports': out/'imports.json', 'children': out/'children.json',
             'node_offline': out/'node-offline.json', 'node_online': out/'node-online.json'}
    return {'schema': 1, 'scope': 'arm64-bionic-container-only', 'head': head, 'run': run, 'attempt': attempt,
            'upstream': P['upstream'], 'psutil': P['psutil'], 'tree_sha256': tree['tree_sha256'],
            'revision': audit['revision'], 'page_scope': audit['page_scope'], 'release_ready': audit['release_ready'],
            'sha256': hashes | {key: digest(path) for key, path in files.items()}}


if __name__ == '__main__':
    work, out = Path('.work'), Path('out')
    command, = sys.argv[1:]
    if command == 'staged':
        staged(work, os.environ['GITHUB_SHA'])
    elif command == 'offline':
        offline(out)
    elif command == 'receipt':
        data = receipt(work, out, os.environ['GITHUB_SHA'], os.environ['GITHUB_RUN_ID'], os.environ['GITHUB_RUN_ATTEMPT'])
        with (out/'receipt.json').open('x', encoding='utf-8') as stream:
            json.dump(data, stream, sort_keys=True, indent=2)
            stream.write('\n')
    else:
        sys.exit('expected staged, offline or receipt')
