"""Host-side M1 gates. Raw probe output and audit details stay on the runner."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import zipfile

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from recipe import P, SITE, require
from verify_inputs import NATIVE, check_native, check_web, native_names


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


def staged(work, head):
    root = work/'first/runtime'
    native = work/'build/native'
    check_web(root, head)
    inputs = digest(work/'inputs/manifest.json')
    check_native(native, head, inputs)
    from m1_python import replay_extension
    from verify_inputs import elf_text
    proof = report(root/'assembly.json')
    require(proof['recipe']['head'] == head and proof['inputs_sha256'] == inputs
            and proof['kit_sha256'] == digest(work/'kit/manifest.json')
            and proof['build_sha256'] == digest(native/'build.json') == digest(root/'build.json')
            and proof['webapp_sha256'] == digest(root/'webapp.json'), 'foreign assembly')
    for name in native_names():
        package = name.split('-', 1)[0].replace('_', '-')
        member = NATIVE[package][1]
        path = root/SITE/member
        require(path.resolve(strict=True) == path.absolute() and path.stat().st_nlink == 1,
                'linked native extension')
        with zipfile.ZipFile(native/name) as wheel:
            original = wheel.read(member)
        # A pinned input and a self-consistent receipt are not enough: reproduce
        # the exact post-patchelf file, including all non-executable data.
        expected = replay_extension(member, original)
        require(path.read_bytes() == expected and elf_text(original) == elf_text(expected),
                'changed native extension')
        require(proof['relocated_images'][member] == {'sha256': digest(path), 'text_sha256': elf_text(expected)},
                'wrong relocated image proof')
        recorded = [w for w in proof['wheels'] if w['wheel'] == name]
        require(recorded == [{'wheel': name, 'sha256': digest(native/name),
                              'images': {member: hashlib.sha256(original).hexdigest()}}], 'wrong wheel proof')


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
    report(out/'children.json')
    report(out/'node-offline.json', 'offline')


def receipt(work, out, head, run, attempt):
    require(re.fullmatch('[0-9a-f]{40}', head) and all(re.fullmatch('[1-9][0-9]*', n) for n in (run, attempt)),
            'wrong run identity')
    offline(out)
    report(out/'node-online.json', 'online')
    report(out/'audit.json')
    tree = report(out/'compare.json')
    require(tree == report(out/'roundtrip.json') and tree['entries'] > 1
            and re.fullmatch('[a-f0-9]{64}', tree['tree_sha256']), 'inconsistent candidate')
    # Only explicit identities, fixed labels and computed hashes may leave this job.
    files = {'kit': work/'kit/manifest.json', 'inputs': work/'inputs/manifest.json',
             'native': work/'build/native/build.json', 'webapp': work/'web/webapp.json',
             'archive': out/'hermes-ft-aarch64.tar.gz', 'audit': out/'audit.json',
             'imports': out/'imports.json', 'children': out/'children.json',
             'node_offline': out/'node-offline.json', 'node_online': out/'node-online.json'}
    return {'schema': 1, 'scope': 'arm64-bionic-container-only', 'head': head, 'run': run, 'attempt': attempt,
            'upstream': P['upstream'], 'psutil': P['psutil'], 'tree_sha256': tree['tree_sha256'],
            'sha256': {key: digest(path) for key, path in files.items()}}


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
