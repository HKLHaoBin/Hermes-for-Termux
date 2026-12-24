"""Finalize a verified, private staging tree with its own pinned Agent PM.

Invoked by offline.py with -I -S -B, not a verifier for arbitrary third-party trees.
No target binary, package installer or dependency from the new venv is executed.
"""
import json
import os
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from recipe import P, SITE, check_stamp, require, sha
from verify_inputs import elf_text

TARGET = 'linux-arm64-bionic'
NODE = {'url': 'https://packages.termux.dev/apt/termux-main/pool/main/n/nodejs/nodejs_26.15.1_aarch64.deb',
        'sha256': 'bd130fc00e08c570b8e4f0041b884fc949e359ce259981417a954588e27f94c5'}
TOOLS = ('ffmpeg', 'node', 'npm', 'python', 'ripgrep', 'uv')
PYTHON = 'tools/python/data/data/com.termux/files/usr/bin/python3.14'
# Executable sections survive RUNPATH edits. Sources: the SHA-pinned nodejs
# deb above and the other four entry ELFs from the signed donor in pins.json.
CODE = {
    'node': ('node', '26.15.1', '408466bf34f8886f494d84dbf87d1fb1348d85126a78daf55bd0fff65f17a992'),
    'ffmpeg': ('ffmpeg', '8.1.3', '049b4923d301ad64330446ce0f4f7a7176966b3b8ad48980e4896785e6d73190'),
    'python': ('python3.14', '3.14.6-1', '3628fde92e32c87abcc6f97958eb2558fbbeccf5f55c8ad6c9cef7927ff71e9c'),
    'ripgrep': ('rg', '15.2.0', '34243118da8ebcb22fb51bd8707499aec5bd29c9090855fa8de48489dc258b5e'),
    'uv': ('uv', '0.12.23', '5f0c10b0ad9ad9e35db5dbffd6665ab2637af9c415d9538d390d98aa75d658a9'),
}


def check_binaries(root):
    records = {}
    for name, (exe, version, expected) in CODE.items():
        candidates = []
        for path in (root/'tools'/name).rglob(exe+'*'):
            if path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
                continue
            with path.open('rb') as stream:
                if stream.read(4) == b'\x7fELF' and path.name in (exe, exe+'.real'):
                    candidates.append(path)
        require(len(candidates) == 1, 'missing or ambiguous executable: '+name)
        path, = candidates
        raw = path.read_bytes()
        require(elf_text(raw) == expected, 'wrong executable code: '+name)
        records[name] = {'path': path.relative_to(root).as_posix(), 'sha256': sha(raw),
                         'text_sha256': expected, 'source_version': version}
    manifests = [p for p in (root/'tools/npm').rglob('package.json')
                 if (p.parent/'bin/npm-cli.js').is_file() and (p.parent/'bin/npx-cli.js').is_file()]
    require(len(manifests) == 1, 'npm CLI layout')
    npm, = manifests
    data = json.loads(npm.read_bytes())
    require((data['name'], data['version']) == ('npm', '12.2.2'), 'npm identity')
    records['npm'] = {'path': npm.relative_to(root).as_posix(), 'sha256': sha(npm.read_bytes()),
                      'source_version': data['version']}
    return records


def overlay(app):
    # Only the staged Bionic selector changes. Preserve the original Git lock
    # identity in pins.json and carry the derived lock hash in the proof.
    path = app/'pm/lock.json'
    raw = path.read_bytes()
    require(sha(raw) == P['inputs']['pm/lock.json'], 'unverified PM lock')
    data = json.loads(raw)
    node = data['packages']['node']
    require(node['version'] == '26.15.1', 'unexpected Node version')
    node['artifacts'][TARGET] = NODE
    path.write_text(json.dumps(data, sort_keys=True, indent=2)+'\n', encoding='utf-8')


def finalize(root):
    app, tools, venv = root/'app', root/'tools', root/'venv'
    require(sha((app/'pm/lock.json').read_bytes()) == P['inputs']['pm/lock.json'], 'unverified PM lock')
    binaries = check_binaries(root)
    check_stamp(app)
    overlay(app)
    sys.path.insert(0, str(app))
    from pm import environments as pm, paths
    from pm.lock import Facts, Lockfile
    from pm.store import tree_digest

    require(paths.repo_root() == app and paths.install_stamp_path(app) == app/'install-stamp.json'
            and pm.payload_root(app) == root and pm.payload_command_dir(app) == root
            and pm.committed_venv(app) == venv and pm.project_python(app) == venv/'bin/python'
            and pm.site_packages(venv) == root/SITE and paths.store_root() == tools
            and paths.facts_path() == tools/'facts.json', 'PM payload selection')
    require(paths.writable_store_root().is_relative_to(Path(os.environ['HOME']))
            and pm.install_state_dir(app) == Path(os.environ['HERMES_INSTALL_STATE_DIR']), 'PM writable state')
    manifest = json.loads((root/'manifest.json').read_bytes())
    runtime = manifest['runtime']
    require(manifest['target'] == TARGET and runtime['storePython'] == PYTHON
            and runtime['commands']['hermes'] == 'hermes-ft' and runtime['sitePackages'] == SITE.rstrip('/')
            and all((venv/'bin'/name).resolve(strict=True) == (root/PYTHON).resolve(strict=True)
                    for name in ('python', 'python3', 'python3.14')), 'PM runtime layout')
    lock = Lockfile(paths.lockfile_path())
    data = json.loads(paths.facts_path().read_bytes())
    facts = data['packages']
    require(data['schema'] == 1 and set(facts) == set(TOOLS), 'PM tool set')
    # The verified replacement no longer belongs to the donor's installation.
    facts['node'] = {'entry': 'node', 'target': TARGET, 'version': lock.version('node'),
                     'artifacts': [NODE['sha256']], 'env': {'PATH': ['{{store}}/../bin']}}
    for name in TOOLS:
        require(facts[name]['entry'] == name, 'PM tool entry: '+name)
        facts[name].pop('owners', None)
    paths.facts_path().write_text(json.dumps(data, sort_keys=True)+'\n', encoding='utf-8')
    installed = Facts(paths.facts_path(), strict=True)
    require(installed.refresh_digests(tools) == len(TOOLS), 'PM tool count')
    installed.reload()
    result = {}
    for name in TOOLS:
        artifacts = [artifact['sha256'] for artifact in lock.artifacts(name, TARGET)]
        version = lock.version(name)
        require(artifacts and version and installed.installed(name, version, tools, (TARGET, artifacts)),
                'PM tool identity: '+name)
        digest = tree_digest(tools/name)
        require((installed.get(name) or {}).get('digest') == digest, 'PM tool digest: '+name)
        result[name] = {**binaries[name], 'pm_version': version, 'artifacts': artifacts, 'tree_sha256': digest}
    return {'tools': result, 'target': TARGET, 'pm_lock_sha256': sha(paths.lockfile_path().read_bytes()),
            'facts_sha256': sha(paths.facts_path().read_bytes()), 'stamp_sha256': sha((app/'install-stamp.json').read_bytes())}


if __name__ == '__main__':
    print(json.dumps(finalize(Path(sys.argv[1]).resolve()), sort_keys=True))
