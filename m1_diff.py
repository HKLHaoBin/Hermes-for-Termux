"""Offline, read-only analysis of the pinned Termux Python closure."""
import argparse
import base64
from collections import Counter
import csv
from email.parser import BytesParser
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from urllib.parse import urlsplit
import zipfile

import recipe
from m1_inputs import checked_blob, fingerprint, inventory, runtime_directory, sha
from packaging.markers import Marker
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name as canon

AGENT = 'hermes-agent'
PYTHON = '3.14.6'
PSUTIL = 'https://github.com/giampaolo/psutil.git'


def environment(system):
    return dict(implementation_name='cpython', implementation_version=PYTHON,
                python_full_version=PYTHON, python_version='3.14', os_name='posix',
                platform_machine='aarch64', platform_python_implementation='CPython',
                platform_release='', platform_version='', sys_platform='android',
                platform_system=system, extra='')


class Mismatch(ValueError):
    """Only codes and known public names, never raw metadata, paths or URLs."""


def check(condition, code):
    if not condition:
        raise Mismatch(code)


def read(store, item):
    try:
        return checked_blob(store, item)
    except (ValueError, OSError) as exc:
        raise Mismatch('missing_input' if not (store / item['sha256']).is_file()
                       else 'corrupt_input') from exc


def active(markers, env):
    return not markers or any(Marker(m).evaluate(env) for m in markers)


def walk(edges, env):
    pending = [(AGENT, ''), (AGENT, 'acp')]
    seen = set()
    graph = {}
    while pending:
        name, extra = pending.pop()
        if (name, extra) in seen:
            continue
        seen.add((name, extra))
        targets = graph.setdefault(name, set())
        for dest, extras in edges(name, extra, dict(env, extra=extra)):
            targets.add(dest)
            pending.append((dest, ''))
            pending.extend((dest, canon(x)) for x in extras)
    return {name: sorted(v) for name, v in graph.items()}, sorted(seen)


def resolve(project, uv, metadata, system):
    """Follow uv's resolution forks and Requires-Dist independently to a fixed point."""
    env = environment(system)
    for obj in (project, uv):
        check(SpecifierSet(obj.get('requires-python', '')).contains(PYTHON), 'project_python_range')
    check(active(uv.get('supported-markers'), env) and active(uv.get('resolution-markers'), env),
          'unsupported_platform')
    candidates = {}
    for row in uv['package']:
        if active(row.get('resolution-markers'), env):
            candidates.setdefault(canon(row['name']), []).append(row)
    selected = {}

    def select(name, edge):
        matches = [q for q in candidates.get(name, []) if all(
            q.get(k) == edge[k] for k in ('source', 'version') if k in edge)]
        check(len(matches) == 1, 'missing_or_ambiguous_lock_entry')
        check(selected.setdefault(name, matches[0]) == matches[0], 'conflicting_lock_entry')

    select(AGENT, {'version': project['version'], 'source': {'editable': '.'}})

    def locked(name, extra, scope):
        row = selected[name]
        edges = (row.get('optional-dependencies', {}).get(extra, []) if extra
                 else row.get('dependencies', []))
        for edge in edges:
            if 'marker' not in edge or Marker(edge['marker']).evaluate(scope):
                dest = canon(edge['name'])
                select(dest, edge)
                yield dest, edge.get('extra', [])

    git = {}

    def declared(name, extra, scope):
        if name == AGENT:
            reqs = project['optional-dependencies'][extra] if extra else project['dependencies']
        else:
            check(name in metadata, 'missing_metadata')
            reqs = metadata[name]['requirements']
        for raw in reqs:
            req = Requirement(raw)
            if not req.marker or req.marker.evaluate(scope):
                dest = canon(req.name)
                check(dest in selected, 'dependency_graph_mismatch')
                row = selected[dest]
                check(req.specifier.contains(row['version'], prereleases=True), 'dependency_range')
                if req.url:
                    commit = req.url.split('@')[-1]
                    check(dest == 'psutil' and re.fullmatch('[0-9a-f]{40}', commit)
                          and req.url == f'git+{PSUTIL}@{commit}' and row['source'] == {
                              'git': f'{PSUTIL}?rev={commit}#{commit}'}, 'unknown_git_source')
                    git[dest] = commit
                yield dest, req.extras

    locked_graph = walk(locked, env)
    graph, scopes = walk(declared, env)
    check((graph, scopes) == locked_graph, 'dependency_graph_mismatch')
    roots = graph.pop(AGENT)
    for name in graph:
        check(selected[name]['version'] == metadata[name]['version'], 'metadata_version')
        check(SpecifierSet(metadata[name].get('python', '')).contains(PYTHON), 'package_python_range')
        check(name in git or selected[name]['source'] == {'registry': 'https://pypi.org/simple'},
              'unbound_lock_source')
    return {'roots': roots, 'dependencies': graph, 'git': git,
            'extras': [[n, x] for n, x in scopes if x],
            'versions': {n: selected[n]['version'] for n in graph}}


def parse_metadata(raw):
    msg = BytesParser().parsebytes(raw, headersonly=True)
    check(not msg.defects and len(msg.get_all('Name', [])) == len(msg.get_all('Version', [])) == 1
          and len(msg.get_all('Requires-Python', [])) <= 1, 'ambiguous_metadata')
    return canon(msg['Name']), dict(version=msg['Version'], python=msg.get('Requires-Python', ''),
                                    requirements=msg.get_all('Requires-Dist', []), sha256=sha(raw))


def signed_index():
    """Use the recipe's snapshot binding; capture both GnuPG descriptors (host paths)."""
    snapshot = (recipe.TRUST / 'InRelease').read_bytes()
    recipe.WORK.mkdir(exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(dir=recipe.WORK) as tmp:
            subprocess.run(['gpg', '--no-options', '--batch', '--homedir', '.', '--dearmor',
                            '-o', 'pub.gpg', str(recipe.TRUST / 'key.asc')], cwd=tmp,
                           check=True, capture_output=True)
            sig = subprocess.run(['gpgv', '--homedir', '.', '--keyring', './pub.gpg', '--status-fd=1', '-'],
                                 input=snapshot, cwd=tmp, check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise Mismatch('donor_signature') from exc
    signers = [s.split()[2] for s in sig.stdout.decode().splitlines() if s.startswith('[GNUPG:] VALIDSIG ')]
    check(signers == [recipe.P['fingerprint']] == ['C572B5FDD1A29CCFA9A912B6840B0848E139156D'],
          'donor_signer')
    return recipe.index_entry(snapshot, (recipe.TRUST / 'Packages').read_bytes())


def donor_metadata(store, item):
    """Verify the historical snapshot before parsing its one fixed ar/xz layout."""
    signed = signed_index()
    check((signed['Package'], signed['Version'], signed['Architecture'], signed['SHA256'],
           signed['Size'], recipe.BASE + signed['Filename']) ==
          (item['name'], item['version'], 'aarch64', item['sha256'], str(item['size']), item['urls'][0]),
          'donor_identity')
    ar = io.BytesIO(read(store, item))
    check(ar.read(8) == b'!<arch>\n', 'deb_format')
    for part in (b'debian-binary', b'control.tar.xz', b'data.tar.xz'):
        header = ar.read(60)
        check(header[:16].strip().rstrip(b'/') == part and header[58:] == b'`\n', 'deb_member')
        size = int(header[48:58])
        if part != b'data.tar.xz':
            ar.seek(size + size % 2, 1)
    check(ar.tell() + size == item['size'], 'deb_payload')
    donor, identity = {}, {}
    with lzma.LZMAFile(ar) as stream, tarfile.open(fileobj=stream, mode='r|', bufsize=65536) as tar:
        for member in tar:
            path = member.name.removeprefix('./')
            if not path.startswith(recipe.DONOR):
                continue
            sub = path[len(recipe.DONOR):]
            meta = (sub.startswith(recipe.SITE) and
                    re.fullmatch(r'[^/]+\.dist-info/METADATA', sub[len(recipe.SITE):]))
            if not meta and sub not in ('app/install-stamp.json', 'manifest.json'):
                continue
            check(member.isfile() and 0 < member.size <= 4 << 20, 'donor_member')
            f = tar.extractfile(member)
            if f is None:
                raise Mismatch('donor_member')
            if meta:
                name, md = parse_metadata(f.read())
                check(name not in donor, 'duplicate_donor')
                donor[name] = md
            else:
                check(sub not in identity, 'duplicate_donor_identity')
                identity[sub] = json.load(f)
    check(identity['app/install-stamp.json']['commit'] == recipe.P['old_commit'] == item['commit']
          and identity['manifest.json']['target'] == item['abi'] and donor, 'donor_stamp')
    return donor


def git_object(kind, data):
    # Git's object framing, not a hash of a reserialized archive.
    return hashlib.sha1(kind + b' ' + str(len(data)).encode() + b'\0' + data).digest()


def git_tree(tree):
    records = {}
    for name, value in tree.items():
        if isinstance(value, dict):
            records[name + '/'] = b'40000 ' + name.encode() + b'\0' + git_tree(value)
        else:
            mode, blob = value
            records[name] = mode + b' ' + name.encode() + b'\0' + blob
    return git_object(b'tree', b''.join(records[k] for k in sorted(records)))


def git_source(raw, item):
    tree, files = {}, {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as tar:
        check(tar.pax_headers.get('comment') == item['commit'] == recipe.P['psutil'], 'git_commit')
        for member in tar:
            if member.isdir():
                continue
            prefix, *dirs, leaf = member.name.split('/')
            check(member.isfile() and prefix == 'psutil-' + item['commit'], 'git_member')
            node = tree
            for part in dirs:
                node = node.setdefault(part, {})
            f = tar.extractfile(member)
            if f is None or leaf in node:
                raise Mismatch('git_member')
            data = f.read()
            files['/'.join([*dirs, leaf])] = data
            mode = b'100755' if member.mode & 0o111 else b'100644'
            node[leaf] = (mode, git_object(b'blob', data))
    check(git_tree(tree).hex() == item['tree'] == recipe.P['psutil_tree'], 'git_tree')
    # This pinned revision has setup.py, no PEP 621 project or runtime install_requires.
    setup = files['setup.py'].decode()
    version, = re.findall(r'^__version__ = "([0-9.]+)"$', files['psutil/__init__.py'].decode(), re.M)
    minimum, = re.findall(r'^MIN_PY_VERSION = \((\d+), (\d+)\)$', setup, re.M)
    check('install_requires' not in setup and 'setup.cfg' not in files and
          'project' not in tomllib.loads(files['pyproject.toml'].decode()), 'git_dynamic_requirements')
    return ({'version': version, 'python': '>=' + '.'.join(minimum), 'requirements': []},
            {p: sha(b) for p, b in files.items() if p.startswith('psutil/') and p.endswith('.py')})


def target_metadata(store, materials, uv, donor):
    target, sources = {}, {}
    for name, item in materials.items():
        raw = read(store, item)
        if item['kind'] == 'git-archive':
            check(name == 'psutil', 'unexpected_git')
            target[name], sources = git_source(raw, item)
            continue
        locked, = [p for p in uv['package'] if p['name'] == name and p['version'] == item['version']]
        archives = locked.get('wheels', []) if item['kind'] == 'wheel' else [locked['sdist']]
        check(any((x['hash'], x['size'], x['url']) ==
                  ('sha256:' + item['sha256'], item['size'], item['urls'][0]) for x in archives),
              'unlocked_material')
        if item['kind'] == 'wheel':
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                path, = [k for k in z.namelist() if re.fullmatch(r'[^/]+\.dist-info/METADATA', k)]
                key, md = parse_metadata(z.read(path))
        else:
            with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as tar:
                member, = [i for i in tar if re.fullmatch(r'[^/]+/PKG-INFO', i.name)]
                f = tar.extractfile(member)
                if f is None or not member.isfile():
                    raise Mismatch('sdist_metadata')
                key, md = parse_metadata(f.read())
            # Source-only retained candidates actually run the signed installed distribution.
            if donor.get(name, {}).get('version') == item['version']:
                check(md['version'] == item['version'], 'sdist_version')
                md = donor[name]
        check(key == name and md['version'] == item['version'], 'material_version')
        target[name] = md
    return target, sources


def compare(graph, donor, materials, metadata):
    versions = graph['versions']
    check(versions.keys() == materials.keys() == metadata.keys() and donor.keys() <= versions.keys(),
          'unexpected_inventory')
    result = {}
    for name, version in versions.items():
        old = donor.get(name, {}).get('version')
        category = ('missing' if old is None else 'conflict' if old != version else
                    'unknown_git' if name in graph['git'] else 'reuse_candidate')
        result[name] = dict(donor=old, target=version, category=category, material=materials[name]['sha256'],
                            requires_python=metadata[name]['python'], dependencies=graph['dependencies'][name])
    return result


def reconcile(graph, computed, categories, donor_item, metadata):
    # The manifest is an oracle after both traversals, never the resolver's input.
    baseline = json.loads((recipe.HERE / 'python-diff.json').read_bytes())
    fixed = baseline['distributions']
    pins = recipe.P
    check(baseline['upstream'] == pins['upstream'] and baseline['donor'] == donor_item['sha256'] and
          baseline['markers'] == environment('Linux') and baseline['alternate_android_same'] is True
          and baseline['extras'] == ['acp'] and baseline['roots'] == graph['roots'] and
          categories == baseline['categories'] and fixed.keys() == computed.keys() == pins['dependencies'].keys(),
          'fixed_graph_mismatch')
    check(graph['git'] == {'psutil': pins['psutil']} and fixed['psutil']['commit'] == pins['psutil']
          and fixed['psutil']['tree'] == pins['psutil_tree'], 'git_binding')
    for name, row in computed.items():
        expected = fixed[name]
        check(all(expected[k] == v for k, v in row.items()) and
              pins['dependencies'][name][:2] == [row['donor'], row['target']], 'fixed_diff_mismatch:' + name)
        if expected['action'] not in ('build-sdist', 'build-git'):
            check(metadata[name]['sha256'] == expected['metadata_sha256'], 'metadata_mismatch:' + name)
    check(fingerprint(baseline) == 'ba9eab049ee2448f9a2adfc8fdbd0d6ee8f40a0d6ae78322eec59425564366cb',
          'fixed_manifest_changed')
    return fixed


def local(path, code='runtime_file', *, minimum=1):
    parent = runtime_directory(path.parent)
    check(parent is not None, code)
    path = parent / path.name
    check(not path.is_symlink() and not path.is_junction() and path.is_file() and path.resolve() == path and
          minimum <= path.stat().st_size <= 8 << 20, code)
    return path.read_bytes()


def check_git_files(site, info, sources):
    # Even a matching direct_url commit is only an assertion inside the candidate.
    installed = {p.relative_to(site).as_posix(): sha(local(p, 'git_source_file'))
                 for p in (site / 'psutil').rglob('*.py')}
    check(sources and installed == sources, 'git_source_files')
    direct = info / 'direct_url.json'
    if direct.exists() or direct.is_symlink():
        data = json.loads(local(direct, 'git_claim'))
        check(set(data) == {'url', 'archive_info'}, 'git_claim')
        url = urlsplit(data['url'])
        check(url.scheme == 'file' and not (url.netloc or url.query or url.fragment)
              and url.path.endswith('/psutil-8.0.0-cp38-abi3-android_24_arm64_v8a.whl')
              and re.fullmatch('[0-9a-f]{64}', data['archive_info']['hashes']['sha256']), 'git_claim')


ALIASES = {'agent-client-protocol': 'acp', 'firecrawl-anydoc': 'anydoc', 'markdown-it-py': 'markdown_it',
           'pillow': 'PIL', 'pyjwt': 'jwt', 'pypng': 'png', 'python-dateutil': 'dateutil',
           'python-dotenv': 'dotenv', 'ruamel-yaml': 'ruamel.yaml'}


def entry_module(site, info, name, md):
    module = ALIASES.get(name, name.replace('-', '_'))
    stem = module.replace('.', '/')
    paths = [p for p in (stem + '.py', stem + '/__init__.py') if (site / p).is_file()]
    check(len(paths) == 1, 'entry_module:' + name)
    entry = paths[0]
    records = list(csv.reader(io.StringIO(local(info / 'RECORD').decode()), strict=True))
    check(all(len(r) == 3 for r in records), 'entry_record:' + name)
    # Check only records used as evidence here. Installation may have discarded scripts.
    # typing_inspection's genuine __init__.py is empty, but still has a RECORD digest.
    for path, digest in ((entry, sha(local(site / entry, minimum=0))), (info.name + '/METADATA', md['sha256'])):
        expected = 'sha256=' + base64.urlsafe_b64encode(bytes.fromhex(digest)).decode().rstrip('=')
        actual = site / path
        local(actual, minimum=0)
        check([r[1:] for r in records if r[0] == path] ==
              [[expected, str(actual.stat().st_size)]], 'entry_record:' + name)
    return module


def installed_runtime(root, upstream, project, uv, graphs, fixed, sources):
    app = root / 'app'
    site = runtime_directory(root / recipe.SITE)
    check(site is not None, 'runtime_site')
    check(all(local(app / k) == v for k, v in upstream.items()) and
          json.loads(local(app / 'install-stamp.json'))['commit'] == recipe.P['upstream'], 'runtime_upstream')
    for command in project['scripts'].values():
        local(app / (command.split(':')[0].replace('.', '/') + '.py'), 'app_entry')
    installed, info_dirs = {}, {}
    for info in site.glob('*.dist-info'):
        name, md = parse_metadata(local(info / 'METADATA', 'runtime_metadata'))
        check(name in fixed, 'unexpected_distribution')
        suffix = '-' + md['version'] + '.dist-info'
        check(name not in installed and info.name.endswith(suffix) and
              canon(info.name.removesuffix(suffix)) == name,
              'distribution_identity:' + name)
        check(md['version'] == graphs['Linux']['versions'][name], 'runtime_version:' + name)
        installed[name], info_dirs[name] = md, info
    missing = sorted(fixed.keys() - installed.keys())
    if missing:
        raise Mismatch('missing_distribution:' + ','.join(missing))
    for system, expected in graphs.items():
        check(resolve(project, uv, installed, system) == expected, 'runtime_graph:' + system)
    result = {}
    for name, md in installed.items():
        check(md['sha256'] == fixed[name]['metadata_sha256'], 'runtime_metadata:' + name)
        module = entry_module(site, info_dirs[name], name, md)
        result[name] = dict(version=md['version'], module=module, metadata_sha256=md['sha256'])
    check_git_files(site, info_dirs['psutil'], sources)
    native = local(site / 'psutil/_psutil.abi3.so', 'git_native_entry')
    check(native[:6] == b'\x7fELF\x02\x01' and native[18:20] == b'\xb7\0', 'git_native_abi')
    result['psutil'].update(source_files=len(sources), native_sha256=sha(native),
                            native_build_provenance='separate_build_gate')
    return result


def analyze(store, root):
    check(store.is_dir() and not store.is_symlink(), 'missing_input')
    rows = inventory()
    upstream = {r['name']: read(store, r) for r in rows
                if 'upstream' in r['roles'] and r['name'] in ('pyproject.toml', 'uv.lock')}
    check(len(upstream) == 2, 'missing_input')
    project = tomllib.loads(upstream['pyproject.toml'].decode())['project']
    uv = tomllib.loads(upstream['uv.lock'].decode())
    check(canon(project['name']) == AGENT and sha(upstream['uv.lock']) == recipe.P['inputs']['uv.lock'],
          'upstream_identity')
    donor_item, = [r for r in rows if 'donor' in r['roles']]
    donor = donor_metadata(store, donor_item)
    materials = {r['name']: r for r in rows if 'python' in r['roles']}
    metadata, sources = target_metadata(store, materials, uv, donor)
    graphs = {s: resolve(project, uv, metadata, s) for s in ('Linux', 'Android')}
    graph = graphs['Linux']
    check(graph == graphs['Android'], 'platform_graph_mismatch')
    computed = compare(graph, donor, materials, metadata)
    categories = dict(Counter(row['category'] for row in computed.values()))
    fixed = reconcile(graph, computed, categories, donor_item, metadata)
    installed = installed_runtime(root, upstream, project, uv, graphs, fixed, sources) if root is not None else {}
    return dict(upstream=recipe.P['upstream'], donor=donor_item['sha256'], donor_count=len(donor),
                signer=recipe.P['fingerprint'], donor_commit=donor_item['commit'],
                markers=environment('Linux'), graphs=graphs, categories=categories, distributions=computed,
                git_tree=materials['psutil']['tree'], runtime_checked=root is not None, installed=installed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('store', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument('--root', type=Path)
    args = parser.parse_args()
    target = args.report
    result = {'schema': 'm1-python-diff-v1', 'ok': False, 'errors': []}
    try:
        if (target.is_symlink() or any(target.resolve().is_relative_to(p.resolve())
                                       for p in (args.store, args.root) if p is not None)):
            parser.error('choose a report outside the inputs and runtime')
        if target.exists():
            print('report_write_failed', file=sys.stderr)
            return 2
    except Exception:
        print('report_write_failed', file=sys.stderr)
        return 2
    try:
        result.update(analyze(args.store, args.root))
        result['ok'] = not result['errors']
    except Mismatch as e:
        result['errors'] = [str(e)]
    except Exception:
        result['errors'] = ['invalid_input']
    try:
        with tempfile.TemporaryDirectory(dir=target.parent) as temp:
            out = Path(temp) / 'report'
            out.write_bytes((json.dumps(result, indent=2, sort_keys=True) + '\n').encode())
            os.link(out, target)
    except OSError:
        print('report_write_failed', file=sys.stderr)
        return 2
    return int(not result['ok'])


if __name__ == '__main__':
    raise SystemExit(main())
