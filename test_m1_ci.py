"""Recipe contracts only. No downloads, Docker, Android, or credential access."""
import base64
import ast
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

import offline
import codec_build
from probe import foreign_runtime_library
import recipe
import verify_inputs as verify


ROOT = recipe.HERE
HEAD = 'c' * 40
INPUTS = 'd' * 64


def wheel_fixture(path, image=None):
    """Minimal non-runnable ZIP for the actual WIP wheel/RECORD reader."""
    dist, version, tag = path.stem.split('-', 2)
    info = f'{dist}-{version}.dist-info/'
    extension = verify.NATIVE[recipe.canonical(dist)][1]
    header = bytearray(64)
    header[:6] = b'\x7fELF\x02\x01'
    header[16:20] = b'\x03\0\xb7\0'
    rows = []
    with zipfile.ZipFile(path, 'x') as z:
        for name, data in [(extension, bytes(header) if image is None else image),
                           (info+'METADATA', f'Name: {dist}\nVersion: {version}\n'.encode()),
                           (info+'WHEEL', f'Tag: {tag}\n'.encode())]:
            z.writestr(name, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')
            rows.append(f'{name},sha256={digest},{len(data)}\n')
        z.writestr(info+'RECORD', ''.join(rows)+info+'RECORD,,\n')


def codec_fixture(directory, inputs=INPUTS):
    directory.mkdir(parents=True, exist_ok=True)
    bundle = b'fixture codec bundle\n'
    (directory/'codec-bundle.tar').write_bytes(bundle)
    policy = codec_build.load_builder_policy()
    receipt = {
        'schema': 1,
        'candidate': {'head': HEAD, 'inputs': inputs},
        'builder': {'commit': policy['commit'], 'tree': policy['tree'], 'arch': 'aarch64',
                    'library': 'bionic', 'format': 'debian'},
        'packages': [{'name': name, 'version': '1', 'filename': f'{name}_1_aarch64.deb',
                      'sha256': recipe.sha(bundle), 'size': len(bundle), 'architecture': 'aarch64',
                      'members': [{'member': 'data/data/com.termux/files/usr/lib/' + name,
                                   'kind': 'file', 'sha256': recipe.sha(bundle), 'size': len(bundle)}]}
                     for name in policy['packages']],
        'source': {'dependency_overrides': codec_build.dependency_receipt_rows(policy)},
        'payload_members': [], 'bundle_sha256': recipe.sha(bundle),
    }
    (directory/'codec-build.json').write_bytes(offline.encode(receipt))


def prepare_handoff(work):
    (work/'inputs').mkdir(parents=True)
    (work/'inputs/git.json').write_bytes(b'{}')
    inputs = offline.seal(work/'inputs', offline.identity(HEAD))
    (work/'build/native').mkdir(parents=True)
    codec_fixture(work/'build/codec', inputs)
    (work/'build/origin.json').write_bytes(offline.encode({'head': HEAD, 'inputs': inputs}))
    dist = work/'web/dist-webapp'
    dist.mkdir(parents=True)
    pages = {'index.html': b'<html>test</html>', 'main.js': b'test'}
    for name, data in pages.items():
        (dist/name).write_bytes(data)
    web = {'head': HEAD, 'upstream': recipe.P['upstream'], 'lock': recipe.P['inputs']['pnpm-lock.yaml'],
           'files': {k: recipe.sha(v) for k, v in pages.items()}}
    (work/'web/webapp.json').write_bytes(offline.encode(web))
    return inputs


def seal_handoff(work):
    """Freeze the fixture separately from the mutable build and retain cold.sh's checksum."""
    kit = work/'kit'
    for name, src in [('inputs', work/'inputs'), ('native', work/'build/native'),
                      ('web', work/'web'), ('codec', work/'build/codec')]:
        shutil.copytree(src, kit/name)
    seal = offline.seal(kit, offline.identity(HEAD))
    out = work.parent/'out'
    out.mkdir(exist_ok=True)
    (out/'kit.sha256').write_bytes(f'{seal}  .work/kit/manifest.json\n'.encode())
    return seal


class NativeHandoff(unittest.TestCase):
    def test_build_stops_at_verified_wheels_bound_to_preparation(self):
        shell = (ROOT/'native.sh').read_text(encoding='utf-8')
        self.assertNotIn('-m pip', shell, 'builder still installs a preassembled runtime')
        self.assertIn('/recipe/ci/native.py', shell)
        self.assertIn('maturin build --release --locked', shell)
        self.assertIn('setuptools.build_meta', shell)
        from ci.native import record
        with tempfile.TemporaryDirectory(prefix='native work ') as tmp:
            work = Path(tmp)
            native = work/'native'
            native.mkdir()
            (work/'origin.json').write_text(json.dumps({'inputs': INPUTS, 'head': HEAD}))
            for name in verify.native_names():
                wheel_fixture(native/name)
            def finish(head=HEAD, inputs=INPUTS):
                record(work, head, inputs, 'aarch64-linux-android', '3.14.6',
                       {'clang': 'fixture'}, {'Python.h': recipe.sha(b'fixture')})
            for head, inputs in [('a'*40, INPUTS), (HEAD, 'b'*64)]:
                with self.assertRaises(ValueError):
                    finish(head, inputs)
            (native/'extra').touch()
            with self.assertRaises(ValueError):
                finish()
            (native/'extra').unlink()
            self.assertFalse((native/'build.json').exists())
            finish()
            verify.check_native(native, HEAD, INPUTS)
            for expected in (None, 'e'*64):
                with self.assertRaisesRegex(ValueError, 'native input manifest mismatch'):
                    verify.check_native(native, HEAD, expected)
            built = json.loads((native/'build.json').read_bytes())
            self.assertEqual((built['inputs'], built['head']), (INPUTS, HEAD))
            self.assertEqual(set(built['wheels']), verify.native_names())
            with self.assertRaises(ValueError):
                finish()
            next(native.glob('*.whl')).write_bytes(b'corrupt')
            with self.assertRaises((ValueError, zipfile.BadZipFile)):
                verify.check_native(native, HEAD, INPUTS)

    def test_record_rejects_duplicate_origin_json_keys(self):
        from ci.native import record
        with tempfile.TemporaryDirectory(prefix='native origin ') as tmp:
            work = Path(tmp)
            native = work/'native'
            native.mkdir()
            for name in verify.native_names():
                wheel_fixture(native/name)
            raw = json.dumps({'inputs': INPUTS, 'head': HEAD}).replace(
                f'"head": "{HEAD}"', f'"head": "{"a"*40}", "head": "{HEAD}"', 1)
            (work/'origin.json').write_text(raw)
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                record(work, HEAD, INPUTS, 'aarch64-linux-android', '3.14.6',
                       {'clang': 'fixture'}, {'Python.h': recipe.sha(b'fixture')})
            self.assertFalse((native/'build.json').exists())

    def test_staged_replays_wheel_relocation_and_rejects_noncode_edits(self):
        import os
        import struct
        from ci.native import record
        from test_m1_python import elf, PY, SHARED

        # Synthetic section tables only, never run a foreign executable.
        image = bytearray(elf('libpython3.so', mixed=True))
        length, = struct.unpack_from('<Q', image, 1216+32)
        image[768+length:768+length+6] = b'.text\0'
        struct.pack_into('<Q', image, 1216+32, length+6)
        struct.pack_into('<H', image, 60, 5)
        struct.pack_into('<IIQQQQIIQQ', image, 1280, length, 1, 6, 704, 704, 8, 0, 0, 4, 0)
        image[704:712] = b'testdata'
        original = bytes(image)
        with tempfile.TemporaryDirectory(prefix='staging check ') as tmp:
            work = Path(tmp)/'.work'
            root = work/'first/runtime'
            native = work/'build/native'
            inputs = prepare_handoff(work)
            shutil.copytree(work/'web', root)
            manifest = work/'inputs/manifest.json'
            original_inputs = manifest.read_bytes()
            wheels, images = [], {}
            proof = {'recipe': offline.identity(HEAD), 'inputs_sha256': inputs,
                     'relocated_images': images, 'wheels': wheels}

            def install(name, source):
                wheel_fixture(native/name, source)
                data = (native/name).read_bytes()
                wheels.append(verify.install_wheel(root/recipe.SITE, name, data))
                member, = wheels[-1]['images']
                path = root/recipe.SITE/member
                rel = path.relative_to(root).parent
                search = ':'.join('$ORIGIN/'+os.path.relpath(d, rel) for d in (PY/'lib', SHARED))
                subprocess.run(['patchelf', '--page-size', '65536', '--set-rpath', search, path], check=True)
                relocated = path.read_bytes()
                self.assertNotEqual(source, relocated)
                self.assertEqual(verify.elf_text(source), verify.elf_text(relocated))
                images[member] = {'sha256': recipe.sha(relocated), 'text_sha256': verify.elf_text(relocated)}
                return member, path, relocated

            def finish():
                record(native.parent, HEAD, inputs, 'aarch64-linux-android', '3.14.6', {'clang':'test'}, {'h':'test'})
                shutil.copyfile(native/'build.json', root/'build.json')
                for k in ('build', 'webapp'):
                    proof[k+'_sha256'] = recipe.sha((root/(k+'.json')).read_bytes())
                proof['codec_build_sha256'] = recipe.sha((work/'build/codec/codec-build.json').read_bytes())
                proof['codec_bundle_sha256'] = recipe.sha((work/'build/codec/codec-bundle.tar').read_bytes())
                (root/'provenance.json').write_bytes(b'fixture provenance\n')
                proof['provenance_sha256'] = recipe.sha((root/'provenance.json').read_bytes())

            for name in sorted(verify.native_names()):
                member, path, relocated = install(name, original)
            finish()
            proof['kit_sha256'] = seal_handoff(work)
            kit, out = work/'kit', Path(tmp)/'out'

            def gate():
                (root/'assembly.json').write_bytes(offline.encode(proof))
                with tempfile.TemporaryDirectory(dir=tmp) as copy:
                    twin = shutil.copytree(root, Path(copy)/'cold runtime')
                    (out/'compare.json').write_bytes(offline.encode(offline.compare(root, twin)))
                return subprocess.run([sys.executable, '-B', ROOT/'ci/checks.py', 'staged'], cwd=tmp,
                                      env=dict(os.environ, GITHUB_SHA=HEAD), capture_output=True, text=True)

            def reject(reason):
                result = gate()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)

            ok = gate()
            self.assertEqual(ok.returncode, 0, ok.stderr)
            manifest.write_bytes(b'wrong inputs')
            reject('native input manifest mismatch')
            manifest.write_bytes(original_inputs)
            for wrong in (original, relocated+b'outside .text'):
                path.write_bytes(wrong)
                images[member]['sha256'] = recipe.sha(wrong)
                reject('changed native extension')
            path.write_bytes(relocated)
            images[member]['sha256'] = recipe.sha(relocated)

            checksum = (out/'kit.sha256').read_bytes()
            for target, error in [(out/'kit.sha256', 'invalid KIT checksum'),
                                  (kit/'native'/name, 'snapshot changed'),
                                  (work/'web/webapp.json', 'Webapp differs from KIT')]:
                with self.subTest(target=target.name):
                    saved = target.read_bytes()
                    try:
                        target.write_bytes(saved+b' ')
                        reject(error)
                    finally:
                        target.write_bytes(saved)

            # Replace one wheel, RECORD, installed files, build and assembly receipts
            # and the comparison of two matching trees, but not the frozen handoff.
            forged = original.replace(b'testdata', b'tampered')
            self.assertNotEqual(verify.elf_text(original), verify.elf_text(forged))
            for rel in verify.wheel_files(name, (native/name).read_bytes()):
                (root/recipe.SITE/rel).unlink()
            (native/name).unlink()
            (native/'build.json').unlink()
            wheels.pop()
            install(name, forged)
            finish()
            offline.check_seal(kit, proof['kit_sha256'], offline.identity(HEAD))
            with self.subTest(target='replacement'):
                reject('native differs from KIT')

            # Rewriting the KIT and its self-reported digest must not move the external seal.
            for item in (name, 'build.json'):
                shutil.copyfile(native/item, kit/'native'/item)
            (kit/'manifest.json').unlink()
            proof['kit_sha256'] = offline.seal(kit, offline.identity(HEAD))
            self.assertEqual((out/'kit.sha256').read_bytes(), checksum)
            reject('wrong seal')


class Workflow(unittest.TestCase):
    def test_component_notices_are_finalized_after_node_in_freeze_and_assemble(self):
        tree = ast.parse((ROOT/'offline.py').read_text(encoding='utf-8'))
        functions = {node.name: node for node in tree.body
                     if isinstance(node, ast.FunctionDef)}

        def direct_call(statement):
            return statement.value if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call) else None

        def is_node_install(call):
            return (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == 'call'
                    and len(call.args) >= 1 and isinstance(call.args[0], ast.Constant)
                    and call.args[0].value == 'm1_node.py')

        def is_all_notice_install(call):
            return (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and isinstance(call.func.value, ast.Name) and call.func.value.id == 'recipe'
                    and call.func.attr == 'install_component_notices'
                    and len(call.args) == 1 and isinstance(call.args[0], ast.Name)
                    and call.args[0].id == 'root' and not call.keywords)

        def statement_paths(statements, prefix=()):
            fields = ('body', 'orelse', 'finalbody')
            for index, statement in enumerate(statements):
                path = prefix + (index,)
                yield path, statement
                for field_index, field in enumerate(fields):
                    child = getattr(statement, field, None)
                    if isinstance(child, list) and child and all(isinstance(item, ast.stmt) for item in child):
                        yield from statement_paths(child, path + (field_index,))

        for name in ('freeze', 'assemble'):
            with self.subTest(function=name):
                statements = list(statement_paths(functions[name].body))
                notices = [(path, stmt) for path, stmt in statements
                           if is_all_notice_install(direct_call(stmt))]
                nodes = [(path, stmt) for path, stmt in statements
                         if is_node_install(direct_call(stmt))]
                self.assertEqual(len(notices), 1)
                self.assertEqual(len(nodes), 1)
                self.assertGreater(notices[0][0], nodes[0][0])

        def has_notice_call(function):
            return any(is_all_notice_install(node) for node in ast.walk(function))

        self.assertFalse(has_notice_call(functions['stage']))
        recipe_tree = ast.parse((ROOT/'recipe.py').read_text(encoding='utf-8'))
        recipe_functions = {node.name: node for node in recipe_tree.body
                            if isinstance(node, ast.FunctionDef)}
        self.assertFalse(has_notice_call(recipe_functions['prepare']))

    def test_public_workflow_keeps_webapp_and_bionic_inputs_local(self):
        path = ROOT/'.github/workflows/m1.yml'
        self.assertTrue(path.is_file(), 'no M1 build for the independent runtime branch')
        flow = path.read_text(encoding='utf-8')
        self.assertIn('branches: [main, feat/issue-2-independent-runtime, integration/m1-runtime]', flow)
        self.assertIn('\n  pull_request:\n', flow)
        self.assertFalse((ROOT/'.github/workflows/m0.yml').exists(), 'M0 workflow retired; M1 supersedes it')
        self.assertNotRegex(flow, r'\b(needs|workflow_dispatch|secrets|write|continue-on-error)\b')
        self.assertIn('permissions:\n  contents: read', flow)
        self.assertEqual(flow.count('actions/upload-artifact@'), 1, 'only the receipt may leave the runner')
        self.assertNotIn('actions/download-artifact', flow)
        self.assertNotIn('include-hidden-files:', flow)
        self.assertNotIn('M1_WEB', flow)
        for action in re.findall(r'uses: (\S+)', flow):
            self.assertRegex(action, r'^actions/(checkout|upload-artifact)@[0-9a-f]{40}$')
        self.assertEqual(re.findall(r'^    runs-on: (.+)$', flow, re.M), ['ubuntu-24.04-arm'])
        arm = flow.split('\n  bionic:\n')[1]
        self.assertEqual(arm.count('actions/checkout@'), 3)
        self.assertEqual(arm.count('persist-credentials: false'), 3)
        self.assertIn('ref: ${{ github.sha }}', arm)
        for key in ('upstream', 'psutil'):
            self.assertIn(f"ref: {recipe.P[key]}\n          path: .work/{key}", arm)
        prep = (ROOT/'ci/fetch.sh').read_text(encoding='utf-8')
        for check in ['git rev-parse HEAD', 'refs/tags/', 'unittest -v', 'offline.py fetch .work/inputs']:
            self.assertIn(check, prep)
        self.assertNotIn('mkdir .work/build', arm)
        self.assertIn('--platform linux/arm64 --user 1000:1000', arm)
        self.assertIn('$PWD/.work/build:/work', arm)
        self.assertIn('env -i HOME=', arm)
        self.assertIn('m1-checks-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}', arm)
        for build in ('offline.py webapp .work/inputs .work/web', 'bash /recipe/native.sh'):
            self.assertLess(arm.index('bash ci/fetch.sh aarch64'), arm.index(build))
            self.assertLess(arm.index(build), arm.index('ci/web.py .work/web'))
        self.assertLess(arm.index('offline.py prepare .work/inputs .work/build'), arm.index('bash /recipe/native.sh'))
        self.assertLess(arm.index('ci/web.py .work/web'), arm.index('bash ci/cold.sh'))
        self.assertLess(arm.index('bash verify.sh'), arm.index('actions/upload-artifact@'))
        upload = arm.split('actions/upload-artifact@')[1]
        self.assertEqual([s.strip() for s in upload.splitlines() if s.strip().startswith('path:')], ['path: out/receipt.json'])
        for name, log in (('bionic build failed', 'bionic-build.log'), ('webapp build failed', 'web-build.log'),
                          ('cold assembly failed', 'cold.log'), ('verify failed', 'probes.log')):
            with self.subTest(log=log):
                self.assertIn(name, arm)
                self.assertIn(f'cat "$RUNNER_TEMP/{log}"', arm)

    def test_verify_builds_and_checks_deb_from_verified_candidate(self):
        script = (ROOT/'verify.sh').read_text(encoding='utf-8')
        build = 'bash packaging/deb/build-deb.sh .work/candidate out/hermes-for-termux_1.0.8-1_aarch64.deb'
        checks = 'python3 -B ci/deb-checks.py out/hermes-for-termux_1.0.8-1_aarch64.deb >out/deb-checks.json'
        append = 'sha256sum out/hermes-for-termux_1.0.8-1_aarch64.deb >>out/SHA256SUMS'
        for rule in (build, checks, append):
            self.assertIn(rule, script)
        # Built from the round-tripped candidate, right after the compare,
        # and its digest enters SHA256SUMS before the later strict check.
        self.assertLess(script.index('cmp out/compare.json out/roundtrip.json'), script.index(build))
        self.assertLess(script.index(append), script.index('sha256sum --check --strict out/kit.sha256 out/SHA256SUMS'))
        self.assertLess(script.index(checks), script.index('ci/checks.py receipt'))
        self.assertIn("'deb': out/'hermes-for-termux_1.0.8-1_aarch64.deb'", (ROOT/'ci/checks.py').read_text(encoding='utf-8'))

    def test_artifact_filter_rechecks_files_even_with_a_matching_inventory(self):
        with tempfile.TemporaryDirectory(prefix='web handoff ') as tmp:
            root = Path(tmp)
            dist = root/'dist-webapp'
            dist.mkdir()
            for name in ('index.html', 'main.js', '.marker'):
                (dist/name).write_bytes(b'fixture')

            def inventory():
                receipt = {'upstream': recipe.P['upstream'], 'lock': recipe.P['inputs']['pnpm-lock.yaml'],
                           'head': HEAD, 'files': {p.name: recipe.sha(p.read_bytes()) for p in dist.iterdir()}}
                (root/'webapp.json').write_text(json.dumps(receipt))

            def check(head=HEAD):
                return subprocess.run([sys.executable, '-B', ROOT/'ci/web.py', root, head],
                                      capture_output=True, text=True).returncode
            inventory()
            self.assertEqual(check(), 0)
            self.assertNotEqual(check('f'*40), 0)
            (dist/'.marker').unlink()
            self.assertNotEqual(check(), 0)
            for name in ('runtime.tar.gz', 'input.deb', '.env.local', 'tool.whl', 'node_modules'):
                with self.subTest(name=name):
                    (dist/name).write_bytes(b'fixture')
                    inventory()
                    self.assertNotEqual(check(), 0)
                    (dist/name).unlink()
            inventory()
            (root/'materials').mkdir()
            self.assertNotEqual(check(), 0)

    def test_same_external_seal_two_disjoint_unprivileged_cold_roots_then_audit(self):
        yml = (ROOT/'.github/workflows/m1.yml').read_text(encoding='utf-8')
        self.assertTrue('bash ci/cold.sh' in yml, 'no isolated assembly after native and Webapp handoff')
        self.assertIn('m1_diff.py .work/inputs/materials .work/before.json', (ROOT/'ci/fetch.sh').read_text())
        self.assertLess(yml.rindex('ci/web.py'), yml.index('bash ci/cold.sh'))
        cold = (ROOT/'ci/cold.sh').read_text(encoding='utf-8')
        stages = ['offline.py freeze .work/inputs .work/build/native .work/web .work/build/codec .work/kit',
                  'sha256sum .work/kit/manifest.json', 'cold first runtime', "cold second 'cold runtime'",
                  'offline.py compare', 'm1_audit.py check',
                  'm1_diff.py .work/inputs/materials out/installed.json --root "$first"']
        self.assertEqual([cold.index(s) for s in stages], sorted(cold.index(s) for s in stages))
        self.assertIn('--detach "$GITHUB_SHA"', cold)
        self.assertIn('sudo unshare --mount --net --pid --fork', cold)
        self.assertIn('--propagation private', cold)
        self.assertIn('"$seal" "$GITHUB_SHA"', cold)
        self.assertNotIn('|| true', cold)
        jail = (ROOT/'ci/jail.sh').read_text(encoding='utf-8')
        for rule in ['remount,bind,ro', 'readonly_bind "$kit" "$jail/kit"',
                     'readonly_bind "$recipe" "$jail/recipe"', 'chroot --userspec=',
                     'setpriv --no-new-privs', 'env -i', 'GIT_OPTIONAL_LOCKS=0', 'GNUPGHOME=',
                     'socket.if_nameindex()', 'offline.py assemble /kit "$1" "/out/$2"']:
            self.assertIn(rule, jail)
        self.assertNotIn('docker', jail)
        self.assertNotRegex(jail, r'(?m)^\s*mount .* (?:/home|/run|/etc|/var|/) ')

    def test_clean_container_checks_use_only_the_relocated_archive_and_gate_network(self):
        script = (ROOT/'verify.sh').read_text(encoding='utf-8')
        self.assertTrue('--verify-children' in script, 'no child-process isolation gate')
        for rule in ['--read-only', '--pull=never', '--user 1000:1000', '--tmpfs', '-e HFT_HOME=',
                     'PYTHONHOME=/work/old-python', 'PYTHONPATH=/work/old-site', 'VIRTUAL_ENV=/work/old-venv',
                     'HERMES_INSTALL_STATE_DIR=/work/old-state', '/isolated/work/hft test',
                     '-v "$PWD/.work/candidate:$root:ro"', '--network none']:
            self.assertIn(rule, script)
        self.assertEqual(script.count(' -v "'), 1)
        self.assertEqual(script.count('--network bridge'), 1)
        self.assertNotRegex(script, r'--privileged|--network host|docker pull|runtime.tar.gz|native.tar.gz')
        order = ['ci/checks.py staged', 'tar --sort=name', 'sha256sum --check', 'tar -xzf',
                 'offline.py compare', 'packaging/deb/build-deb.sh .work/candidate',
                 'ci/deb-checks.py', 'sha256sum out/hermes-for-termux_1.0.8-1_aarch64.deb >>out/SHA256SUMS',
                 'chown -hR 1000:1000', '--network none',
                 '--verify-runtime', '--verify-children', '--version', 'webapp --help',
                 '"$root/bin/node" "$root/node_probe.cjs" offline', 'ci/checks.py offline',
                 '--network bridge', '"$root/bin/node" "$root/node_probe.cjs" online', 'ci/checks.py receipt']
        offsets = [script.index(s) for s in order]
        self.assertEqual(offsets, sorted(offsets))
        yml = (ROOT/'.github/workflows/m1.yml').read_text(encoding='utf-8')
        arm = yml.split('\n  bionic:\n')[1]
        self.assertLess(arm.index('bash ci/cold.sh'), arm.index('bash verify.sh'))
        self.assertEqual(arm.count('actions/upload-artifact@'), 1)
        upload = arm.split('actions/upload-artifact@')[1]
        self.assertEqual([s.strip() for s in upload.splitlines() if s.strip().startswith('path:')], ['path: out/receipt.json'])
        self.assertIn('if-no-files-found: error', upload)

    def test_standalone_node_uses_existing_private_home_in_each_invocation(self):
        # Expand the actual Bash arrays. No Docker, network or runner commands are available.
        script = (ROOT/'verify.sh').read_text(encoding='utf-8')
        probes = script.split('image=$(jq -er .builder pins.json)\n', 1)[1].split('sha256sum --check', 1)[0]
        capture = r'''
exec 3>&1
docker() { printf '%s\0' "$@" '' >&3; }
python3() { [[ $* == '-B ci/checks.py offline' ]]; }
'''
        image = recipe.P['builder']
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/'out').mkdir()
            raw = subprocess.check_output(['/bin/bash', '-euo', 'pipefail', '-c', capture+probes],
                                          cwd=tmp, env={'PATH': '/dev/null', 'image': image}, timeout=10)
        calls = raw.decode().removesuffix('\0\0').split('\0\0')
        root, home = '/isolated/work/hft test', '/data/data/com.termux/files/home'
        cli = [['--verify-runtime'], ['--verify-children'], ['--version'], ['webapp', '--help']]
        expected = [[root+'/hermes-ft', *args] for args in cli]
        expected += [[root+'/bin/node', root+'/node_probe.cjs', mode] for mode in ('offline', 'online')]
        self.assertEqual(len(calls), len(expected))
        for call, command in zip(calls, expected, strict=True):
            with self.subTest(probe=command[-1]):
                args = call.split('\0')
                index = args.index(image)
                self.assertEqual(args[index+1:], command)
                self.assertEqual(args[0], 'run')
                options = args[:index]

                def values(flag):
                    return [options[i+1] for i, arg in enumerate(options) if arg == flag]

                self.assertEqual(values('--network'), ['bridge' if command[-1] == 'online' else 'none'])
                self.assertEqual(values('--user'), ['1000:1000'])
                self.assertIn(home+':uid=1000,gid=1000,mode=0700,exec,nosuid,nodev', values('--tmpfs'))
                env = values('-e') + values('--env')
                self.assertEqual([e for e in env if e.startswith('HOME=')], ['HOME='+home])
                # Only the mount root exists before node_probe.cjs calls realpathSync.
                target = home+'/.hermes-ft' if command[0] == root+'/hermes-ft' else home
                self.assertEqual([e for e in env if e.startswith('HFT_HOME=')], ['HFT_HOME='+target])


class ContainerEvidence(unittest.TestCase):
    def test_runtime_probe_allows_payload_prefix_but_rejects_external_prefix(self):
        root = Path('/data/data/com.termux/files/usr/lib/hermes-for-termux')
        self.assertFalse(foreign_runtime_library(str(root/'runtime-libs/lib/libwebp.so'), root))
        self.assertFalse(foreign_runtime_library(str(root/'venv/lib/python3.14/site-packages/ext.so'), root))
        self.assertTrue(foreign_runtime_library('/data/data/com.termux/files/usr/lib/libtermux.so', root))
        self.assertTrue(foreign_runtime_library(str(root/'tools/node/data/data/com.termux/files/usr/lib/libicuuc.so.79'), root))
        self.assertFalse(foreign_runtime_library('/system/lib64/libc.so', root))

    def test_runtime_probe_skips_only_tkinter_extension(self):
        # PIL._imagingtk loads Tcl/Tk at import time via PIL._tkinter_finder,
        # which unguardedly imports tkinter; the payload ships no tkinter.
        # PIL and PIL._imaging must still import, and no other .so may skip.
        source = (ROOT/'probe.py').read_text(encoding='utf-8')
        self.assertIn("'PIL._imagingtk'", source)
        self.assertIn('skip optional tkinter extension', source)
        self.assertIn("'PIL._imaging'", source)
        self.assertIn("'pillow':'PIL'", source)
        # Simulate the probe's extension enumeration over a fake site tree.
        with tempfile.TemporaryDirectory(prefix='probe extensions ') as tmp:
            site = Path(tmp)/'site-packages'
            (site/'PIL').mkdir(parents=True)
            for name in ('_imaging.cpython-314-aarch64-linux-android.so',
                         '_imagingtk.cpython-314-aarch64-linux-android.so',
                         '_imagingft.cpython-314-aarch64-linux-android.so'):
                (site/'PIL'/name).write_bytes(b'fixture')
            (site/'other').mkdir()
            (site/'other'/'_ext.abi3.so').write_bytes(b'fixture')
            skipped, kept = [], []
            for file in sorted(site.rglob('*.so')):
                name = '.'.join((*file.relative_to(site).parts[:-1], file.name.split('.')[0]))
                if name == 'PIL._imagingtk':
                    skipped.append(name)
                    continue
                kept.append(name)
            self.assertEqual(skipped, ['PIL._imagingtk'])
            self.assertEqual(sorted(kept), ['PIL._imaging', 'PIL._imagingft', 'other._ext'])
        # Real PIL (if installed) imports without tkinter present in sys.modules
        # graph: PIL/__init__ must not pull in _tkinter_finder or _imagingtk.
        try:
            import PIL
        except ImportError:
            self.skipTest('PIL not installed on host')
        self.assertTrue(PIL.__version__)
        self.assertNotIn('PIL._tkinter_finder', sys.modules)
        self.assertNotIn('PIL._imagingtk', sys.modules)
        self.assertNotIn('PIL.ImageTk', sys.modules)

    def test_node_report_rejects_duplicate_network_keys(self):
        from ci.checks import NODE, NODE_LIBS, node_report
        data = {'ok': True, 'mode': 'offline', 'node': 'v26.15.1', 'platform': 'android',
                'arch': 'arm64', 'npm': '12.2.2', 'npx': '12.2.2',
                'local': ['npm run smoke', 'npx hft-local'],
                'maps': {'private': [NODE+'bin/node', *sorted(NODE_LIBS)], 'libc': 'image'},
                'network': None}
        with tempfile.TemporaryDirectory(prefix='duplicate report ') as tmp:
            path = Path(tmp) / 'node-offline.json'
            raw = json.dumps(data).replace(
                '"network": null',
                '"network": {"host": "registry.npmjs.org"}, "network": null', 1)
            path.write_text(raw)
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                node_report(path, 'offline')

    def test_node_report_requires_private_map_evidence_array(self):
        from ci.checks import NODE, NODE_LIBS, node_report
        evidence = [NODE+'bin/node', *sorted(NODE_LIBS)]
        data = {'ok': True, 'mode': 'offline', 'node': 'v26.15.1', 'platform': 'android',
                'arch': 'arm64', 'npm': '12.2.2', 'npx': '12.2.2',
                'local': ['npm run smoke', 'npx hft-local'],
                'maps': {'private': dict.fromkeys(evidence, True), 'libc': 'image'},
                'network': None}
        with tempfile.TemporaryDirectory(prefix='private map ') as tmp:
            path = Path(tmp)/'node-offline.json'
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, 'wrong Node mappings'):
                node_report(path, 'offline')

    def test_offline_gate_requires_functional_evidence_array(self):
        from unittest.mock import patch
        import ci.checks as checks
        home = '/data/data/com.termux/files/home/.hermes-ft'
        installed = {k: v[1] for k, v in recipe.P['dependencies'].items()}
        functional = ['integer coercion', 'CSV to Markdown', 'libheif_info', 'process RSS']
        data = {'upstream': recipe.P['upstream'], 'psutil_source': recipe.P['psutil'],
                'platform': 'android', 'arch': 'aarch64', 'installed': installed,
                'modules': {k: k for k in installed}, 'bionic': recipe.P['termux_libc'],
                'venv': '/isolated/work/hft test/venv', 'home': home,
                'pm_state': home+'/install-state', 'functional': dict.fromkeys(functional, True)}
        with tempfile.TemporaryDirectory(prefix='functional probe ') as tmp:
            out = Path(tmp)/'out'
            out.mkdir()
            (out/'imports.json').write_text(json.dumps(data))
            (out/'version.txt').write_text('Hermes v1.0.8\n')
            (out/'webapp-help.txt').write_text('usage: webapp [--no-open]\n')
            with patch.object(checks, 'child_report', return_value=('paths', 'hash')), \
                    patch.object(checks, 'node_report', return_value={}):
                with self.assertRaisesRegex(ValueError, 'incomplete runtime probe'):
                    checks.offline(out)

    def test_offline_gate_requires_exact_locked_cli_version(self):
        from unittest.mock import patch
        import ci.checks as checks
        home = '/data/data/com.termux/files/home/.hermes-ft'
        installed = {k: v[1] for k, v in recipe.P['dependencies'].items()}
        data = {'upstream': recipe.P['upstream'], 'psutil_source': recipe.P['psutil'],
                'platform': 'android', 'arch': 'aarch64', 'installed': installed,
                'modules': {k: k for k in installed}, 'bionic': recipe.P['termux_libc'],
                'venv': '/isolated/work/hft test/venv', 'home': home,
                'pm_state': home+'/install-state',
                'functional': ['integer coercion', 'CSV to Markdown', 'libheif_info', 'process RSS']}
        with tempfile.TemporaryDirectory(prefix='version probe ') as tmp:
            out = Path(tmp)/'out'
            out.mkdir()
            (out/'imports.json').write_text(json.dumps(data))
            (out/'webapp-help.txt').write_text('usage: webapp [--no-open]\n')
            with patch.object(checks, 'child_report', return_value=('paths', 'hash')), \
                    patch.object(checks, 'node_report', return_value={}):
                (out/'version.txt').write_text('Hermes Agent v1.0.8 (2026-12-20)\n')
                self.assertEqual(checks.offline(out), ('paths', 'hash'))
                for version in ('Hermes v1.0.8-rc1\n', 'Hermes v1.0.8rc1\n',
                                'Hermes v1.0.8+local\n', 'Hermes v1.0.8.dev1\n'):
                    with self.subTest(version=version):
                        (out/'version.txt').write_text(version)
                        with self.assertRaisesRegex(ValueError, 'wrong CLI or Webapp'):
                            checks.offline(out)

    def test_offline_gate_checks_real_probe_fields_before_allowing_network(self):
        from test_m1_accept import python_reports
        cli = ROOT/'ci/checks.py'
        self.assertTrue(cli.is_file(), 'no runner gate for offline reports')
        home = '/data/data/com.termux/files/home/.hermes-ft'
        installed = {k: v[1] for k, v in recipe.P['dependencies'].items()}
        imports = {'upstream': recipe.P['upstream'], 'psutil_source': recipe.P['psutil'],
                   'platform': 'android', 'arch': 'aarch64', 'installed': installed,
                   'modules': {k: k for k in installed}, 'bionic': recipe.P['termux_libc'],
                   'venv': '/isolated/work/hft test/venv', 'home': home, 'pm_state': home+'/install-state',
                   'functional': ['integer coercion', 'CSV to Markdown', 'libheif_info', 'process RSS']}
        with tempfile.TemporaryDirectory(prefix='probe outputs ') as tmp:
            out = Path(tmp)/'out'
            out.mkdir()
            (out/'version.txt').write_text('Hermes v1.0.8\n')
            (out/'webapp-help.txt').write_text('usage: webapp [--no-open]\n')
            prefix = 'data/data/com.termux/files/usr/'
            node = 'tools/node/' + prefix
            ffmpeg = 'tools/ffmpeg/' + prefix
            libs = ['libz.so.1', 'libcares.so', 'libsqlite3.so', 'libffi.so', 'libcrypto.so.4',
                    'libssl.so.4', 'libicui18n.so.79', 'libicuuc.so.79', 'libicudata.so.79', 'libc++_shared.so']
            private = [node+'lib/'+lib for lib in libs]
            children: dict = {'node_version': 'v26.15.1', 'node': private, 'gateway': 'module-help',
                        'tools': ['rg', 'uv', 'ffprobe'], 'external_shell': 'verified',
                        **python_reports(external=False),
                        'ffmpeg': [ffmpeg+'lib/libavcodec.so.62', ffmpeg+'lib/libavformat.so.62',
                                   'runtime-libs/lib/libz.so.1']}
            offline = {'ok': True, 'mode': 'offline', 'node': 'v26.15.1', 'platform': 'android', 'arch': 'arm64',
                       'npm': '12.2.2', 'npx': '12.2.2', 'local': ['npm run smoke', 'npx hft-local'],
                       'maps': {'private': [node+'bin/node', *private], 'libc': 'image'}, 'network': None}
            (out/'children.json').write_text(json.dumps(children))
            (out/'node-offline.json').write_text(json.dumps(offline))

            def gate(**changed):
                (out/'imports.json').write_text(json.dumps({**imports, **changed}))
                return subprocess.run([sys.executable, '-IBS', cli, 'offline'], cwd=tmp,
                                      capture_output=True, text=True).returncode
            self.assertEqual(gate(), 0)
            legacy = {k:v for k,v in children.items() if k != 'tool_paths'}
            verified: dict = dict(children, **python_reports())
            missing = children['tool_paths']
            full = verified['tool_paths']
            no_pty = dict(missing['pty']['internal'], isatty=False)
            no_ssl = dict(full['execute_code']['external_python'])
            no_ssl['libraries'] = [p for p in no_ssl['libraries'] if '/libssl.' not in p]
            invalid = {
                'legacy':legacy,
                'wrong-pin':dict(children, tool_paths=dict(missing, upstream='f'*40)),
                'false-int':dict(children, tool_paths=dict(missing, complete=0)),
                'false-complete':dict(children, tool_paths=dict(missing, complete=True)),
                'external-hidden':dict(verified, tool_paths=missing),
                'mixed':dict(children, tool_paths=dict(missing, foreground=full['foreground'])),
                'missing-role':dict(children, tool_paths=dict(missing, background={})),
                'extra-status':dict(children, tool_paths=dict(missing, pty=dict(missing['pty'],
                                   external_python={'status':'not-installed', 'version':None}))),
                'internal-tty':dict(children, tool_paths=dict(missing, pty=dict(missing['pty'], internal=no_pty))),
                'external-ssl':dict(verified, tool_paths=dict(full, execute_code=dict(full['execute_code'],
                                    external_python=no_ssl))),
                'foreign-map':dict(children, ffmpeg=children['ffmpeg']+private[:1]),
                'duplicate-map':dict(children, node=private+private[:1]),
            }
            raw = json.dumps(children)
            rejected = {k:json.dumps(v) for k,v in invalid.items()}
            rejected['duplicate-key'] = raw.replace('"exit_code": 0', '"exit_code": 1, "exit_code": 0', 1)
            for case, payload in rejected.items():
                with self.subTest(offline=case):
                    (out/'children.json').write_text(payload)
                    self.assertNotEqual(gate(), 0)
            (out/'children.json').write_text(json.dumps(children))
            for key, wrong in [('home', '/work/old-profile'), ('pm_state', '/work/old-state'),
                               ('upstream', 'b'*40), ('bionic', {}), ('arch', 'armhf'), ('modules', {}),
                               ('installed', {**installed, 'psutil': '0'}), ('functional', [])]:
                with self.subTest(field=key):
                    self.assertNotEqual(gate(**{key: wrong}), 0)
            for name, payload, changes in [
                    ('children.json', children, [{'gateway': 'skipped'}, {'node': []}, {'ffmpeg': []},
                                                 {'internal': {}}, {'external_shell': 'failed'},
                                                 {'external_python': {'status': 'error'}}, {'tools': ['rg']}]),
                    ('node-offline.json', offline, [{'ok': False}, {'mode': None}, {'maps': {}}, {'network': {}},
                                                    {'npm': 'wrong'}, {'npx': 'wrong'}, {'local': []}])]:
                for change in changes:
                    with self.subTest(report=name, mutation=change):
                        (out/name).write_text(json.dumps({**payload, **change}))
                        self.assertNotEqual(gate(), 0)
                        (out/name).write_text(json.dumps(payload))
            for name, bad in [('children.json', '{}'), ('children.json', '{"ok":false}'),
                              ('node-offline.json', '{"mode":"online"}'), ('node-offline.json', 'not JSON'),
                              ('webapp-help.txt', 'usage:'), ('version.txt', 'v1.0.80')]:
                with self.subTest(name=name, bad=bad):
                    original = (out/name).read_bytes()
                    (out/name).write_text(bad)
                    self.assertNotEqual(gate(), 0)
                    (out/name).write_bytes(original)
            self.assertFalse((out/'receipt.json').exists())

            import os
            network = {'host': 'registry.npmjs.org', 'dns': {'lookup': 1, 'resolve4': 1},
                       'tls': {'protocol': 'TLSv1.3', 'authorized': True, 'wrongNameRejected': True}}
            work = Path(tmp)/'.work'
            from ci.native import record
            inputs = prepare_handoff(work)
            for name in verify.native_names():
                wheel_fixture(work/'build/native'/name)
            record(work/'build', HEAD, inputs, 'aarch64-linux-android', '3.14.6', {'clang':'test'}, {'h':'test'})
            seal = seal_handoff(work)
            (work/'first/runtime').mkdir(parents=True)
            (work/'first/runtime/provenance.json').write_bytes(b'fixture provenance\n')
            (out/'hermes-ft-aarch64.tar.gz').write_bytes(b'fixture')
            (out/'hermes-for-termux_1.0.8-1_aarch64.deb').write_bytes(b'deb-fixture')
            for name in ('compare', 'roundtrip'):
                (out/(name+'.json')).write_text(json.dumps({'entries': 5, 'tree_sha256': '1'*64}))
            audit = {'mode': 'check', 'ok': True, 'release_ready': False, 'page_scope': '4K-only',
                     'errors': [], 'revision': 'runtime-r1-'+'2'*64}
            (out/'audit.json').write_text(json.dumps(audit))
            before = {'ok': True, 'upstream': recipe.P['upstream'], 'git_tree': recipe.P['psutil_tree'],
                      'runtime_checked': False, 'installed': {}, 'errors': [], 'distributions': installed}
            (work/'before.json').write_text(json.dumps(before))
            after = {**before, 'runtime_checked': True, 'installed': {n: {'version': v} for n, v in installed.items()}}
            receipt = out/'receipt.json'
            def publish(net, actual=after):
                (out/'node-online.json').write_text(json.dumps({**offline, 'mode': 'online', 'network': net}))
                (out/'installed.json').write_text(json.dumps(actual))
                return subprocess.run([sys.executable, '-IBS', cli, 'receipt'], cwd=tmp, capture_output=True,
                                      env=dict(os.environ, GITHUB_SHA=HEAD, GITHUB_RUN_ID='1', GITHUB_RUN_ATTEMPT='1'))
            for case in ('legacy', 'mixed', 'internal-tty', 'external-ssl', 'duplicate-key'):
                with self.subTest(receipt=case):
                    (out/'children.json').write_text(rejected[case])
                    self.assertNotEqual(publish(network).returncode, 0)
                    self.assertFalse(receipt.exists())
            (out/'children.json').write_text(json.dumps(verified))
            self.assertEqual(gate(), 0)
            complete = publish(network)
            self.assertEqual(complete.returncode, 0, complete.stderr)
            summary = json.loads(receipt.read_bytes())
            with self.subTest(container='both'):
                self.assertEqual(summary['scope'], 'arm64-bionic-container-only')
                self.assertEqual(summary.get('tool_paths'), {
                    'routes':['foreground', 'background', 'pty', 'execute_code'],
                    'complete':True, 'internal':'verified', 'external_python':'verified'})
                self.assertIs(summary['tool_paths']['complete'], True)
                self.assertNotIn('libpython', receipt.read_text())
            receipt.unlink()
            (out/'children.json').write_text(json.dumps(children))
            for net in (None, {**network, 'dns': {'lookup': 0, 'resolve4': 1}},
                        {**network, 'tls': {**network['tls'], 'wrongNameRejected': False}}):
                self.assertNotEqual(publish(net).returncode, 0)
                self.assertFalse(receipt.exists())
            for bad in (before, {**after, 'installed': {}}, {**after, 'distributions': {}}):
                self.assertNotEqual(publish(network, bad).returncode, 0)
                self.assertFalse(receipt.exists())
            # A later change to a work copy must not enter the published digests.
            build = work/'build/native/build.json'
            saved = build.read_bytes()
            build.write_bytes(saved+b' ')
            rejected = publish(network)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn(b'native differs from KIT', rejected.stderr)
            self.assertFalse(receipt.exists())
            build.write_bytes(saved)
            final = publish(network)
            self.assertEqual(final.returncode, 0, final.stderr)
            result = json.loads(receipt.read_bytes())
            self.assertEqual(result['revision'], audit['revision'])
            self.assertFalse(result['release_ready'])
            self.assertEqual(result['sha256']['kit'], seal)
            self.assertEqual(result['sha256']['native'], recipe.sha(saved))
            self.assertEqual(result['sha256']['installed'], recipe.sha((out/'installed.json').read_bytes()))
            self.assertEqual(result['sha256']['deb'], recipe.sha((out/'hermes-for-termux_1.0.8-1_aarch64.deb').read_bytes()))
            self.assertEqual(result['sha256']['children'], recipe.sha((out/'children.json').read_bytes()))
            self.assertEqual(result['scope'], 'arm64-bionic-container-only')
            self.assertEqual(result.get('tool_paths'), {
                'routes':['foreground', 'background', 'pty', 'execute_code'],
                'complete':False, 'internal':'verified', 'external_python':'not-installed'})
            self.assertIs(result['tool_paths']['complete'], False)
            self.assertNotIn('libpython', receipt.read_text())
            self.assertNotIn(tmp, receipt.read_text())
