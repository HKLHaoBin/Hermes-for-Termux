"""Recipe contracts only. No downloads, Docker, Android, or credential access."""
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile

import recipe
import verify_inputs as verify


ROOT = recipe.HERE
HEAD = 'c' * 40
INPUTS = 'd' * 64


def wheel_fixture(path):
    """Minimal non-runnable ZIP for the actual WIP wheel/RECORD reader."""
    dist, version, tag = path.stem.split('-', 2)
    info = f'{dist}-{version}.dist-info/'
    extension = verify.NATIVE[recipe.canonical(dist)][1]
    header = bytearray(64)
    header[:6] = b'\x7fELF\x02\x01'
    header[16:20] = b'\x03\0\xb7\0'
    rows = []
    with zipfile.ZipFile(path, 'x') as z:
        for name, data in [(extension, bytes(header)),
                           (info+'METADATA', f'Name: {dist}\nVersion: {version}\n'.encode()),
                           (info+'WHEEL', f'Tag: {tag}\n'.encode())]:
            z.writestr(name, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')
            rows.append(f'{name},sha256={digest},{len(data)}\n')
        z.writestr(info+'RECORD', ''.join(rows)+info+'RECORD,,\n')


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


class Workflow(unittest.TestCase):
    def test_parallel_jobs_join_only_current_official_frontend(self):
        path = ROOT/'.github/workflows/m1.yml'
        self.assertTrue(path.is_file(), 'no M1 build for the independent runtime branch')
        workflow = path.read_text(encoding='utf-8')
        self.assertIn('branches: [feat/issue-2-independent-runtime, integration/m1-runtime]', workflow)
        self.assertNotRegex(workflow, r'\b(main|needs|workflow_dispatch|pull_request|secrets|write|continue-on-error)\b')
        self.assertIn('permissions:\n  contents: read', workflow)
        for action in re.findall(r'uses: (\S+)', workflow):
            self.assertRegex(action, r'^actions/(checkout|upload-artifact|download-artifact)@[0-9a-f]{40}$')
        web, arm = workflow.split('\n  bionic:\n')
        for job, runner in [(web, 'ubuntu-24.04'), (arm, 'ubuntu-24.04-arm')]:
            self.assertIn(f'runs-on: {runner}\n', job)
            self.assertEqual(job.count('actions/checkout@'), 3)
            self.assertEqual(job.count('persist-credentials: false'), 3)
            self.assertIn('ref: ${{ github.sha }}', job)
            for key in ('upstream', 'psutil'):
                self.assertIn(f"ref: {recipe.P[key]}\n          path: .work/{key}", job)
            self.assertIn('bash ci/fetch.sh', job)
        prep = (ROOT/'ci/fetch.sh').read_text(encoding='utf-8')
        for check in ['git rev-parse HEAD', 'refs/tags/', 'unittest -v', 'offline.py fetch .work/inputs']:
            self.assertIn(check, prep)
        self.assertIn('offline.py webapp .work/inputs .work/web', web)
        self.assertIn('ci/web.py .work/web', web)
        self.assertIn('include-hidden-files: true', web)
        self.assertEqual(web.count('actions/upload-artifact@'), 1)
        self.assertEqual(web.split('path: |')[1].splitlines()[1:3],
                         ['            .work/web/dist-webapp', '            .work/web/webapp.json'])
        self.assertIn('m1-web-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}', workflow)
        self.assertIn('name: ${{ env.M1_WEB }}', web)
        self.assertIn('name: ${{ env.M1_WEB }}', arm)
        self.assertNotIn('mkdir .work/build', arm)
        self.assertIn('offline.py prepare .work/inputs .work/build', arm)
        self.assertIn('--platform linux/arm64 --user 1000:1000', arm)
        self.assertIn('$PWD/.work/build:/work', arm)
        self.assertLess(arm.index('bash /recipe/native.sh'), arm.index('actions/download-artifact@'))
        self.assertIn('digest-mismatch: error', arm)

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
        self.assertLess(yml.rindex('ci/web.py'), yml.index('bash ci/cold.sh'))
        cold = (ROOT/'ci/cold.sh').read_text(encoding='utf-8')
        stages = ['offline.py freeze .work/inputs .work/build/native .work/web .work/kit',
                  'sha256sum .work/kit/manifest.json', 'cold first runtime', "cold second 'cold runtime'",
                  'offline.py compare', 'm1_audit.py check']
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
                 'offline.py compare', 'chown -hR 1000:1000', '--network none',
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
        self.assertEqual(re.findall(r'path: (.+)', upload), ['out/receipt.json'])
        self.assertIn('if-no-files-found: error', upload)


class ContainerEvidence(unittest.TestCase):
    def test_offline_gate_checks_real_probe_fields_before_allowing_network(self):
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
            (out/'children.json').write_text('{"ok":true}')
            (out/'node-offline.json').write_text('{"mode":"offline"}')

            def gate(**changed):
                (out/'imports.json').write_text(json.dumps({**imports, **changed}))
                return subprocess.run([sys.executable, '-B', cli, 'offline'], cwd=tmp,
                                      capture_output=True, text=True).returncode
            self.assertEqual(gate(), 0)
            for key, wrong in [('home', '/work/old-profile'), ('pm_state', '/work/old-state'),
                               ('upstream', 'b'*40), ('bionic', {}), ('arch', 'armhf'), ('modules', {}),
                               ('installed', {**installed, 'psutil': '0'}), ('functional', [])]:
                with self.subTest(field=key):
                    self.assertNotEqual(gate(**{key: wrong}), 0)
            for name, bad in [('children.json', '{}'), ('children.json', '{"ok":false}'),
                              ('node-offline.json', '{"mode":"online"}'), ('node-offline.json', 'not JSON'),
                              ('webapp-help.txt', 'usage:'), ('version.txt', 'v1.0.80')]:
                with self.subTest(name=name, bad=bad):
                    original = (out/name).read_bytes()
                    (out/name).write_text(bad)
                    self.assertNotEqual(gate(), 0)
                    (out/name).write_bytes(original)
            self.assertFalse((out/'receipt.json').exists())
