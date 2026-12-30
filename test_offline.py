"""Component tests only; no downloads or Android command execution."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import recipe


class OfflineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def cli_failure(self, reason, *args):
        run = subprocess.run([sys.executable, '-B', recipe.HERE/'offline.py', *args],
                             capture_output=True, text=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn(reason, run.stderr)

    def test_freeze_refuses_preassembled_tree_before_publish(self):
        inputs = self.tmp/'input files'
        inputs.mkdir()
        (inputs/'runtime').mkdir()
        kit = self.tmp/'cold kit'
        self.cli_failure('unexpected input layout', 'freeze', inputs, self.tmp/'native', self.tmp/'web',
                         self.tmp/'codec', kit)
        self.assertFalse(kit.exists())

    def test_assemble_rejects_resealed_and_prebuilt_kits(self):
        import offline
        kit, dest = self.tmp/'kit', self.tmp/'new tree'
        kit.mkdir()
        (kit/'runtime').mkdir()
        prior = offline.seal(kit, {'head': 'a'*40})
        (kit/'manifest.json').unlink()
        (kit/'runtime/old').write_bytes(b'old')
        new = offline.seal(kit, {'head': 'a'*40})
        self.cli_failure('wrong seal', 'assemble', kit, prior, dest)
        self.cli_failure('kit layout', 'assemble', kit, new, dest)
        self.assertFalse(dest.exists())
        dest.mkdir()
        self.cli_failure('output already exists', 'assemble', kit, new, dest)
        self.assertEqual(list(dest.iterdir()), [])

    def test_assembly_requires_installed_distribution_set(self):
        import verify_inputs as verify
        from unittest.mock import patch
        site = self.tmp/recipe.SITE
        info = site/'sample-1.dist-info'
        info.mkdir(parents=True)
        self.assertTrue(hasattr(verify, 'installed_versions'), 'no final dependency check')
        with patch.dict(recipe.P, dependencies={'sample': [None, '1', 'sample-1-py3-none-any.whl']}):
            (info/'METADATA').write_text('Name: sample\nVersion: 2\n')
            with self.assertRaisesRegex(ValueError, 'installed distributions'):
                verify.installed_versions(self.tmp)
            (info/'METADATA').write_text('Name: sample\nVersion: 1\n')
            self.assertEqual(verify.installed_versions(self.tmp), {'sample': '1'})
            (site/'duplicate.dist-info').mkdir()
            (site/'duplicate.dist-info/METADATA').write_bytes((info/'METADATA').read_bytes())
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                verify.installed_versions(self.tmp)

    def test_compare_cold_trees(self):
        a, b = self.tmp/'first', self.tmp/'fresh cold'
        for d in (a, b):
            d.mkdir()
            (d/'file').write_bytes(b'data')
            (d/'link').symlink_to('file')

        def compare():
            return subprocess.run([sys.executable, '-B', recipe.HERE/'offline.py', 'compare', a, b],
                                  capture_output=True, text=True)
        ok = compare()
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(json.loads(ok.stdout)['entries'], 3)
        (b/'file').write_bytes(b'dirt')
        self.assertIn('different', compare().stderr)
        (b/'file').write_bytes(b'data')
        (b/'file').chmod(0o444)
        self.assertIn('different', compare().stderr)
        (b/'file').chmod(0o644)
        (b/'link').unlink()
        for d in (a, b):
            (d/'other').write_bytes(b'data')
        (b/'link').symlink_to('other')
        self.assertIn('different', compare().stderr)
        (b/'link').unlink()
        (b/'link').symlink_to('../first/file')
        self.assertIn('escape', compare().stderr)

    def test_detached_recipe_cannot_seal_ignored_policy_changes(self):
        import offline
        from unittest.mock import patch
        src = self.tmp/'repo'
        src.mkdir()
        def git(*args):
            return subprocess.check_output(['git', '-C', src, *args])
        git('init', '-q')
        for name in ('trust', 'policy'):
            (src/name).mkdir()
            (src/name/'rule').write_bytes(b'selected')
        (src/'recipe.py').write_bytes(b'original')
        (src/'.gitignore').write_text('untracked\n')
        git('add', '.')
        git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'recipe')
        git('checkout', '-q', '--detach')
        head = git('rev-parse', 'HEAD').decode().strip()
        with patch.object(offline, 'HERE', src), patch.object(offline, 'SCRIPTS', ('recipe.py',)), \
                patch.dict(offline.os.environ, GITHUB_SHA=head):
            self.assertEqual(offline.checkout_id()['head'], head)
            extra = src/'policy/untracked'
            extra.write_bytes(b'extra')
            with self.assertRaisesRegex(ValueError, 'recipe tree'):
                offline.checkout_id()
            extra.unlink()
            git('update-index', '--assume-unchanged', 'recipe.py')
            (src/'recipe.py').write_bytes(b'not selected')
            with self.assertRaisesRegex(ValueError, 'recipe tree'):
                offline.checkout_id()

    def test_source_archive_tree_not_just_commit_label(self):
        import offline
        src = self.tmp/'git'
        src.mkdir()
        def git(*args):
            return subprocess.check_output(['git', '-C', src, *args])
        git('init', '-q')
        (src/'dir').mkdir()
        (src/'dir/file').write_bytes(b'fixture')
        git('add', '.')
        git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'test')
        commit = git('rev-parse', 'HEAD').decode().strip()
        tree = git('rev-parse', 'HEAD^{tree}').decode().strip()
        raw = git('archive', 'HEAD')
        self.assertTrue(hasattr(offline, 'extract_git'), 'no offline tree verification')
        offline.extract_git(offline.archive_git(src, commit, tree), self.tmp/'app', commit, tree)
        self.assertEqual((self.tmp/'app/dir/file').read_bytes(), b'fixture')
        for data, rev in [(raw.replace(b'fixture', b'changed'), commit), (raw, '0'*40)]:
            with self.assertRaises(ValueError):
                offline.extract_git(data, self.tmp/rev, rev, tree)

    def test_install_locked_wheel(self):
        import base64
        import unittest.mock
        import hashlib
        import io
        import zipfile
        self.assertIn('def install_wheel(', (recipe.HERE/'verify_inputs.py').read_text(),
                      'no checked offline wheel installer')
        from verify_inputs import install_wheel
        name = 'sample-1-py3-none-any.whl'
        info = 'sample-1.dist-info/'
        def build(member='sample.py', damaged=False):
            raw = io.BytesIO()
            with zipfile.ZipFile(raw, 'w') as z:
                rows = []
                for key, data in [(member, b'pass'), (info+'METADATA', b'Name: sample\nVersion: 1\n'),
                                  (info+'WHEEL', b'Tag: py3-none-any\n')]:
                    h = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()
                    rows.append(f'{key},sha256={h},{len(data)}\n')
                    z.writestr(key, b'evil' if damaged and key == member else data)
                z.writestr(info+'RECORD', ''.join(rows)+info+'RECORD,,\n')
            return raw.getvalue()
        with unittest.mock.patch.dict(recipe.P, dependencies={'sample':[None,'1',name]}):
            for raw in (build('../escape'), build('/absolute'), build('x.pth'), build(damaged=True),
                        build('unlocked.so'), build('x\\nested'), build('sample-1.data/scripts/start')):
                with self.assertRaises(ValueError):
                    install_wheel(self.tmp, name, raw)
            self.assertEqual(list(self.tmp.iterdir()), [])
            install_wheel(self.tmp, name, build())
            self.assertEqual((self.tmp/'sample.py').read_bytes(), b'pass')
            with self.assertRaises(ValueError):
                install_wheel(self.tmp, name, build())

    def test_sealed_inputs_fail_closed(self):
        import offline
        self.assertTrue(hasattr(offline, 'seal'), 'no snapshot seal')
        data = self.tmp/'frozen'
        data.mkdir()
        item = data/'raw'
        item.write_bytes(b'locked')
        metadata = {'head': '1'*40}
        fingerprint = offline.seal(data, metadata)
        offline.check_seal(data, fingerprint, metadata)
        for bad, meta in [(fingerprint, {}), ('0'*64, metadata)]:
            with self.assertRaises(ValueError):
                offline.check_seal(data, bad, meta)
        extra = data/'unexpected'
        for mutation in ('extra', 'link', 'damage', 'missing'):
            if mutation == 'extra':
                extra.write_bytes(b'x')
            elif mutation == 'link':
                extra.unlink()
                extra.symlink_to('raw')
            elif mutation == 'damage':
                extra.unlink()
                item.write_bytes(b'broken')
            else:
                item.unlink()
            with self.assertRaises(ValueError):
                offline.check_seal(data, fingerprint, metadata)

    def test_build_handoff_requires_current_web_and_native_set(self):
        import verify_inputs as verify
        self.assertTrue(hasattr(verify, 'check_web'), 'no cold Webapp check')
        head = 'a'*40
        dist = self.tmp/'dist-webapp'
        dist.mkdir()
        files = {'index.html': b'hi', 'asset.js': b'js', '.marker': b'build'}
        for key, data in files.items():
            (dist/key).write_bytes(data)
        receipt = {'head': head, 'upstream': recipe.P['upstream'], 'lock': recipe.P['inputs']['pnpm-lock.yaml'],
                   'files': {k: recipe.sha(v) for k, v in files.items()}}
        (self.tmp/'webapp.json').write_text(json.dumps(receipt))
        verify.check_web(self.tmp, head)
        with self.assertRaises(ValueError):
            verify.check_web(self.tmp, 'b'*40)
        (dist/'.marker').unlink()
        with self.assertRaises(ValueError):
            verify.check_web(self.tmp, head)
        with self.assertRaises(ValueError):
            verify.check_native(self.tmp, head)
        self.assertEqual(len(verify.native_names()), 4)

    def test_web_receipt_rejects_duplicate_json_keys(self):
        import verify_inputs as verify
        head = 'a'*40
        dist = self.tmp/'dist-webapp'
        dist.mkdir()
        files = {'index.html': b'hi', 'asset.js': b'js'}
        for name, data in files.items():
            (dist/name).write_bytes(data)
        receipt = {'head': head, 'upstream': recipe.P['upstream'],
                   'lock': recipe.P['inputs']['pnpm-lock.yaml'],
                   'files': {k: recipe.sha(v) for k, v in files.items()}}
        digest, wrong = receipt['files']['asset.js'], '0'*64
        raw = json.dumps(receipt).replace(
            f'"asset.js": "{digest}"', f'"asset.js": "{wrong}", "asset.js": "{digest}"', 1)
        (self.tmp/'webapp.json').write_text(raw)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            verify.check_web(self.tmp, head)

    def test_native_receipt_rejects_duplicate_json_keys(self):
        import verify_inputs as verify
        from unittest.mock import patch
        head, inputs = 'a'*40, 'b'*64
        raw_wheel = b'wheel'
        for name in verify.native_names():
            (self.tmp/name).write_bytes(raw_wheel)
        wheels = {name: recipe.sha(raw_wheel) for name in verify.native_names()}
        build = {'head': head, 'inputs': inputs, 'upstream': recipe.P['upstream'],
                 'psutil': recipe.P['psutil'], 'builder': recipe.P['builder'],
                 'target': 'aarch64-linux-android', 'python': '3.14.6',
                 'packages': {'clang': 'fixture'},
                 'headers': {'Python.h': recipe.sha(b'fixture')}, 'wheels': wheels}
        base = json.dumps(build)
        name, digest = next(iter(wheels.items()))
        variants = (
            base.replace(f'"inputs": "{inputs}"',
                         f'"inputs": "{"c"*64}", "inputs": "{inputs}"', 1),
            base.replace(f'"{name}": "{digest}"',
                         f'"{name}": "{"0"*64}", "{name}": "{digest}"', 1))
        for raw in variants:
            (self.tmp/'build.json').write_text(raw)
            with patch.object(verify, 'wheel_files', return_value={}):
                with self.assertRaisesRegex(ValueError, 'duplicate'):
                    verify.check_native(self.tmp, head, inputs)

    def test_webapp_rejects_symlink_escape_before_copy(self):
        from unittest.mock import patch
        source = self.tmp/'source'
        dist = source/'apps/desktop/dist-webapp'
        dist.mkdir(parents=True)
        (dist/'index.html').write_bytes(b'hi')
        (dist/'main.js').write_bytes(b'js')
        outside = self.tmp/'secret'
        outside.write_bytes(b'outside')
        (dist/'leak').symlink_to(outside)
        out = self.tmp/'out'
        with patch.object(recipe, 'web_tools', return_value=[]), \
                patch.object(recipe.subprocess, 'check_output', return_value='linux-arm64'), \
                patch.object(recipe.subprocess, 'run', return_value=None):
            with self.assertRaisesRegex(ValueError, 'Webapp link'):
                recipe.webapp(source, self.tmp/'work', self.tmp/'store', out, 'a'*40)
        self.assertFalse(out.exists())

    def test_offline_webapp_rejects_symlink_escape_before_copy(self):
        import offline
        from unittest.mock import patch
        inputs = self.tmp/'inputs'
        inputs.mkdir()
        out = self.tmp/'out'
        outside = self.tmp/'secret'
        outside.write_bytes(b'outside')

        def sources(inputs_arg, app):
            dist = app/'apps/desktop/dist-webapp'
            dist.mkdir(parents=True)
            (dist/'index.html').write_bytes(b'hi')
            (dist/'main.js').write_bytes(b'js')
            (dist/'leak').symlink_to(outside)

        with patch.multiple(offline, layout=lambda value: None,
                            checkout_id=lambda: {'head': 'a'*40},
                            check_inputs=lambda value, meta: 'b'*64,
                            sources=sources), \
                patch.object(recipe, 'web_tools', return_value=[]), \
                patch.object(recipe.subprocess, 'check_output', return_value='linux-arm64'), \
                patch.object(recipe.subprocess, 'run', return_value=None):
            with self.assertRaisesRegex(ValueError, 'Webapp link'):
                offline.webapp(inputs, out)
        self.assertFalse(out.exists())

    def test_web_receipt_cannot_import_an_executable_payload(self):
        import verify_inputs as verify
        dist = self.tmp/'dist-webapp'
        dist.mkdir()
        files = {'index.html': b'hello', 'asset.js': b'javascript', 'asset.bin': b'\x7fELFpayload'}
        for name, data in files.items():
            (dist/name).write_bytes(data)
        receipt = {'head': 'a'*40, 'upstream': recipe.P['upstream'],
                   'lock': recipe.P['inputs']['pnpm-lock.yaml'],
                   'files': {k: recipe.sha(v) for k, v in files.items()}}
        (self.tmp/'webapp.json').write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, 'non-Webapp payload'):
            verify.check_web(self.tmp, receipt['head'])

    def test_native_receipt_requires_same_input_snapshot(self):
        import verify_inputs as verify
        for name in verify.native_names():
            (self.tmp/name).touch()
        (self.tmp/'build.json').write_text(json.dumps({'inputs': 'b'*64}))
        with self.assertRaisesRegex(ValueError, 'native input manifest mismatch'):
            verify.check_native(self.tmp, 'a'*40, 'c'*64)

    def test_preparation_refuses_foreign_cas_and_preassembled_payloads(self):
        import offline
        self.assertTrue(hasattr(offline, 'check_store'), 'no store-only fetch boundary')
        store = self.tmp/'cas'
        store.mkdir()
        key = recipe.sha(b'fixture')
        (store/key).write_bytes(b'fixture')
        lock = self.tmp/'lock.json'
        lock.write_text(json.dumps({'artifacts': [{'sha256': key}]}))
        offline.check_store(store, lock)
        for extra in ('runtime.tar.gz', '0'*64, recipe.sha(b'extra')):
            (store/extra).write_bytes(b'extra')
            with self.assertRaises(ValueError):
                offline.check_store(store, lock)
            (store/extra).unlink()
        (store/key).unlink()
        with self.assertRaises(ValueError):
            offline.check_store(store, lock)

    def test_collect_never_writes_into_its_source_stores_or_accepts_a_partial_snapshot(self):
        materials = self.tmp/'cold materials'
        node = self.tmp/'node'
        materials.mkdir()
        node.mkdir()
        for store in (materials, node):
            self.cli_failure('output inside inputs', 'collect', materials, node, store/'new')
            self.assertEqual(list(store.iterdir()), [])
        name = self.tmp/'new snapshot'
        self.cli_failure('source store required', 'collect', materials, node/'missing', name)
        self.assertFalse(name.exists())
        self.cli_failure('missing blob', 'collect', materials, node, name)
        self.assertFalse(name.exists())
        self.assertEqual(set(self.tmp.iterdir()), {materials, node})

    def test_prepare_refuses_output_inside_sealed_inputs(self):
        import offline
        inputs = self.tmp/'sealed inputs'
        inputs.mkdir()
        (inputs/'raw').write_bytes(b'locked')
        offline.seal(inputs, {'head': 'a'*40})
        output = inputs/'builder'
        self.cli_failure('output inside inputs', 'prepare', inputs, output)
        self.assertFalse(output.exists())

    def test_webapp_refuses_output_inside_sealed_inputs(self):
        import offline
        inputs = self.tmp/'sealed inputs'
        inputs.mkdir()
        (inputs/'raw').write_bytes(b'locked')
        offline.seal(inputs, {'head': 'a'*40})
        output = inputs/'webapp'
        self.cli_failure('output inside inputs', 'webapp', inputs, output)
        self.assertFalse(output.exists())

    def test_prepare_uses_immutable_inputs_not_live_download(self):
        import inspect
        import offline
        self.assertNotIn('fetch(', inspect.getsource(recipe.prepare), 'implicit online fallback')
        self.assertNotIn('fetch(', inspect.getsource(recipe.webapp))
        inputs = self.tmp/'inputs'
        inputs.mkdir()
        cmd = [sys.executable, '-B', recipe.HERE/'offline.py', 'prepare', inputs, self.tmp/'builder']
        run = subprocess.run(cmd, text=True, capture_output=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('input layout', run.stderr)
        self.assertFalse((self.tmp/'builder').exists())
        self.assertTrue(hasattr(offline, 'fetch'))
