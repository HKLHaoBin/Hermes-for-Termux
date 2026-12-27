import unittest
import subprocess
import tempfile
from pathlib import Path
import recipe


class RecipeTests(unittest.TestCase):
    def test_stamp_rejects_mixed_version_and_variable_build_time(self):
        import json
        stamp = dict(schemaVersion=2, commit=recipe.P['upstream'], commitDate=recipe.COMMIT_DATE,
                     branch='v1.0.8', builtAt='2026-12-20T06:33:43+00:00', dirty=False, source='ci',
                     distribution=None, updateMechanism='external', baseVersion='1.0.8',
                     displayVersion='1.0.8', distance=0, payload='runtime', tag='v1.0.8')
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp)
            path = app/'install-stamp.json'
            path.write_text(json.dumps(stamp))
            self.assertTrue(hasattr(recipe, 'check_stamp'), 'no assembled stamp check')
            recipe.check_stamp(app)
            for field, value in [('commit', 'f'*40), ('displayVersion', '1.1.0'), ('dirty', True),
                                 ('updateMechanism', 'self'), ('builtAt', 'local time'), ('distance', 1)]:
                path.write_text(json.dumps({**stamp, field: value}))
                with self.assertRaisesRegex(ValueError, 'stamp mismatch'):
                    recipe.check_stamp(app)

    def test_checkout_binds_the_original_tag_not_just_the_peeled_commit(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            def git(*argv):
                return subprocess.check_output(['git', '-C', repo, '-c', 'user.name=Test',
                                                '-c', 'user.email=test@example.invalid',
                                                '-c', 'tag.gpgSign=false', *argv], text=True).strip()
            git('init', '-q')
            git('commit', '-q', '--allow-empty', '-m', 'same tree')
            tag = 'v1.0.8'
            ref = 'refs/tags/'+tag
            git('tag', '-a', tag, '-m', 'trusted')
            original = git('rev-parse', ref)
            with patch.object(recipe, 'SOURCE', repo), patch.dict(
                    recipe.P, tag=tag, tag_object=original, upstream=git('rev-parse', 'HEAD'),
                    tree=git('rev-parse', 'HEAD^{tree}'), inputs={}):
                recipe.checkout()
                git('tag', '-f', '-a', tag, '-m', 'different tag object')
                with self.assertRaisesRegex(ValueError, 'upstream mismatch'):
                    recipe.checkout()
                git('tag', '-f', tag, 'HEAD')
                with self.assertRaisesRegex(ValueError, 'upstream mismatch'):
                    recipe.checkout()

    def test_authenticated_snapshot(self):
        trust = Path(__file__).parent / 'trust'
        index = (trust / 'Packages').read_bytes()
        signed = (trust / 'InRelease').read_bytes()
        self.assertEqual(recipe.index_entry(signed, index)['Architecture'], 'aarch64')
        with self.assertRaises(ValueError):
            recipe.index_entry(signed, index.replace(b'aarch64', b'armhf'))
        with self.assertRaises(ValueError):
            recipe.index_entry(signed.replace(b' main/binary-aarch64/', b' other/'), index)
    def test_local_inputs_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp)
            blob = store / recipe.sha(b'locked')
            blob.write_bytes(b'locked')
            self.assertTrue(hasattr(recipe, 'read_blob'), 'no CAS-only input path')
            self.assertEqual(recipe.read_blob(store, blob.name, 6), b'locked')
            for name, size in ((blob.name, 5), ('../'+blob.name, 6), ('0'*64, 6)):
                with self.assertRaises(ValueError):
                    recipe.read_blob(store, name, size)
            blob.write_bytes(b'broken')
            with self.assertRaises(ValueError):
                recipe.read_blob(store, blob.name, 6)

    def test_only_runtime_material(self):
        self.assertIsNone(recipe.allowed('app/hermes_cli/__init__.py'))
        self.assertIsNone(recipe.allowed('venv/bin/python'))
        self.assertIsNone(recipe.allowed('venv/pyvenv.cfg'))
        self.assertIsNone(recipe.allowed('pm-runtime/bin/python'))
        self.assertEqual(recipe.allowed('tools/python/bin/python'), 'tools/python/bin/python')
        self.assertEqual(recipe.allowed('runtime-libs/lib/libheif.so'), 'runtime-libs/lib/libheif.so')
        with self.assertRaises(ValueError):
            recipe.allowed('tools/../bin/hermes')

    def test_relocated_payload(self):
        import json
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as path:
            original = Path(path) / 'staging'
            base = 'tools/python/data/data/com.termux/files/usr/bin/python3.14'
            (original / base).parent.mkdir(parents=True)
            (original / base).touch()
            donor = original / recipe.SITE
            info = donor / 'sample-1.dist-info'
            info.mkdir(parents=True)
            (info/'METADATA').write_text('Name: sample\nVersion: 1\n')
            (info/'RECORD').write_text('sample.py,,\nold.pth,,\n')
            (donor/'sample.py').write_text('value = 42\n')
            (donor/'old.pth').write_text('/work/old-site\n')
            (original/'venv/pyvenv.cfg').write_text('home = /work/old-python\n')
            with patch.dict(recipe.P, dependencies={'sample':['1','1','reuse']}):
                recipe.keep_unchanged(original)
            moved = original.rename(Path(path) / 'moved root')
            self.assertTrue((moved/'manifest.json').is_file(), 'missing sealed payload manifest')
            manifest = json.loads((moved/'manifest.json').read_bytes())
            self.assertEqual((manifest['repo'], manifest['store'], manifest['target']),
                             ('app', 'tools', 'linux-arm64-bionic'))
            self.assertEqual(manifest['runtime']['commands']['hermes'], 'hermes-ft')
            self.assertEqual(manifest['runtime']['storePython'], base)
            venv = moved / manifest['venv']
            self.assertEqual(venv, moved/'venv')
            site = venv/'lib/python3.14/site-packages'
            self.assertEqual(site, moved/manifest['runtime']['sitePackages'])
            self.assertEqual((site/'sample.py').read_text(), 'value = 42\n')
            self.assertFalse((site/'old.pth').exists())
            self.assertFalse((moved/'site').exists())
            cfg = (venv/'pyvenv.cfg').read_text().splitlines()
            self.assertEqual(set(cfg), {'version = 3.14.6', 'include-system-site-packages = false'})
            for name in ('python', 'python3', 'python3.14'):
                link = venv/'bin'/name
                self.assertFalse(link.readlink().is_absolute())
                self.assertTrue(link.samefile(moved/base))

    def test_launcher_keeps_abi3_lookup_local_to_the_elf(self):
        import os
        with tempfile.TemporaryDirectory() as path:
            root = Path(path) / 'moved root'
            reporter = root/'venv/bin/python'
            reporter.parent.mkdir(parents=True)
            # Report what the launcher actually exports, without executing Android code.
            reporter.write_bytes(b'#!/bin/sh\nprintf "%s\\n" "${LD_LIBRARY_PATH+set}" "$HERMES_PYTHON" "$@"\n')
            reporter.chmod(0o755)
            (root/'hermes-ft').write_bytes((recipe.HERE/'hermes-ft').read_bytes())
            lib = root/'tools/python/data/data/com.termux/files/usr/lib'
            lib.mkdir(parents=True)
            (lib/'libpython3.so').touch()
            env = {**os.environ, 'LD_LIBRARY_PATH':'/work/old-lib'}
            cmd = ['sh', '-c', 'pwd -P; exec sh ./hermes-ft --verify-runtime']
            # The moved ABI3 -> libpython3.so edge is checked by the ELF install
            # test in test_m1_python. A process-wide path would taint child tools.
            cwd, search, python, *args = subprocess.check_output(cmd, env=env, cwd=root, text=True).splitlines()
            self.assertEqual(search, '')  # unset, not even an empty path element
            self.assertEqual(python, cwd+'/venv/bin/python')
            self.assertEqual(args, ['-I', '-B', cwd+'/probe.py'])

    def test_donor_tools_are_under_packages(self):
        hashes = {n: 'a'*64 for n in ('python','uv','node','npm','ripgrep','ffmpeg')}
        lock = {n:{'artifacts':{'any' if n == 'npm' else 'linux-arm64-bionic':{'sha256':h}}}
                for n,h in hashes.items()}
        wrapped = {'packages': {n:{'artifacts':[h]} for n,h in hashes.items()}, 'schema':1}
        recipe.check_tools(wrapped, lock)
        wrapped['packages']['node']['artifacts'] = ['b'*64]
        with self.assertRaises(ValueError):
            recipe.check_tools(wrapped, lock)

    def test_runtime_icu_placeholder_repaired_from_pinned_source(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root/'runtime-libs/share/doc/libicu/LICENSE'
            path.parent.mkdir(parents=True)
            path.write_bytes(b'404: Not Found')
            recipe.repair_runtime_icu_notice(root)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                             'e55522d81edc687a341a4411e0776e54ca654e90147f354a90458aaced4116af')
            self.assertNotEqual(path.read_bytes(), b'404: Not Found')

    def test_component_notices_are_installed_from_hashed_sources(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'payload'
            expected = {
                'tools/npm/lib/node_modules/npm/node_modules/@npmcli/agent/LICENSE':
                    ('license-sources/component-notices/npm-agent-5.0.2.txt',
                     '1480fe7d3c947d1b7d4629d778ffcbe512f6725dc49d0d7793bbcbb470650852'),
                'tools/npm/lib/node_modules/npm/node_modules/@sigstore/verify/LICENSE':
                    ('license-sources/component-notices/sigstore-verify-4.1.0.txt',
                     'd2a6c25feda9612ca2778549ed96858cf8b9baaaa71c2abbace4a2f642ecb65c'),
                'tools/npm/lib/node_modules/npm/node_modules/proxy-agent-negotiate/LICENSE':
                    ('license-sources/component-notices/proxy-agent-negotiate-1.1.0.txt',
                     'dd0261d85185c1860da1314584c0183cb849b10ae8fbd135da7d128f5cf943f2'),
                'tools/npm/lib/node_modules/npm/node_modules/spdx-exceptions/LICENSE':
                    ('license-sources/component-notices/spdx-exceptions-2.5.0.txt',
                     'd405994c917bd90fc249fe5694966d6872f818718dacadd970ec7791aeac3dca'),
                'tools/npm/lib/node_modules/npm/node_modules/spdx-license-ids/LICENSE':
                    ('license-sources/component-notices/spdx-license-ids-3.0.23.txt',
                     '6d5183480e473057e5ee93a7f7659b0cc0dfc42acfa545cbcbeda225a9bf45cc'),
                'venv/lib/python3.14/site-packages/fetch_use-0.4.0.dist-info/LICENSE':
                    ('license-sources/component-notices/fetch-use-0.4.0.txt',
                     'cbc0b572099c848cc9f36c5794088b50d3dd3169d2abcdbddac7700e881272bf'),
            }
            self.assertEqual({path: (source, digest) for path, source, digest in
                              recipe.COMPONENT_NOTICE_SPECS}, expected)
            recipe.install_component_notices(root)
            for relative, (source_name, digest) in expected.items():
                destination = root / relative
                source = recipe.HERE / source_name
                self.assertTrue(destination.is_file())
                self.assertFalse(destination.is_symlink())
                self.assertEqual(destination.read_bytes(), source.read_bytes())
                self.assertEqual(recipe.sha(destination.read_bytes()), digest)
            with self.assertRaisesRegex(ValueError, 'component notice already exists'):
                recipe.install_component_notices(root)
            fake = Path(tmp) / 'fake-source'
            for source_name, _ in expected.values():
                path = fake / source_name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'tampered\n')
            with patch.object(recipe, 'HERE', fake):
                with self.assertRaisesRegex(ValueError, 'unexpected component notice source'):
                    recipe.install_component_notices(Path(tmp) / 'tampered-payload')
            python_only = Path(tmp) / 'python-only'
            recipe.install_component_notices(python_only, include_python=False)
            self.assertFalse((python_only / 'venv/lib/python3.14/site-packages/fetch_use-0.4.0.dist-info/LICENSE').exists())
            staged = Path(tmp) / 'staged-order'
            recipe.install_component_notices(staged, include_python=False)
            for relative in expected:
                destination = staged / relative
                if relative.startswith('venv/'):
                    self.assertFalse(destination.exists())
                else:
                    self.assertTrue(destination.is_file())
            recipe.install_component_notices(staged, only_python=True)
            self.assertTrue((staged / 'venv/lib/python3.14/site-packages/fetch_use-0.4.0.dist-info/LICENSE').is_file())

    def test_requires_exact_published_snapshot(self):
        trust = Path(__file__).parent / 'trust'
        with self.assertRaises(ValueError):
            recipe.index_entry((trust/'InRelease').read_bytes()+b'changed', (trust/'Packages').read_bytes())

    def test_dirty_source_rejected_including_index_and_ignored(self):
        with tempfile.TemporaryDirectory() as path:
            repo = Path(path)
            def git(*args):
                subprocess.run(['git','-C',repo,*args], check=True, capture_output=True)
            git('init','-q')
            (repo/'.gitignore').write_text('ignored\n')
            git('add','.')
            git('-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','seed')
            recipe.clean_source(repo)
            (repo/'ignored').write_text('extra')
            with self.assertRaises(ValueError):
                recipe.clean_source(repo)
            (repo/'ignored').unlink()
            (repo/'.gitignore').write_text('new\n')
            with self.assertRaises(ValueError):
                recipe.clean_source(repo)
            git('add','.')
            with self.assertRaises(ValueError):
                recipe.clean_source(repo)

    def test_libc_uses_exact_system_target_in_termux_docker(self):
        from probe import mapped_bionic
        target = '/data/data/com.termux/files/usr/opt/aosp/lib64/libc.so'
        self.assertTrue(mapped_bionic([target], target))
        for path in ('/system/lib64/libc.so', '/apex/com.android.runtime/lib64/bionic/libc.so'):
            self.assertTrue(mapped_bionic([path], path))
        for path in ('/tmp/libc.so', '/work/libc.so', '/system/fake/libc.so',
                     target.replace('lib64', 'lib'), target+'.6'):
            self.assertFalse(mapped_bionic([path], target), path)
        self.assertFalse(mapped_bionic([target], '/system/lib64/libc.so'))
        self.assertFalse(mapped_bionic(['/tmp/libc.so'], '/tmp/libc.so'))
