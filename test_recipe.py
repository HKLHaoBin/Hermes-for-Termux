import unittest
import subprocess
import tempfile
from pathlib import Path
import recipe


class RecipeTests(unittest.TestCase):
    def test_authenticated_snapshot(self):
        trust = Path(__file__).parent / 'trust'
        index = (trust / 'Packages').read_bytes()
        signed = (trust / 'InRelease').read_bytes()
        self.assertEqual(recipe.index_entry(signed, index)['Architecture'], 'aarch64')
        with self.assertRaises(ValueError):
            recipe.index_entry(signed, index.replace(b'aarch64', b'armhf'))
        with self.assertRaises(ValueError):
            recipe.index_entry(signed.replace(b' main/binary-aarch64/', b' other/'), index)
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

    def test_donor_tools_are_under_packages(self):
        hashes = {n: 'a'*64 for n in ('python','uv','node','npm','ripgrep','ffmpeg')}
        lock = {n:{'artifacts':{'any' if n == 'npm' else 'linux-arm64-bionic':{'sha256':h}}}
                for n,h in hashes.items()}
        wrapped = {'packages': {n:{'artifacts':[h]} for n,h in hashes.items()}, 'schema':1}
        recipe.check_tools(wrapped, lock)
        wrapped['packages']['node']['artifacts'] = ['b'*64]
        with self.assertRaises(ValueError):
            recipe.check_tools(wrapped, lock)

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
