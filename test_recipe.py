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
