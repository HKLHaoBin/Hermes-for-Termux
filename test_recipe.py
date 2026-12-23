import unittest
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
