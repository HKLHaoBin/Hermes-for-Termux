"""Host-side PM contract; never execute a target program."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import recipe


class PayloadTests(unittest.TestCase):
    def test_stale_node_fact_cannot_be_certified_as_upgraded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)/'relocated payload'
            (root/'tools').mkdir(parents=True)
            (root/'app/pm').mkdir(parents=True)
            (root/'app/pm/lock.json').write_text('{}')
            (root/'tools/facts.json').write_text(json.dumps({'schema': 1, 'packages': {
                'node': {'version': '26.12.1', 'entry': 'node', 'artifacts': ['0'*64]}}}))
            run = subprocess.run([sys.executable, '-I', '-S', '-B', recipe.HERE/'m1_pm.py', root],
                                 capture_output=True, text=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn('unverified PM lock', run.stderr)
            self.assertFalse((root/'pm.json').exists())
