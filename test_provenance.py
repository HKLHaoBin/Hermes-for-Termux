import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from provenance import build_provenance, material_records


class ProvenanceTests(unittest.TestCase):
    def test_material_records_bind_locked_blob_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp)
            raw = b"locked deb bytes\n"
            digest = hashlib.sha256(raw).hexdigest()
            (store / digest).write_bytes(raw)
            rows = [{
                'name': 'libheif', 'kind': 'deb', 'roles': ['library'],
                'version': '1.23.6', 'sha256': digest, 'size': len(raw),
                'urls': ['https://example.invalid/libheif.deb'],
            }]
            result = material_records(rows, store)
            self.assertEqual(result, [{
                'name': 'libheif', 'kind': 'deb', 'roles': ['library'],
                'version': '1.23.6', 'sha256': digest, 'size': len(raw),
                'urls': ['https://example.invalid/libheif.deb'],
                'blob_size': len(raw), 'blob_sha256': digest,
            }])

    def test_material_records_reject_missing_or_changed_blob(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp)
            rows = [{
                'name': 'libx265', 'kind': 'deb', 'roles': ['library'],
                'version': '4.3', 'sha256': '0' * 64, 'size': 1, 'urls': [],
            }]
            with self.assertRaises(ValueError):
                material_records(rows, store)

    def test_build_provenance_binds_candidate_and_transform(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp)
            raw = b"material"
            digest = hashlib.sha256(raw).hexdigest()
            (store / digest).write_bytes(raw)
            rows = [{
                'name': 'ffmpeg', 'kind': 'deb', 'roles': ['tool'],
                'version': '8.1.3', 'sha256': digest, 'size': len(raw),
                'urls': ['https://example.invalid/ffmpeg.deb'],
            }]
            result = build_provenance(
                rows, store,
                candidate={'head': 'a' * 40, 'run': '1', 'attempt': '1'},
                inputs_sha256='b' * 64, kit_sha256='c' * 64,
                transformations={'relocated': {'runtime-libs/lib/libx.so': {
                    'before': 'd' * 64, 'after': 'e' * 64,
                }}},
            )
            self.assertEqual(result['schema'], 1)
            self.assertEqual(result['candidate']['head'], 'a' * 40)
            self.assertEqual(result['inputs_sha256'], 'b' * 64)
            self.assertEqual(result['materials'][0]['blob_sha256'], digest)
            self.assertIn('relocated', result['transformations'])


if __name__ == '__main__':
    unittest.main()
