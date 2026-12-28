"""Deterministic build-input provenance for the sealed candidate payload."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable


_HEX64 = set('0123456789abcdef')


def _digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _require_digest(value: Any, field: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or set(value.lower()) - _HEX64:
        raise ValueError(f'invalid {field}')
    return value.lower()


def _copy_row(row: dict[str, Any]) -> dict[str, Any]:
    required = ('name', 'kind', 'roles', 'version', 'sha256', 'size', 'urls')
    if not isinstance(row, dict) or any(key not in row for key in required):
        raise ValueError('incomplete material row')
    if not isinstance(row['name'], str) or not row['name']:
        raise ValueError('invalid material name')
    if not isinstance(row['kind'], str) or not row['kind']:
        raise ValueError('invalid material kind')
    if not isinstance(row['roles'], list) or not all(isinstance(role, str) for role in row['roles']):
        raise ValueError('invalid material roles')
    if not isinstance(row['version'], str) or not row['version']:
        raise ValueError('invalid material version')
    digest = _require_digest(row['sha256'], 'material sha256')
    if not isinstance(row['size'], int) or row['size'] < 0:
        raise ValueError('invalid material size')
    if not isinstance(row['urls'], list) or not all(isinstance(url, str) for url in row['urls']):
        raise ValueError('invalid material urls')
    return {
        'name': row['name'],
        'kind': row['kind'],
        'roles': sorted(set(row['roles'])),
        'version': row['version'],
        'sha256': digest,
        'size': row['size'],
        'urls': list(row['urls']),
    }


def material_records(rows: Iterable[dict[str, Any]], store: Path) -> list[dict[str, Any]]:
    """Verify and copy every locked material's exact blob into a manifest."""
    store = Path(store)
    records = []
    for row in rows:
        record = _copy_row(row)
        blob = store / record['sha256']
        if not blob.is_file():
            raise ValueError(f'material blob missing: {record["name"]}')
        actual_digest, actual_size = _digest(blob)
        if actual_digest != record['sha256'] or actual_size != record['size']:
            raise ValueError(f'material blob mismatch: {record["name"]}')
        record['blob_size'] = actual_size
        record['blob_sha256'] = actual_digest
        records.append(record)
    return sorted(records, key=lambda row: (row['kind'], row['name'], row['version']))


def build_provenance(
    rows: Iterable[dict[str, Any]],
    store: Path,
    *,
    candidate: dict[str, Any],
    inputs_sha256: str,
    kit_sha256: str,
    transformations: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a JSON-serialisable receipt fragment with fail-closed input binding."""
    if not isinstance(candidate, dict) or not candidate:
        raise ValueError('candidate identity required')
    _require_digest(inputs_sha256, 'inputs sha256')
    _require_digest(kit_sha256, 'kit sha256')
    if not isinstance(transformations, dict):
        raise ValueError('transformations must be an object')
    return {
        'schema': 1,
        'candidate': json.loads(json.dumps(candidate, sort_keys=True)),
        'inputs_sha256': inputs_sha256,
        'kit_sha256': kit_sha256,
        'materials': material_records(rows, store),
        'transformations': json.loads(json.dumps(transformations, sort_keys=True)),
    }
