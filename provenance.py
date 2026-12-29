"""Deterministic build-input provenance for the sealed candidate payload."""
from __future__ import annotations

import hashlib
import subprocess
import tarfile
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


def _payload_path(package: str, member: str) -> str | None:
    prefix = 'data/data/com.termux/files/usr/'
    if not isinstance(package, str) or not isinstance(member, str) or not member.startswith(prefix):
        return None
    if package in {'ffmpeg', 'node', 'python'}:
        return f'tools/{package}/{member}'
    return 'runtime-libs/' + member[len(prefix):]


def map_payload(root: Path, package_members: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compare locked package members with their final assembled payload paths."""
    root = Path(root)
    result = []
    for member in package_members:
        package = member.get('package')
        name = member.get('member')
        final = _payload_path(package, name)
        if final is None:
            continue
        path = root / final
        row = {
            'package': package,
            'member': name,
            'final': final,
            'kind': member.get('kind'),
            'match': False,
        }
        if path.is_symlink():
            actual_target = str(path.readlink())
            row['final_target'] = actual_target
            row['match'] = member.get('kind') == 'link' and member.get('target') == actual_target
        elif path.is_file():
            actual_digest, actual_size = _digest(path)
            row.update({'final_sha256': actual_digest, 'final_size': actual_size})
            row['match'] = (member.get('kind') == 'file'
                            and member.get('sha256') == actual_digest
                            and member.get('size') == actual_size)
        result.append(row)
    result = sorted(result, key=lambda row: (row['final'], row['package'], row['member']))
    if any(not row['match'] for row in result):
        raise ValueError('payload member mismatch')
    return result


def deb_members(rows: Iterable[dict[str, Any]], store: Path) -> list[dict[str, Any]]:
    """Read runtime/library members from locked Debian blobs via dpkg-deb."""
    store = Path(store)
    result = []
    for row in rows:
        if row.get('kind') != 'deb':
            continue
        roles = set(row.get('roles', []))
        if 'library' not in roles and row.get('name') != 'ffmpeg':
            continue
        blob = store / row['sha256']
        if not blob.is_file():
            raise ValueError(f'material blob missing: {row.get("name")}')
        process = subprocess.Popen(
            ['dpkg-deb', '--fsys-tarfile', str(blob)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert process.stdout is not None and process.stderr is not None
        try:
            with tarfile.open(fileobj=process.stdout, mode='r|') as archive:
                for member in archive:
                    name = member.name.removeprefix('./')
                    if not name.startswith('data/data/com.termux/files/usr/'):
                        continue
                    if member.isfile():
                        stream = archive.extractfile(member)
                        if stream is None:
                            raise ValueError(f'unreadable deb member: {name}')
                        digest = hashlib.sha256()
                        size = 0
                        while chunk := stream.read(1024 * 1024):
                            digest.update(chunk)
                            size += len(chunk)
                        result.append({'package': row['name'], 'member': name, 'kind': 'file',
                                       'sha256': digest.hexdigest(), 'size': size})
                    elif member.issym():
                        result.append({'package': row['name'], 'member': name, 'kind': 'link',
                                       'target': member.linkname})
                    elif not member.isdir():
                        raise ValueError(f'unsupported deb member: {name}')
        finally:
            process.stdout.close()
        stderr = process.stderr.read().decode('utf-8', 'replace')
        rc = process.wait()
        if rc:
            raise ValueError(f'dpkg-deb failed for {row["name"]}: {stderr.strip()}')
    return sorted(result, key=lambda row: (row['package'], row['member']))


def build_provenance(
    rows: Iterable[dict[str, Any]],
    store: Path,
    *,
    candidate: dict[str, Any],
    inputs_sha256: str,
    kit_sha256: str,
    transformations: dict[str, Any] | None = None,
    payload_members: Iterable[dict[str, Any]] | None = None,
    codec_build: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a JSON-serialisable receipt fragment with fail-closed input binding."""
    if not isinstance(candidate, dict) or not candidate:
        raise ValueError('candidate identity required')
    _require_digest(inputs_sha256, 'inputs sha256')
    _require_digest(kit_sha256, 'kit sha256')
    if not isinstance(transformations, dict):
        raise ValueError('transformations must be an object')
    if not isinstance(codec_build, dict) or codec_build.get('schema') != 1:
        raise ValueError('codec build receipt required')
    if codec_build.get('candidate') != {
        'head': candidate.get('head'), 'inputs': inputs_sha256}:
        raise ValueError('codec build candidate mismatch')
    return {
        'schema': 1,
        'candidate': json.loads(json.dumps(candidate, sort_keys=True)),
        'inputs_sha256': inputs_sha256,
        'kit_sha256': kit_sha256,
        'materials': material_records(rows, store),
        'payload_members': json.loads(json.dumps(list(payload_members or []), sort_keys=True)),
        'transformations': json.loads(json.dumps(transformations, sort_keys=True)),
        'codec_build': json.loads(json.dumps(codec_build, sort_keys=True)),
    }
