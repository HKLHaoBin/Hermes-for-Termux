#!/usr/bin/env python3
"""Fetch and verify public codec source/recipe evidence for the sealed kit.

This collector hashes downloads and never executes source, recipes, or patches.
The resulting directory is evidence input, not an assertion that the locked
Debian blobs were built from these files.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import time
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / 'policy' / 'termux-codec-source-manifest.json'
LOCK = HERE / 'materials.lock.json'
UA = 'Hermes-for-Termux-source-provenance/1.0'
HEX = set('0123456789abcdef')
EXPECTED_PACKAGES = {
    'ffmpeg', 'libaom', 'libdav1d', 'libde265', 'libdvdnav', 'libdvdread',
    'libheif', 'libjxl', 'libmp3lame', 'libopencore-amr', 'libopus',
    'librav1e', 'libtheora', 'libvidstab', 'libvo-amrwbenc', 'libvorbis',
    'libvpx', 'libwebp', 'libx264', 'libx265', 'rubberband', 'svt-av1',
    'xvidcore',
}


class LockedHTTPSRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, msg, headers, newurl):
        source = urlparse(request.full_url)
        target = urlparse(newurl)
        if target.scheme != 'https':
            raise ValueError(f'unpinned redirect: {request.full_url} -> {newurl}')
        if target.hostname == source.hostname:
            return super().redirect_request(request, file, code, msg, headers, newurl)
        source_parts = [part for part in source.path.strip('/').split('/') if part]
        target_parts = [part for part in target.path.strip('/').split('/') if part]
        if source.hostname == 'github.com' and target.hostname == 'codeload.github.com':
            if len(source_parts) < 2 or target_parts[:2] != source_parts[:2]:
                raise ValueError(f'unpinned GitHub redirect: {request.full_url} -> {newurl}')
        elif source.hostname == 'github.com' and target.hostname == 'release-assets.githubusercontent.com':
            if 'releases' not in source_parts or 'download' not in source_parts:
                raise ValueError(f'unpinned GitHub asset redirect: {request.full_url} -> {newurl}')
        elif source.hostname == 'downloads.sourceforge.net' and target.hostname.endswith('.dl.sourceforge.net'):
            if len(source_parts) < 3 or target_parts[:3] != source_parts[:3]:
                raise ValueError(f'unpinned SourceForge redirect: {request.full_url} -> {newurl}')
        elif source.hostname == 'downloads.xiph.org' and target.hostname == 'ftp.osuosl.org':
            if not source_parts or len(target_parts) < len(source_parts) \
                    or target_parts[-len(source_parts):] != source_parts:
                raise ValueError(f'unpinned Xiph redirect: {request.full_url} -> {newurl}')
        elif source.hostname == 'www.ffmpeg.org' and target.hostname == 'ffmpeg.org':
            if target.path != source.path:
                raise ValueError(f'unpinned FFmpeg redirect: {request.full_url} -> {newurl}')
        else:
            raise ValueError(f'unpinned redirect: {request.full_url} -> {newurl}')
        return super().redirect_request(request, file, code, msg, headers, newurl)


OPENER = build_opener(LockedHTTPSRedirectHandler())


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate JSON key: {key}')
        result[key] = value
    return result


def read_json(path: Path) -> dict:
    value = json.loads(path.read_bytes(), object_pairs_hook=reject_duplicate_keys)
    if not isinstance(value, dict):
        raise ValueError(f'JSON object required: {path}')
    return value


def valid_hex(value: object, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and not (set(value.lower()) - HEX)


def safe_relative(value: object) -> PurePosixPath:
    if not isinstance(value, str) or not value or '\\' in value or '//' in value:
        raise ValueError('invalid evidence path')
    parts = value.split('/')
    if any(part in {'', '.', '..'} for part in parts):
        raise ValueError(f'unsafe evidence path: {value}')
    path = PurePosixPath(*parts)
    if path.is_absolute() or path.as_posix() == 'manifest.json':
        raise ValueError(f'unsafe evidence path: {value}')
    return path


def reparse_point(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, 'is_junction', None)
        if is_junction is not None and is_junction():
            return True
        return bool(getattr(path.lstat(), 'st_file_attributes', 0) & 0x400)
    except OSError:
        return True


def plain_entries(root: Path):
    if reparse_point(root):
        raise ValueError('source evidence root is a reparse point')
    for entry in sorted(os.scandir(root), key=lambda item: item.name):
        path = Path(entry.path)
        if reparse_point(path):
            raise ValueError(f'source evidence reparse point: {path}')
        yield path
        if entry.is_dir(follow_symlinks=False):
            yield from plain_entries(path)


def package_values(rows, label):
    if type(rows) is not list or any(type(row) is not dict for row in rows):
        raise ValueError(f'invalid {label} rows')
    values = [row.get('package') for row in rows]
    if any(type(value) is not str for value in values):
        raise ValueError(f'invalid {label} package')
    return values


def load_policy() -> dict:
    source = read_json(MANIFEST)
    if type(source.get('schema')) is not int or source['schema'] != 1 \
            or type(source.get('errors')) is not list or source['errors'] != []:
        raise ValueError('invalid source manifest envelope')
    if not valid_hex(source.get('lock_sha256'), 64):
        raise ValueError('invalid source lock hash')
    if digest(LOCK.read_bytes()) != source['lock_sha256']:
        raise ValueError('source manifest is not bound to materials.lock.json')
    archives = source.get('archives')
    recipes = source.get('recipes')
    if type(archives) is not list or type(recipes) is not list:
        raise ValueError('invalid source manifest collections')
    archive_packages = package_values(archives, 'archive')
    recipe_packages = package_values(recipes, 'recipe')
    if (len(archives) != len(EXPECTED_PACKAGES) or len(recipes) != len(EXPECTED_PACKAGES)
            or set(archive_packages) != EXPECTED_PACKAGES or set(recipe_packages) != EXPECTED_PACKAGES
            or len(set(archive_packages)) != len(archive_packages)
            or len(set(recipe_packages)) != len(recipe_packages)):
        raise ValueError('source manifest package set/cardinality mismatch')
    material_data = read_json(LOCK)
    material_rows = material_data.get('materials')
    if type(material_rows) is not list:
        raise ValueError('invalid materials lock collection')
    if any(type(row) is not dict or type(row.get('name')) is not str
           or type(row.get('version')) is not str for row in material_rows):
        raise ValueError('invalid materials lock row')
    materials = {row['name']: row['version'] for row in material_rows}
    paths = set()
    for row in archives:
        if not isinstance(row, dict) or not isinstance(row.get('package'), str):
            raise ValueError('invalid archive row')
        if materials.get(row['package']) != row.get('version'):
            raise ValueError(f'archive version mismatch: {row["package"]}')
        path = safe_relative(row.get('path'))
        if len(path.parts) != 2 or path.parts[0] != 'archives' or path in paths:
            raise ValueError(f'archive path collision/namespace: {path}')
        paths.add(path)
        for field in ('sha256', 'expected_sha256'):
            if not valid_hex(row.get(field), 64):
                raise ValueError(f'invalid archive {field}: {row["package"]}')
        if row['sha256'] != row['expected_sha256'] or type(row.get('size')) is not int or row['size'] <= 0:
            raise ValueError(f'invalid archive size/hash: {row["package"]}')
        if not isinstance(row.get('url'), str) or not row['url'].startswith('https://'):
            raise ValueError(f'invalid archive URL: {row["package"]}')
    for package in recipes:
        if not isinstance(package, dict) or not valid_hex(package.get('commit'), 40):
            raise ValueError('invalid recipe package row')
        files = package.get('files')
        if not isinstance(files, list) or not files:
            raise ValueError(f'empty recipe: {package.get("package")}')
        for row in files:
            if not isinstance(row, dict) or not valid_hex(row.get('sha256'), 64):
                raise ValueError(f'invalid recipe file: {package.get("package")}')
            path = safe_relative(row.get('path'))
            prefix = ('recipes', package['package'])
            if len(path.parts) < 3 or path.parts[:2] != prefix or path in paths:
                raise ValueError(f'recipe path collision/namespace: {path}')
            paths.add(path)
            remote = safe_relative(row.get('remote_path'))
            if len(remote.parts) < 3 or remote.parts[:2] != ('packages', package['package']):
                raise ValueError(f'invalid recipe remote path: {package["package"]}')
            if type(row.get('size')) is not int or row['size'] < 0:
                raise ValueError(f'invalid recipe size: {package["package"]}')
    source['_paths'] = paths
    return source


def fetch(url: str, expected_size: int) -> bytes:
    last = None
    for attempt in range(5):
        try:
            request = Request(url, headers={'User-Agent': UA})
            with OPENER.open(request, timeout=120) as response:
                if response.status != 200:
                    raise RuntimeError(f'HTTP {response.status}: {url}')
                header = response.headers.get('Content-Length')
                if header and int(header) > expected_size:
                    raise ValueError(f'response exceeds declared size: {url}')
                chunks = []
                total = 0
                while total <= expected_size:
                    chunk = response.read(min(1024 * 1024, expected_size + 1 - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > expected_size:
                        raise ValueError(f'response exceeds declared size: {url}')
                return b''.join(chunks)
        except HTTPError as exc:
            last = exc
            if exc.code == 404:
                raise
            if exc.code not in {403, 408, 425, 429, 500, 502, 503, 504}:
                raise
        except URLError as exc:
            last = exc
        if attempt < 4:
            time.sleep(2 ** attempt)
    raise RuntimeError(f'download failed after retries: {url}: {last}')


def save(root: Path, row: dict, url: str) -> dict:
    relative = safe_relative(row['path'])
    target = (root / Path(*relative.parts)).resolve()
    if not target.is_relative_to(root.resolve()):
        raise ValueError(f'evidence path escapes output: {relative}')
    data = fetch(url, row['size'])
    actual = digest(data)
    expected = row.get('expected_sha256', row['sha256'])
    if actual != row['sha256'] or actual != expected or len(data) != row['size']:
        raise ValueError(f'evidence mismatch: {relative}')
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return {'path': relative.as_posix(), 'size': len(data), 'sha256': actual, 'url': url}


def canonical_result(source: dict) -> dict:
    return {
        'schema': 1,
        'lock_sha256': source['lock_sha256'],
        'archives': sorted((dict(row) for row in source['archives']), key=lambda row: row['path']),
        'recipes': sorted(({
            'package': package['package'],
            'commit': package['commit'],
            'files': sorted((dict(row) for row in package['files']), key=lambda row: row['path']),
        } for package in source['recipes']), key=lambda row: row['package']),
        'errors': [],
        'verified': True,
    }


def strict_equal(left, right) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return (left.keys() == right.keys()
                and all(strict_equal(left[key], right[key]) for key in left))
    if isinstance(left, list):
        return len(left) == len(right) and all(strict_equal(a, b) for a, b in zip(left, right))
    return left == right


def verify_output(out: Path) -> dict:
    source = load_policy()
    if not out.is_dir() or reparse_point(out):
        raise ValueError('source evidence directory missing')
    entries = list(plain_entries(out))
    for path in entries:
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) and not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
            raise ValueError(f'special source evidence entry: {path.relative_to(out).as_posix()}')
    entry_paths = {path.relative_to(out).as_posix() for path in entries}
    if 'manifest.json' not in entry_paths:
        raise ValueError('source evidence result manifest missing')
    result_path = out / 'manifest.json'
    result = read_json(result_path)
    if not strict_equal(result, canonical_result(source)):
        raise ValueError('source evidence result manifest mismatch')
    expected_paths = {path.as_posix() for path in source['_paths']} | {'manifest.json'}
    expected_dirs = set()
    for value in expected_paths - {'manifest.json'}:
        for parent in PurePosixPath(value).parents:
            if parent.as_posix() != '.':
                expected_dirs.add(parent.as_posix())
    actual_paths = set()
    for path in entries:
        relative = path.relative_to(out).as_posix()
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            if relative not in expected_dirs:
                raise ValueError(f'unexpected source evidence directory: {relative}')
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            actual_paths.add(relative)
        else:
            raise ValueError(f'special source evidence entry: {relative}')
    if actual_paths != expected_paths:
        raise ValueError('source evidence file set mismatch')
    checked = 0
    for row in source['archives']:
        path = out / Path(*safe_relative(row['path']).parts)
        data = path.read_bytes()
        if len(data) != row['size'] or digest(data) != row['sha256']:
            raise ValueError(f'source evidence hash mismatch: {row["path"]}')
        checked += 1
    for package in source['recipes']:
        for row in package['files']:
            path = out / Path(*safe_relative(row['path']).parts)
            data = path.read_bytes()
            if len(data) != row['size'] or digest(data) != row['sha256']:
                raise ValueError(f'source evidence hash mismatch: {row["path"]}')
            checked += 1
    return {'archives': len(source['archives']), 'recipes': len(source['recipes']), 'files': checked, 'errors': 0}


def fetch_bundle(out: Path) -> dict:
    source = load_policy()
    if out.exists():
        raise SystemExit(f'output exists: {out}')
    out.mkdir(parents=True)
    for row in source['archives']:
        save(out, row, row['url'])
    for package in source['recipes']:
        for row in package['files']:
            url = f"https://raw.githubusercontent.com/termux/termux-packages/{package['commit']}/{row['remote_path']}"
            save(out, row, url)
    (out / 'manifest.json').write_text(json.dumps(canonical_result(source), indent=2, sort_keys=True) + '\n', encoding='utf-8')
    summary = verify_output(out)
    print(json.dumps(summary | {'output': str(out)}, sort_keys=True))
    return summary


def main() -> None:
    if len(sys.argv) == 2:
        fetch_bundle(Path(sys.argv[1]).absolute())
    elif len(sys.argv) == 3 and sys.argv[1] == 'verify':
        print(json.dumps(verify_output(Path(sys.argv[2]).absolute()), sort_keys=True))
    else:
        raise SystemExit('usage: source-provenance.py OUTPUT | source-provenance.py verify OUTPUT')


if __name__ == '__main__':
    main()
