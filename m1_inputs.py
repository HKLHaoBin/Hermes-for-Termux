"""Pinned M1 material store. Only fetch is allowed to use the network."""
import argparse
import base64
import csv
from concurrent.futures import ThreadPoolExecutor
from email.parser import BytesParser
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def blob_path(store, item):
    require(re.fullmatch('[0-9a-f]{64}', item['sha256']), 'invalid sha256')
    require(type(item['size']) is int and 0 < item['size'] <= 256 << 20, 'invalid size')
    path = Path(store) / item['sha256']
    require(not path.is_symlink(), 'symlink in store')
    return path


def checked_blob(store, item):
    """Verify the same immutable bytes that the consumer parses."""
    path = blob_path(store, item)
    require(path.is_file(), 'missing blob: ' + item['name'])
    require(path.stat().st_size == item['size'], 'wrong size: ' + item['name'])
    with path.open('rb') as f:
        raw = f.read(item['size'] + 1)
    require(len(raw) == item['size'] and sha(raw) == item['sha256'], 'wrong sha256: ' + item['name'])
    return raw


class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(urllib.parse.urlsplit(newurl).scheme == 'https', 'non-HTTPS redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url):
    return urllib.request.build_opener(HTTPSRedirect()).open(url, timeout=90)


def _is_transient(e):
    # URLError covers DNS/reset/timeout before an HTTP response; HTTPError is
    # its subclass, so a 404/4xx response is deliberately not retried here.
    if isinstance(e, urllib.error.HTTPError):
        return e.code in (408, 429) or 500 <= e.code < 600
    if isinstance(e, urllib.error.URLError):
        return True
    if isinstance(e, (TimeoutError, ConnectionError)):
        return True
    return isinstance(e, http.client.HTTPException)


def acquire(store, item, get=download, attempts=3, sleep=time.sleep):
    """Retry unavailable locations, never change versions or overwrite corrupt evidence.

    A transient network error (URLError/reset/timeout or a retryable HTTP
    status) on a URL is retried on that same URL up to ``attempts`` attempts
    in total with a small bounded backoff, before falling through to the
    next URL. A 404 from a fallback URL stays a single, non-fatal attempt
    for that URL (the prefer_mirror record keeps applying), and hash/size
    verification after any successful download is unchanged.
    """
    path = blob_path(store, item)
    if path.exists():
        checked_blob(store, item)
        return 'cached'
    errors = []
    urls = item['urls'][::-1] if item.get('prefer_mirror') else item['urls']
    for url in urls:
        require(urllib.parse.urlsplit(url).scheme == 'https', 'non-HTTPS URL')
        raw = None
        last_error = None
        for attempt in range(attempts):
            try:
                with get(url) as response:
                    raw = response.read(item['size'] + 1)
                last_error = None
                break
            except (OSError, http.client.HTTPException) as e:
                last_error = e
                if attempt + 1 < attempts and _is_transient(e):
                    sleep(0.5 * (attempt + 1))
                    continue
                break
        if raw is None:
            e = last_error
            errors.append(f'{urllib.parse.urlsplit(url).hostname}: {getattr(e, "code", type(e).__name__)}')
            continue
        require(len(raw) == item['size'], 'wrong size: ' + item['name'])
        require(sha(raw) == item['sha256'], 'wrong sha256: ' + item['name'])
        with tempfile.TemporaryDirectory(dir=store) as tmp:
            staged = Path(tmp) / 'download'
            staged.write_bytes(raw)
            # Publish without clobbering a competing fetch or following a symlink.
            try:
                os.link(staged, path)
            except FileExistsError:
                pass
            checked_blob(store, item)
        return url
    raise ValueError('unavailable: ' + item['name'] + ' ' + ', '.join(errors))


HERE = Path(__file__).resolve().parent
LOCK_SHA = 'f25772adb067f8b8b52bce54f9e9424814112722f4e4676c86b5c434d62dca41'


def fingerprint(obj):
    return sha(json.dumps(obj, sort_keys=True, separators=(',', ':')).encode())


def inventory():
    lock = json.loads((HERE / 'materials.lock.json').read_bytes())
    require(fingerprint(lock) == LOCK_SHA, 'material lock changed')
    return lock['materials']


def read_material(store, url, digest, size=None):
    """Offline equivalent of recipe.fetch, with STORE bound by its caller."""
    item = next((r for r in inventory() if r['sha256'] == digest and url in r['urls']), None)
    if item is None:
        raise ValueError('material not locked')
    require(size is None or size == str(item['size']) or
            (type(size) is int and size == item['size']), 'size not locked')
    return checked_blob(store, item)


def check_store(store, rows, fetch=False):
    if fetch:
        store.mkdir(parents=True, exist_ok=True)
    require(store.is_dir() and not store.is_symlink(), 'not a store directory')

    def check(item):
        try:
            if fetch:
                return acquire(store, item), None
            checked_blob(store, item)
            return None, None
        except (ValueError, OSError) as e:
            return None, str(e) if isinstance(e, ValueError) else type(e).__name__

    with ThreadPoolExecutor(8) as pool:
        records = dict(zip((r['sha256'] for r in rows), pool.map(check, rows), strict=True))
    errors = {h: err for h, (_, err) in records.items() if err}
    result = {'count': len(rows) - len(errors), 'errors': errors}
    if fetch:
        result['locations'] = {h: src for h, (src, _) in records.items() if src}
    return result


def safe_path(name):
    require(not any(c in name for c in '\\:\0\r\n') and
            all(p not in ('', '.', '..') and not p.endswith((' ', '.')) for p in name.split('/'))
            and not name.lower().endswith(('.pth', '.pyc')), 'unsafe path')


def wheel_files(raw, name, version, abi):
    require(abi in ('py3-none-any', 'py2.py3-none-any'), 'not a pure Python wheel')
    files = {}
    seen = set()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        require(sum(i.file_size for i in z.infolist()) <= 128 << 20, 'wheel too large')
        for member in z.infolist():
            key = member.filename
            safe_path(key.removesuffix('/'))
            require(key == member.orig_filename and key.casefold() not in seen, 'duplicate wheel member')
            seen.add(key.casefold())
            require(not key.split('/')[0].endswith('.data'), 'wheel requires data installation')
            kind = stat.S_IFMT(member.external_attr >> 16)
            if member.is_dir():
                require(kind in (0, stat.S_IFDIR), 'wheel directory type')
                continue
            require(kind in (0, stat.S_IFREG), 'wheel link or special file')
            data = z.read(member)
            require(not data.startswith(b'\x7fELF') and not key.lower().endswith(('.so', '.dll', '.pyd')),
                    'native code in pure wheel')
            files[key] = data
    dirs = {p.split('/')[0] for p in files if p.split('/')[0].endswith('.dist-info')}
    require(len(dirs) == 1, 'ambiguous dist-info')
    folder = dirs.pop()
    canonical = lambda s: re.sub(r'[-_.]+', '-', s.lower())
    require(canonical(folder) == canonical(f'{name}-{version}.dist-info'), 'wheel directory mismatch')
    record = folder + '/RECORD'
    require(record in files, 'missing RECORD')
    found = set()
    for key, digest, size in csv.reader(io.StringIO(files[record].decode()), strict=True):
        require(key in files and key not in found, 'RECORD ownership mismatch')
        found.add(key)
        data = files[key]
        expected = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')
        require((digest, size) == (('', '') if key == record else ('sha256=' + expected, str(len(data)))),
                'RECORD content mismatch')
    require(found == files.keys(), 'incomplete RECORD')
    msg = BytesParser().parsebytes(files.get(folder + '/METADATA', b''))
    tags = BytesParser().parsebytes(files.get(folder + '/WHEEL', b''))
    require(canonical(msg.get('Name', '')) == name and msg.get_all('Version') == [version]
            and tags.get_all('Root-Is-Purelib') == ['true']
            and set(tags.get_all('Tag', [])) == {p + '-none-any' for p in abi.split('-')[0].split('.')},
            'wheel identity mismatch')
    return files


def runtime_directory(path):
    """Check every original prefix before folding '..', including the one it cancels."""
    path = path.absolute()
    try:
        for prefix in (*reversed(path.parents), path):
            if not stat.S_ISDIR(prefix.lstat().st_mode) or prefix.is_junction():
                return None
        resolved = path.resolve(strict=True)
    except OSError:
        return None
    return resolved if resolved == Path(os.path.normpath(path)) else None


def replace(store, root, rows):
    diff = json.loads((HERE / 'python-diff.json').read_bytes())
    require(fingerprint(diff) == 'ba9eab049ee2448f9a2adfc8fdbd0d6ee8f40a0d6ae78322eec59425564366cb',
            'Python diff changed')
    site = runtime_directory(root / 'venv/lib/python3.14/site-packages')
    require(site is not None, 'not a prepared site or linked path')
    items = {r['sha256']: r for r in rows}
    current = {}
    for f in site.rglob('*'):
        require(not f.is_symlink() and not f.is_junction() and f.resolve() == f, 'link in site')
        if not f.is_dir():
            require(f.is_file() and f.stat().st_nlink == 1, 'special file in site')
            current[f.relative_to(site).as_posix()] = f.read_bytes()
    output = {}
    used = set()
    receipt = []
    retained = []
    for name, row in diff['distributions'].items():
        if row['action'] not in ('replace', 'retain'):
            continue
        prefix = row['directory'] + '/'
        record = prefix + 'RECORD'
        require(record in current, 'missing donor RECORD: ' + name)
        owned = {}
        for key, _, _ in csv.reader(io.StringIO(current[record].decode()), strict=True):
            # Only the signed donor's exact RECORD may refer to discarded scripts.
            if key.startswith('../../../'):
                continue
            safe_path(key)
            require(key in current and key not in used, 'donor RECORD ownership: ' + name)
            used.add(key)
            owned[key] = current[key]
        require(fingerprint({k: [len(b), sha(b)] for k, b in owned.items()}) == row['donor_files'],
                'donor RECORD or bytes changed: ' + name)
        if row['action'] == 'replace':
            item = items[row['material']]
            files = wheel_files(checked_blob(store, item), name, row['target'], item['abi'])
            expected = {k: b for k, b in owned.items() if k not in {
                record, prefix + 'INSTALLER', prefix + 'REQUESTED', prefix + 'uv_cache.json'}}
            require({k: b for k, b in files.items() if k != record} == expected, 'wheel differs: ' + name)
            receipt.append({'name': name, 'version': row['target'], 'sha256': item['sha256'],
                            'files': len(files), 'record_sha256': sha(files[record])})
        else:
            files = owned
            retained.append(name)
        require(output.keys().isdisjoint(files), 'duplicate ownership')
        output.update(files)
    require(used == current.keys() and receipt, 'unexpected donor files or empty replacement')
    with tempfile.TemporaryDirectory(dir=site.parent) as t:
        staged = Path(t) / 'new'
        backup = Path(t) / 'old'
        for key, data in output.items():
            f = staged / key
            f.parent.mkdir(parents=True, exist_ok=True)
            with f.open('xb') as stream:
                stream.write(data)
            require(f.read_bytes() == data, 'staging readback mismatch')
        site.rename(backup)
        try:
            staged.rename(site)
        except BaseException:
            backup.rename(site)
            raise
    return {'replaced': receipt, 'retained': retained}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['fetch', 'verify', 'replace'])
    parser.add_argument('store', type=Path)
    parser.add_argument('root', type=Path, nargs='?')
    args = parser.parse_args()
    if (args.command == 'replace') != (args.root is not None):
        parser.error('ROOT is required only for replace')
    try:
        rows = inventory()
        result = check_store(args.store, rows, fetch=args.command == 'fetch')
        if args.root is not None and not result['errors']:
            result.update(replace(args.store, args.root, rows))
    except (ValueError, OSError, csv.Error) as e:
        result = {'errors': {'inputs': str(e) if isinstance(e, (ValueError, csv.Error)) else type(e).__name__}}
    print(json.dumps(result, sort_keys=True))
    return int(bool(result['errors']))


if __name__ == '__main__':
    raise SystemExit(main())
