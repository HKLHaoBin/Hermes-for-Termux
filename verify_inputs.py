"""Validate raw wheels before installing anything. Never execute their code."""
import base64
import csv
from email.parser import BytesParser
import hashlib
import io
import json
from pathlib import PurePosixPath
import stat
import struct
import zipfile

from recipe import P, SITE, canonical, require, sha


NATIVE = {
    'firecrawl-anydoc': ('cp310-abi3', 'anydoc/_anydoc.abi3.so'),
    'pillow-heif': ('cp314-cp314', '_pillow_heif.cpython-314-aarch64-linux-android.so'),
    'psutil': ('cp38-abi3', 'psutil/_psutil.abi3.so'),
    'pydantic-core': ('cp314-cp314', 'pydantic_core/_pydantic_core.cpython-314-aarch64-linux-android.so'),
}


def strict_json(raw):
    def unique(pairs):
        fields = dict(pairs)
        require(len(fields) == len(pairs), 'duplicate JSON field')
        return fields
    return json.loads(raw, object_pairs_hook=unique)


def elf_text(raw):
    """Hash the actual executable section, independent of patchelf's layout."""
    require(len(raw) >= 64 and raw[:6] == b'\x7fELF\x02\x01' and raw[18:20] == b'\xb7\x00', 'not AArch64')
    start, = struct.unpack_from('<Q', raw, 40)
    size, count, strings = struct.unpack_from('<HHH', raw, 58)
    require(size == 64 and strings < count and start+size*count <= len(raw), 'ELF sections')

    def section(index):
        offset, length = struct.unpack_from('<QQ', raw, start+index*size+24)
        require(length and offset+length <= len(raw), 'truncated ELF section')
        return raw[offset:offset+length]

    names = section(strings)
    codes = []
    for index in range(count):
        name, kind, flags = struct.unpack_from('<IIQ', raw, start+index*size)
        if names[name:name+6] == b'.text\0' and kind == 1 and flags & 4:
            codes.append(sha(section(index)))
    require(len(codes) == 1, 'missing or ambiguous ELF code')
    return codes[0]


def native_names():
    return {f"{key.replace('-', '_')}-{P['dependencies'][key][1]}-{abi}-android_24_arm64_v8a.whl"
            for key, (abi, _) in NATIVE.items()}


def wheel_files(name, raw):
    dist, version, python, abi, platform = name.removesuffix('.whl').split('-')
    key = canonical(dist)
    _, target, mode = P['dependencies'][key]
    require(version == target and (name in native_names() if key in NATIVE else name == mode), name)
    info = f'{dist}-{version}.dist-info/'
    files = {}
    seen = set()
    with zipfile.ZipFile(io.BytesIO(raw)) as wheel:
        for item in wheel.infolist():
            member = item.filename.rstrip('/')
            rel = PurePosixPath(member)
            require(member not in seen and rel.parts and rel.as_posix() == member and not rel.is_absolute()
                    and '..' not in rel.parts and '\\' not in member and ':' not in member
                    and not rel.parts[0].endswith('.data') and not member.endswith(('.pyc', '.pth'))
                    and item.orig_filename == item.filename and not stat.S_ISLNK(item.external_attr >> 16),
                    'unsafe wheel member: '+member)
            seen.add(member)
            if not item.is_dir():
                files[member] = wheel.read(item)
    require({n for n in files if n.endswith('.dist-info/RECORD')} == {info+'RECORD'}, name)
    meta = BytesParser().parsebytes(files[info+'METADATA'])
    tags = BytesParser().parsebytes(files[info+'WHEEL']).get_all('Tag', [])
    require(canonical(meta['Name']) == key and meta['Version'] == version and set(tags) ==
            {f'{tag}-{abi}-{platform}' for tag in python.split('.')}, 'metadata or ABI mismatch: '+name)
    record = info+'RECORD'
    rows = list(csv.reader(io.StringIO(files[record].decode())))
    require(len(rows) == len(files) and {r[0] for r in rows} == files.keys(), 'RECORD inventory: '+name)
    for member, checksum, size in rows:
        data = files[member]
        h = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()
        require((checksum, size) == (('', '') if member == record else ('sha256='+h, str(len(data)))),
                'RECORD mismatch: '+member)
    images = {n for n, data in files.items() if n.endswith('.so') or data.startswith(b'\x7fELF')}
    if key in NATIVE:
        require(images == {NATIVE[key][1]}, 'unexpected native contents: '+name)
    elif platform == 'any':
        require(not images, 'native image in pure wheel')
    for member in images:
        data = files[member]
        require(len(data) >= 64 and data[:6] == b'\x7fELF\x02\x01' and data[16:20] == b'\x03\x00\xb7\x00'
                and b'libc.so.6\x00' not in data and b'GLIBC_' not in data, 'not ARM64 Android: '+member)
    return files


def install_wheel(site, name, raw):
    files = wheel_files(name, raw)
    for member in files:
        path = site/member
        require(not path.exists() and not path.is_symlink() and path.resolve().is_relative_to(site.resolve())
                and not any(p.is_symlink() for p in path.parents), 'wheel collision: '+member)
    for member, data in files.items():
        path = site/member
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(data)
        path.chmod(0o644)
        require(path.read_bytes() == data, 'installed wheel member: '+member)
    return {'wheel': name, 'sha256': sha(raw), 'images': {n: sha(b) for n, b in files.items() if n.endswith('.so')}}


def installed_versions(root):
    versions = {}
    for directory in sorted((root/SITE).glob('*.dist-info')):
        meta = BytesParser().parsebytes((directory/'METADATA').read_bytes())
        name = canonical(meta['Name'])
        require(name not in versions, 'duplicate distribution: '+name)
        versions[name] = meta['Version']
    require(versions == {k: v[1] for k, v in P['dependencies'].items()}, 'installed distributions')
    return versions


def check_web(root, head):
    dist = root/'dist-webapp'
    web = strict_json((root/'webapp.json').read_bytes())
    paths = list(dist.rglob('*'))
    require(not dist.is_symlink() and not any(p.is_symlink() for p in paths), 'Webapp links')
    files = {}
    for path in paths:
        if path.is_dir():
            continue
        name = path.relative_to(dist).as_posix()
        data = path.read_bytes()
        require(not data.startswith((b'\x7fELF', b'!<arch>\n'))
                and not name.lower().endswith(('.whl', '.deb', '.tar', '.tar.gz', '.tar.xz', '.so', '.apk'))
                and path.name not in ('hermes-ft', 'pyvenv.cfg', 'install-stamp.json'),
                'non-Webapp payload: '+name)
        files[name] = sha(data)
    require(web == {'head': head, 'upstream': P['upstream'], 'lock': P['inputs']['pnpm-lock.yaml'],
                    'files': files} and 'index.html' in files and (dist/'index.html').stat().st_size
            and any(n.endswith('.js') for n in files), 'Webapp source or contents mismatch')


def check_native(directory, head, inputs=None):
    names = native_names()
    require({p.name for p in directory.iterdir()} == names | {'build.json'}, 'native set')
    build = strict_json((directory/'build.json').read_bytes())
    require(inputs and build.get('inputs') == inputs, 'native input manifest mismatch')
    require(build['head'] == head and build['upstream'] == P['upstream'] and build['psutil'] == P['psutil']
            and build['builder'] == P['builder'] and build['target'] == 'aarch64-linux-android'
            and build['python'] == '3.14.6' and build['packages'] and build['headers'], 'native build')
    hashes = {}
    for name in sorted(names):
        raw = (directory/name).read_bytes()
        wheel_files(name, raw)
        hashes[name] = sha(raw)
    require(hashes == build['wheels'], 'native wheel hashes')
