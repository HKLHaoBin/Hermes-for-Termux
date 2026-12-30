"""Offline M1 payload audit. Read candidate bytes, never import or execute them."""
import argparse
from collections import namedtuple
from email.parser import BytesHeaderParser
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
POLICY = json.loads((HERE / 'policy/runtime.json').read_bytes())
LIBRARY_SUFFIX = re.compile(r'\.(?:so(?:\.\d+)*|node)$')


def issue(code, path, **details):
    return {'code': code, 'path': path, **details}


class PlatformProvider(str):
    pass


PLATFORM_PROVIDER = PlatformProvider('android')


class InvalidELF(ValueError):
    pass


def require(condition, code='elf-format'):
    if not condition:
        raise InvalidELF(code)


# ELF64 program headers are what is mapped. Section names, extension suffixes,
# embedded compiler strings and the host's ldd are not loader evidence.
Segment = namedtuple('Segment', 'kind flags off va pa size mem align')


def android_notes(data):
    pos = 0
    while pos < len(data):
        namesz, descsz, kind = struct.unpack_from('<III', data, pos)
        start = pos + 12
        desc = start + ((namesz + 3) & ~3)
        pos = desc + ((descsz + 3) & ~3)
        require(pos <= len(data))
        if kind == 1 and data[start:start + namesz] == b'Android\0':
            require(descsz >= 4)
            yield struct.unpack_from('<I', data, desc)[0]


def dynamic(data, segment, loads):
    def offset(va, size):
        matches = [h.off + va - h.va for h in loads if h.va <= va and va + size <= h.va + h.size]
        require(len(matches) == 1)
        return matches[0]

    require(segment.size % 16 == 0 and segment.size <= 65536)
    require(offset(segment.va, segment.size) == segment.off)
    tags = {}
    for pos in range(segment.off, segment.off + segment.size, 16):
        tag, value = struct.unpack_from('<qQ', data, pos)
        if tag == 0:
            break
        if tag in (1, 5, 10, 14, 15, 29):  # NEEDED, STRTAB, STRSZ, SONAME, RPATH, RUNPATH
            require(tag == 1 or tag not in tags)
            tags.setdefault(tag, []).append(value)
    else:
        raise InvalidELF('elf-format')
    require(5 in tags and 10 in tags)
    size = tags[10][0]
    start = offset(tags[5][0], size)
    end = start + size
    require(size and data[start] == 0 and data[end - 1] == 0)
    require(data.find(b'\0GLIBC_', start, end) == -1, 'non-bionic')

    def string(i):
        require(i < size)
        stop = data.find(b'\0', start + i, min(end, start + i + 4096))
        require(stop != -1)
        return data[start + i:stop].decode('ascii')

    def library(i):
        name = string(i)
        require(re.fullmatch(r'[A-Za-z0-9_+.~-]+', name) and name not in ('.', '..'), 'library-path')
        require(not re.match(r'(?:ld-linux|libc\.so\.6|ld-musl)', name), 'non-bionic')
        return name

    return {'needed': [library(i) for i in tags.get(1, [])],
            'soname': library(tags[14][0]) if 14 in tags else None,
            'runpath': string(tags[29][0]).split(':') if 29 in tags else [],
            'rpath': string(tags[15][0]).split(':') if 15 in tags else []}


def page_properties(headers, loads):
    require(all(h.align >= 4096 and not h.align & (h.align - 1)
                and (h.va - h.off) % h.align == 0 for h in loads), 'load-4k')
    relro = [h for h in headers if h.kind == 0x6474e552 and h.mem]  # PT_GNU_RELRO
    require(len(relro) <= 1)
    status, end = 'absent', None
    if relro:
        start = relro[0].va
        end = start + relro[0].mem
        cursor = start
        for lo, hi in sorted((h.va, h.va + h.mem) for h in loads if h.mem):
            if hi <= cursor:
                continue
            require(lo <= cursor)
            cursor = max(cursor, hi)
            if cursor >= end:
                break
        require(cursor >= end)
        page_start = start - start % 16384
        writable_head = page_start < start and any(
            h.flags & 2 and h.va < start and h.va + h.mem > page_start for h in loads)
        if end % 16384 == 0:
            status = 'writable-head' if writable_head else 'aligned'
        else:
            page_end = ((end // 16384) + 1) * 16384
            writable_tail = any(h.flags & 2 and h.va < page_end and h.va + h.mem > end
                                for h in loads)
            if writable_tail:
                status = 'writable-tail'
            elif writable_head:
                status = 'writable-head'
            else:
                status = 'end-of-load'
    pages = [(h, h.va // 16384, (h.va + h.mem - 1) // 16384) for h in loads if h.mem]
    conflicting_pages = any(
        a.flags != b.flags and max(a_lo, b_lo) <= min(a_hi, b_hi)
        for i, (a, a_lo, a_hi) in enumerate(pages)
        for b, b_lo, b_hi in pages[i + 1:])
    return {'min_load_align': min(h.align for h in loads),
            'incongruent_16k': conflicting_pages or any((h.va - h.off) % 16384 != 0 for h in loads),
            'relro': status, 'relro_end': end,
            'loads': [{'offset': h.off, 'address': h.va, 'align': h.align,
                       'flags': h.flags, 'memsz': h.mem, 'filesz': h.size} for h in loads]}


def parse_elf(data):
    header = struct.unpack_from('<16sHHI3QI6H', data)
    ident, kind, machine, version, entry, phoff, _, _, ehsize, stride, count = header[:11]
    require(ident[:7] == b'\x7fELF\x02\x01\x01' and machine == 183, 'elf-abi')
    require(version == 1 and ehsize == 64 and kind in (1, 2, 3))
    row = {'type': kind, 'machine': machine, 'class': 64, 'endian': 'little', 'entry': entry,
           'interpreter': None, 'needed': [], 'api': None, 'runpath': [], 'rpath': [], 'soname': None}
    if kind == 1:  # ET_REL (e.g., CPython's python.o) is not a loadable DSO.
        require(count == 0)
        return row
    require(stride == 56 and 0 < count <= 512 and phoff >= 64
            and phoff <= len(data) - stride * count)
    headers = [Segment(*struct.unpack_from('<II6Q', data, phoff + i * stride)) for i in range(count)]
    require(all(h.off + h.size <= len(data) for h in headers))
    loads = [h for h in headers if h.kind == 1]
    require(loads and all(h.mem >= h.size for h in loads))
    row.update(page_properties(headers, loads))
    row['entry_executable'] = any(
        h.flags & 1 and entry % 4 == 0 and h.va <= entry
        and entry + 4 <= min(h.va + h.size, h.va + h.mem) for h in loads)
    notes = []
    for h in headers:
        if h.kind == 4:  # PT_NOTE
            require(h.size <= 65536)
            notes.extend(android_notes(data[h.off:h.off + h.size]))
        if h.kind == 3:  # PT_INTERP
            require(not row['interpreter'] and data[h.off:h.off + h.size] == b'/system/bin/linker64\0',
                    'elf-interpreter')
            row['interpreter'] = 'linker64'
    if notes:
        require(len(set(notes)) == 1)
        row['api'] = notes[0]
    tables = [h for h in headers if h.kind == 2]
    if kind == 2:
        require(not tables and not row['interpreter'] and entry, 'elf-interpreter')
    else:
        require(len(tables) == 1)
        row.update(dynamic(data, tables[0], loads))
    return row


def report_paths(value, aliases, field=None):
    """Redact account-like path segments only after all real path and ELF checks."""
    if isinstance(value, str) and '@' in value:
        parts = value.split('/')
        for i, part in enumerate(parts):
            if '@' not in part:
                continue
            if part in aliases:
                parts[i] = aliases[part]
            elif ((i and parts[i - 1] == 'node_modules') or (field == 'name' and i == 0 and len(parts) == 2)) \
                    and re.fullmatch(r'@[a-z0-9][a-z0-9._-]{0,212}', part):
                continue  # npm scope, not an email address
            else:
                parts[i] = 'sha256-' + hashlib.sha256(part.encode('utf-8', 'surrogatepass')).hexdigest()
        return '/'.join(parts)
    if isinstance(value, list):
        return [report_paths(item, aliases) for item in value]
    if isinstance(value, dict):
        result = {report_paths(k, aliases): report_paths(v, aliases, k) for k, v in value.items()}
        if len(result) != len(value):
            raise OSError('ambiguous report paths')
        return result
    return value


class Tree:
    """No traversal through symlinks, including when looking up providers."""

    def __init__(self, root):
        self.root = root
        self.files = {}
        self.dirs = {}
        self.links = {}
        self.elf = {}
        self.consumed_links = set()
        self.aliases = {}
        self.errors = []
        self.blockers = []
        self.scan(root)
        for name, record in self.links.items():
            try:
                record['resolved'] = self.resolve(name)
            except ValueError:
                self.errors.append(issue('unsafe-link', name))
                continue
            if LIBRARY_SUFFIX.search(name) and record['resolved'] not in self.elf:
                self.errors.append(issue('not-elf', name))
        if not self.elf:
            self.errors.append(issue('empty-runtime', '.'))

    def scan(self, directory):
        for entry in sorted(os.scandir(directory), key=lambda e: e.name):
            path = Path(entry.path)
            name = path.relative_to(self.root).as_posix()
            st = entry.stat(follow_symlinks=False)
            mode = stat.S_IMODE(st.st_mode)
            expected = None
            if name.rpartition('/')[0] == 'app/contributors/emails':
                # Two pinned 100644 Git blobs have addresses ending in .so.
                # Bind exact relative paths to their own bytes, not a directory exemption.
                key = hashlib.sha256(name.encode('utf-8', 'surrogatepass')).hexdigest()
                if '@' in entry.name:
                    self.aliases[entry.name] = 'sha256-' + key
                if name.endswith('.so'):
                    expected = POLICY['contributor_blobs'].get(key)
            if expected and not stat.S_ISREG(st.st_mode):
                self.errors.append(issue('contributor-mismatch', name))
            if ':' in name or '\\' in name or not name.isprintable() or path.is_junction():
                self.errors.append(issue('unsafe-entry', name))
            elif stat.S_ISLNK(st.st_mode):
                target = os.readlink(path).replace(os.sep, '/')
                if (target.startswith('/') or ':' in target or '\\' in target
                        or not target.isprintable()):
                    self.links[name] = {'target': None}
                else:
                    self.links[name] = {'target': target}
            elif stat.S_ISDIR(st.st_mode):
                self.dirs[name] = mode
                self.scan(path)
            elif stat.S_ISREG(st.st_mode):
                with path.open('rb') as f:
                    magic = f.read(4)
                    f.seek(0)
                    digest = hashlib.file_digest(f, 'sha256').hexdigest()
                self.files[name] = {'mode': mode, 'size': st.st_size, 'sha256': digest}
                if magic == b'\x7fELF':
                    if expected:
                        self.errors.append(issue('contributor-mismatch', name))
                    try:
                        if st.st_size > 256 * 1024 * 1024:
                            raise InvalidELF('elf-size')
                        data = path.read_bytes()
                        require(hashlib.sha256(data).hexdigest() == digest, 'file-changed')
                        row = self.elf[name] = parse_elf(data)
                        if row['api'] is not None and not 21 <= row['api'] <= POLICY['android_api']:
                            self.errors.append(issue('api-level', name))
                    except InvalidELF as exc:
                        self.errors.append(issue(str(exc), name))
                    except (struct.error, UnicodeError, OverflowError):
                        self.errors.append(issue('elf-format', name))
                elif LIBRARY_SUFFIX.search(name):
                    if expected != digest or mode & 0o7111:
                        self.errors.append(issue('not-elf', name))
            else:
                self.errors.append(issue('unsafe-entry', name))

    def resolve(self, path):
        parts = []
        todo = list(reversed(path.split('/')))
        hops = 0
        while todo:
            part = todo.pop()
            if part in ('', '.'):
                continue
            if part == '..':
                if not parts:
                    raise ValueError('outside payload')
                parts.pop()
                continue
            here = '/'.join([*parts, part])
            if here in self.links:
                hops += 1
                target = self.links[here]['target']
                if not target or hops > 40:
                    raise ValueError('invalid link')
                todo.extend(reversed(target.split('/')))
            elif here in self.dirs or (not todo and here in self.files):
                parts.append(part)
            else:
                raise ValueError('missing')
        return '/'.join(parts)


def search_directories(tree, name, row):
    parent = name.rpartition('/')[0]
    for token in row['runpath']:
        origin, slash, tail = token.partition('/')
        if origin not in ('$ORIGIN', '${ORIGIN}'):
            continue
        try:
            directory = tree.resolve(parent + slash + tail)
        except ValueError:
            continue
        if directory in tree.dirs or not directory:
            yield directory


def providers(tree):
    for name, row in tree.elf.items():
        search = list(search_directories(tree, name, row))
        row['search'] = search
        row['providers'] = found = {}
        for lib in row['needed']:
            candidates = [lib if not d else f'{d}/{lib}' for d in search]
            match = next((p for p in candidates if p in tree.files or p in tree.links), None)
            if not match:
                if lib in POLICY['android_libraries']:
                    found[lib] = PLATFORM_PROVIDER
                else:
                    tree.errors.append(issue('missing-needed', name, needed=lib))
                continue
            if match in tree.links:
                tree.consumed_links.add(match)
            target = tree.links[match].get('resolved') if match in tree.links else match
            provider = tree.elf.get(target)
            if not provider or provider['type'] != 3 or provider['interpreter']:
                tree.errors.append(issue('bad-provider', name, needed=lib))
                continue
            identity = provider['soname']
            # The locked Termux Vulkan loader also ships this unversioned copy.
            alias = (lib == 'libvulkan.so' and identity == 'libvulkan.so.1'
                     and target == 'runtime-libs/lib/libvulkan.so'
                     and tree.files[target]['sha256'] == tree.files.get(target + '.1', {}).get('sha256'))
            if identity and identity != lib and not alias:
                tree.errors.append(issue('soname-mismatch', name, needed=lib, provider=target))
                continue
            found[lib] = target


U = 'data/data/com.termux/files/usr'
RG = 'tools/ripgrep/rg'
NATIVE = [f'tools/{tool}/{U}/bin/{exe}' for tool, exe in (
    ('node', 'node'), ('python', 'python3.14'), ('uv', 'uv'), ('ffmpeg', 'ffmpeg'))]


def validate_runtime(tree):
    materials = []
    for key in ('pins.json', 'node.lock.json', 'materials.lock.json'):
        reference = HERE / key
        try:
            raw = reference.read_bytes()
            value = json.loads(raw, object_pairs_hook=unique_fields)
            valid = isinstance(value, dict) and value and hashlib.sha256(raw).hexdigest() == \
                tree.files.get(key, {}).get('sha256')
        except (ValueError, OSError):
            valid = False
        if not valid:
            tree.errors.append(issue('lock-mismatch', key))
        elif key == 'materials.lock.json' and isinstance(value.get('materials'), list):
            materials = value['materials']
    for path in [*NATIVE, RG, 'hermes-ft', 'bin/node', 'bin/npm', 'bin/npx']:
        actual = tree.links.get(path, {}).get('resolved', path)
        record = tree.files.get(actual, {})
        if not record.get('size') or (os.name != 'nt' and not record['mode'] & stat.S_IXUSR):
            tree.errors.append(issue('missing-entry', path))
        if path in NATIVE:
            row = tree.elf.get(actual, {})
            if not row.get('interpreter'):
                tree.errors.append(issue('missing-executable-elf', path))
            if not row.get('entry_executable'):
                tree.errors.append(issue('missing-executable-entry', path))
        if path == RG and tree.elf.get(actual, {}).get('type') != 2:
            tree.errors.append(issue('expected-static-rg', path))
    for name, link in tree.links.items():
        if (name.startswith('tools/node/') and LIBRARY_SUFFIX.search(name)
                and name not in tree.consumed_links):
            target = link.get('resolved')
            if target and not target.startswith('tools/node/'):
                tree.errors.append(issue('mixed-node-libraries', name, provider=target))
    for name, row in tree.elf.items():
        if row['type'] == 1:
            if not name.endswith('.o'):
                tree.errors.append(issue('unexpected-relocatable', name))
            continue
        if row['type'] == 2 and name != RG:
            tree.errors.append(issue('unexpected-static', name))
        if row['type'] == 2 and not row['entry_executable']:
            tree.errors.append(issue('missing-executable-entry', name))
        if row['api'] is None and name != RG:
            data_only = re.fullmatch(r'libicudata\.so(?:\.\d+)*', name.split('/')[-1])
            if not data_only or row['needed'] or row['interpreter']:
                tree.errors.append(issue('missing-api', name))
                tree.blockers.append(issue('unverified-api', name))
        if row['rpath'] or len(row['search']) != len(row['runpath']):
            tree.errors.append(issue('unsafe-runpath', name))
            row['runpath'] = row['rpath'] = ['<rejected>']
        node_actual = tree.links.get(NATIVE[0], {}).get('resolved', NATIVE[0])
        if name == node_actual and not name.startswith('tools/node/'):
            tree.errors.append(issue('mixed-node-libraries', NATIVE[0], provider=name))
        for dest in row['search'] + list(row['providers'].values()):
            if dest is not PLATFORM_PROVIDER and name.startswith('tools/node/') != (dest + '/').startswith('tools/node/'):
                tree.errors.append(issue('mixed-node-libraries', name, provider=dest))
        for lib in row['providers']:
            if lib in POLICY['android_libraries'] and row['providers'][lib] is not PLATFORM_PROVIDER:
                tree.errors.append(issue('shadowed-platform', name, needed=lib))
    return materials


def evidence_bytes(tree, path):
    """Read only inventoried regular files. Never read a metadata-supplied path."""
    record = tree.files.get(path)
    if not record or record['size'] > 1024 * 1024:
        return None
    with (tree.root / path).open('rb') as stream:
        data = stream.read(record['size'] + 1)
    if hashlib.sha256(data).hexdigest() != record['sha256']:
        raise OSError('file changed during audit')
    return data


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError('duplicate field')
    return fields


def package_identity(kind, parent, raw):
    """Narrow display grammar for installed metadata, not a general version parser."""
    if not raw:
        return None
    try:
        if kind == 'npm':
            meta = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_fields)
            if not isinstance(meta, dict):
                return None
            name, version = meta.get('name'), meta.get('version')
            part = r'[a-z0-9][a-z0-9._-]{0,213}'
            number = r'(?:0|[1-9][0-9]{0,9})'
            if (name == parent.rpartition('/node_modules/')[2] and len(name) <= 214
                    and re.fullmatch(fr'(?:@{part}/)?{part}', name)
                    and isinstance(version, str)
                    and re.fullmatch(fr'{number}\.{number}\.{number}(?:-(?:alpha|beta|rc)\.{number})?', version)):
                return name, version
        else:
            headers = BytesHeaderParser().parsebytes(raw)
            fields = unique_fields([(key.lower(), value) for key, value in headers.raw_items()
                                    if key.lower() in ('name', 'version')])
            name, version = fields.get('name', ''), fields.get('version', '')
            dist, _, suffix = parent.rsplit('/', 1)[-1].removesuffix('.dist-info').rpartition('-')
            if (not headers.defects and re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?', name)
                    and re.sub(r'[-_.]+', '-', name.lower()) == re.sub(r'[-_.]+', '-', dist.lower())
                    and version == suffix and re.fullmatch(
                        r'[0-9]{1,10}(?:\.[0-9]{1,10}){0,4}(?:(?:a|b|rc)[0-9]{1,8})?'
                        r'(?:\.post[0-9]{1,8})?(?:\.dev[0-9]{1,8})?', version)):
                return name, version
    except (ValueError, RecursionError):
        pass
    return None


def notice_text(tree, path):
    target = tree.links.get(path, {}).get('resolved', path)
    raw = evidence_bytes(tree, target)
    text = None
    if raw is not None and b'\0' not in raw:
        try:
            decoded = raw.decode('utf-8-sig')
        except UnicodeError:
            pass
        else:
            # Form-feed is used as a page-break character in canonical
            # license texts (including the GNU GPL/LGPL copies).  It is
            # printable text layout, unlike vertical tab or other controls.
            if not any(not (ch.isprintable() or ch in '\t\r\n\f') for ch in decoded):
                text = decoded.strip()
    if text is None:
        code = 'notice-invalid'
    elif not text:
        code = 'notice-empty'
    elif any(not (ch.isprintable() or ch in '\t\r\n\f') for ch in text):
        code = 'notice-invalid'
    elif not any(ch.isprintable() and not ch.isspace() for ch in text):
        code = 'notice-invalid'
    elif re.match(r'(?i)(?:http/[0-9.]+\s+)?404(?:[\s:-]*not\s+found\b|$)', text) or (
            text.startswith('<') and re.search(r'(?i)\b404[\s:-]+not\s+found\b', text[:4096])):
        code = 'notice-placeholder'
    else:
        return text
    tree.blockers.append(issue(code, path))
    return None


# Search keys for the pinned Termux packages. Based on member names, not a
# conclusion that a selected provider came from that package or its sources.
CODEC_PACKAGES = {
    **{name: name for name in ('libx264', 'libx265', 'libheif', 'libde265', 'libaom', 'libdav1d',
                               'libjxl', 'libmp3lame', 'libopus', 'librav1e', 'libvo-amrwbenc',
                               'libvorbis', 'libvpx', 'libwebp', 'libvidstab', 'libdvdnav', 'libdvdread')},
    'libxvidcore': 'xvidcore', 'libavcodec': 'ffmpeg', 'librubberband': 'rubberband',
    'libSvtAv1Enc': 'svt-av1', 'libjxl_threads': 'libjxl', 'libwebpmux': 'libwebp',
    'libvorbisenc': 'libvorbis', 'libtheoraenc': 'libtheora', 'libtheoradec': 'libtheora',
    'libopencore-amrnb': 'libopencore-amr', 'libopencore-amrwb': 'libopencore-amr',
}


def material_hint(materials, package):
    """A lookup in the byte-matched recipe, NOT ownership of a final binary."""
    role = 'tool' if package == 'ffmpeg' else 'library'
    matches = [m for m in materials if isinstance(m, dict) and m.get('name') == package
               and m.get('kind') == 'deb' and m.get('roles') == [role]
               and m.get('abi') == 'linux-arm64-bionic']
    if len(matches) != 1:
        return None
    version, digest = matches[0].get('version'), matches[0].get('sha256')
    deb_version = r'(?:[0-9]{1,4}:)?[0-9]{1,10}(?:\.[0-9]{1,10}){0,5}(?:-rc[0-9]{1,4})?(?:-[0-9]{1,6})?'
    if (isinstance(version, str) and re.fullmatch(deb_version, version)
            and isinstance(digest, str) and re.fullmatch('[a-f0-9]{64}', digest)):
        return {'name': package, 'version': version, 'sha256': digest}
    return None


def pillow_heif_external_provider(tree, component):
    """Return one unambiguous external provider for this pillow-heif component."""
    logical_root = component.rpartition('/')[0]
    roots = {logical_root}
    component_roots = {logical_root}
    resolved_components = []
    alias = tree.links.get(component)
    if alias:
        target = alias.get('resolved')
        if isinstance(target, str) and target:
            roots.add(target.rpartition('/')[0])
            component_roots.add(target.rpartition('/')[0])
            resolved_components.append(target)
    component_pattern = re.compile(r'pillow[-_.]heif-[^/]+\.dist-info$', re.I | re.ASCII)
    def component_identity(path):
        try:
            return tree.resolve(path) if path in tree.links else path
        except ValueError:
            return None

    for root in roots:
        direct = {path for path in (*tree.dirs.keys(), *tree.links.keys())
                  if path.rpartition('/')[0] == root}
        if root == logical_root:
            components = {path for path in direct
                          if component_pattern.fullmatch(path.rpartition('/')[2])}
            identities = {component_identity(path) for path in components}
            if None in identities or identities != {component_identity(component)}:
                return None
        else:
            components = {path for path in direct
                          if component_pattern.fullmatch(path.rpartition('/')[2])}
            identities = {component_identity(path) for path in components}
            selected = {component_identity(path) for path in resolved_components
                        if path.rpartition('/')[0] == root}
            if None in identities or not identities <= selected:
                return None
    module_pattern = re.compile(r'_pillow_heif\.[^/]+\.so$', re.ASCII)
    candidates = {}
    for path, row in tree.elf.items():
        if path.rpartition('/')[0] not in component_roots or not module_pattern.fullmatch(path.rpartition('/')[2]):
            continue
        candidates.setdefault(path, (path, row))
    for path, alias in tree.links.items():
        if path.rpartition('/')[0] not in component_roots or not module_pattern.fullmatch(path.rpartition('/')[2]):
            continue
        target_path = alias.get('resolved')
        target = tree.elf.get(target_path)
        if target:
            candidates.setdefault(target_path, (path, target))
    if len(candidates) != 1:
        return None
    extension, row = next(iter(sorted(candidates.values(), key=lambda item: item[0])))
    provider = row['providers'].get('libheif.so.1', '')
    if not provider.startswith('runtime-libs/'):
        return None
    target = tree.elf.get(provider)
    if not target or target.get('soname') != 'libheif.so.1':
        return None
    return {'extension': extension, 'provider': provider}


def heif_notice(tree, path, text, materials, component, bundled_notice):
    # The bundled-wheel notice refers to libheif via Git tree URLs. Do not
    # mistake another component's release, a SONAME or the wheel version for it.
    versions = sorted(set(re.findall(
        r'\blibheif(?:/tree/|[ \t:=]+|\s+version[ \t:=]+)v?'
        r'([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})(?=[\s/),;]|$)', text, re.I | re.ASCII)))
    hint = material_hint(materials, 'libheif')
    linkage = pillow_heif_external_provider(tree, component) if bundled_notice else None
    mismatch = bool(hint and versions and any(v != hint['version'] for v in versions))
    if linkage and mismatch:
        return {'path': path, 'dependency': 'libheif', 'notice_versions': versions,
                'material_hint': hint, 'scope': 'bundled-wheel-only',
                'linked_extension': linkage['extension'],
                'linked_provider': linkage['provider']}
    code = 'notice-version-mismatch' if mismatch else 'notice-version-unverified'
    tree.blockers.append(issue(code, path, dependency='libheif', notice_versions=versions, material_hint=hint))
    return None


LICENSE_REVIEW_DISPOSITIONS = {'include-with-notices', 'include-clean', 'exclude-replace'}


def _review_entry_complete(entry, review_date):
    return (isinstance(entry, dict)
            and all(isinstance(entry.get(k), str) and entry[k].strip()
                    for k in ('component', 'license', 'evidence', 'corresponding_source'))
            and entry.get('disposition') in LICENSE_REVIEW_DISPOSITIONS
            and entry.get('review_date') == review_date
            and isinstance(review_date, str)
            and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', review_date or '')
            and isinstance(entry.get('blocking'), bool)
            and isinstance(entry.get('blockers'), list)
            and all(isinstance(b, str) and b for b in entry['blockers'])
            and bool(entry['blockers']) == bool(entry['blocking']))


def load_license_review():
    """Load the checked-in review manifest beside this recipe. Fail closed.

    Returns (entries, codec_entries, reasons, review_date). ``entries`` maps component to
    its manifest record; ``reasons`` is a list of machine-readable codes.
    A missing or malformed manifest yields no entries and a reason, so no
    component can be cleared by absence of evidence.
    """
    relative = POLICY.get('license_review_manifest', 'policy/license-review.json')
    try:
        data = json.loads((HERE / relative).read_bytes(), object_pairs_hook=unique_fields)
    except (OSError, ValueError, TypeError):
        return {}, [], ['license-review-manifest-missing-or-invalid'], None
    if not isinstance(data, dict) or data.get('schema') != 1 \
            or not isinstance(data.get('components'), list):
        return {}, [], ['license-review-manifest-missing-or-invalid'], None
    review_date = data.get('review_date')
    reasons = []
    entries = {}
    for entry in data['components']:
        component = entry.get('component') if isinstance(entry, dict) else None
        if not isinstance(component, str) or not component or component in entries:
            reasons.append('license-review-duplicate-or-invalid-component')
            continue
        entries[component] = entry
        if not _review_entry_complete(entry, review_date):
            reasons.append('license-review-incomplete:' + component)
    for component in entries:
        if component not in POLICY.get('pending_source_review', []):
            reasons.append('license-review-unknown-component:' + component)
    codec_entries = data.get('codec_edges', [])
    if not isinstance(codec_entries, list):
        return entries, [], reasons + ['license-review-codec-invalid'], review_date
    valid_codec = []
    for entry in codec_entries:
        if (isinstance(entry, dict)
                and (isinstance(entry.get('needed'), str) and entry['needed']
                     or isinstance(entry.get('needed_prefix'), str) and entry['needed_prefix']
                     or isinstance(entry.get('package'), str) and entry['package'])
                and all(isinstance(entry.get(k), str) and entry[k].strip()
                        for k in ('build_config', 'corresponding_source'))
                and entry.get('disposition') in LICENSE_REVIEW_DISPOSITIONS
                and isinstance(entry.get('blocking'), bool)):
            valid_codec.append(entry)
        else:
            reasons.append('license-review-codec-incomplete')
    return entries, valid_codec, reasons, review_date


def codec_disposition(codec_entries, needed, package):
    for entry in codec_entries:
        if entry.get('needed') == needed \
                or (entry.get('needed_prefix') and needed.startswith(entry['needed_prefix'])) \
                or (entry.get('package') == package and not entry.get('needed')
                    and not entry.get('needed_prefix')):
            return entry
    return None


def load_codec_provenance(root):
    """Validate the candidate-bound codec receipt against final payload bytes."""
    try:
        data = json.loads((root / 'provenance.json').read_bytes(), object_pairs_hook=unique_fields)
        receipt = data.get('codec_build')
        if not isinstance(receipt, dict):
            return None
        import codec_build
        policy = codec_build.load_builder_policy()
        candidate = receipt['candidate']
        codec_build.check_receipt_identity(receipt, candidate['head'], candidate['inputs'],
                                           policy['commit'], policy['tree'])
        source = receipt.get('source', {})
        if not (isinstance(source.get('manifest_sha256'), str)
                and re.fullmatch(r'[0-9a-f]{64}', source['manifest_sha256'])
                and isinstance(source.get('archives'), list)
                and isinstance(source.get('recipes'), list)):
            raise ValueError('codec source evidence')
        targets = {}
        for row in receipt.get('payload_members', []):
            target = row.get('target')
            if not isinstance(target, str) or target in targets:
                raise ValueError('codec payload target')
            path = root / target
            if row.get('kind') == 'file':
                if target not in root_files(root) or hashlib.sha256(path.read_bytes()).hexdigest() != row.get('sha256'):
                    raise ValueError('codec payload file')
            elif row.get('kind') == 'link':
                if target not in root_links(root) or os.readlink(path) != row.get('link'):
                    raise ValueError('codec payload link')
            else:
                raise ValueError('codec payload kind')
            targets[target] = row
        packages = {row.get('name') for row in receipt.get('packages', [])}
        if set(codec_build.load_builder_policy()['packages']) != packages:
            raise ValueError('codec package closure')
        return {'receipt': receipt, 'targets': targets, 'packages': packages}
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def root_files(root):
    return {path.relative_to(root).as_posix() for path in root.rglob('*')
            if path.is_file() and not path.is_symlink()}


def root_links(root):
    return {path.relative_to(root).as_posix() for path in root.rglob('*') if path.is_symlink()}


def rights(tree, materials):
    # Discovery is not clearance: never accept a candidate's own approval flag.
    # Reviewed is derived only from the checked-in license-review manifest
    # verified against this tree; anything missing or blocking stays False.
    rights_start = len(tree.blockers)
    review_entries, review_codec, review_reasons, review_date = load_license_review()
    codec_provenance = load_codec_provenance(tree.root)
    notices = {}
    heif_scopes = []
    notice_texts = {}
    heif_paths = set()
    for path in sorted(set(tree.files) | set(tree.links)):
        parent, _, base = path.rpartition('/')
        if not re.match(r'(?i)^(?:licen[cs]es?|notice|copying|copyright|authors|ofl)(?:$|[._-])', base):
            continue
        text = notice_text(tree, path)
        if text:
            notices.setdefault(parent, []).append(path)
            notice_texts[path] = text
            if (path.startswith('venv/') and re.search(r'/pillow[-_.]heif-[^/]+\.dist-info(?:/licenses)?$',
                                                        parent, re.I | re.ASCII)
                    and (base.lower() == 'licenses_bundled.txt' or 'libheif' in text.lower())):
                component = re.search(r'^(.*?/pillow[-_.]heif-[^/]+\.dist-info)(?:/|$)', path,
                                      re.I | re.ASCII)
                scope = heif_notice(tree, path, text, materials, component.group(1) if component else parent,
                                    base.lower() == 'licenses_bundled.txt')
                if scope:
                    heif_scopes.append(scope)
                heif_paths.add((component.group(1) if component else parent, path))
    components = {}
    npm_pattern = re.compile(r'/node_modules/(?:@[^/]+/)?[^.@/][^/]*$')
    candidates = set(tree.dirs)
    candidates.update(name for name in tree.links
                      if name.startswith('tools/npm/') and npm_pattern.search(name))
    candidates.update(name for name in tree.links
                      if name.startswith('venv/') and name.endswith('.dist-info'))
    npm_paths = {name for name in candidates
                 if name.startswith('tools/npm/') and npm_pattern.search(name)}
    known = set(tree.dirs) | set(tree.links)
    pending = list(npm_paths)
    while pending:
        logical = pending.pop()
        try:
            actual = tree.resolve(logical)
        except ValueError:
            continue
        prefix = actual + '/node_modules/'
        for entry in known:
            if entry.startswith(prefix):
                mapped = logical + entry[len(actual):]
                if (mapped not in npm_paths and npm_pattern.search(mapped)
                        and mapped.count('/node_modules/') <= 64):
                    npm_paths.add(mapped)
                    candidates.add(mapped)
                    pending.append(mapped)
    for parent in sorted(candidates):
        if parent in npm_paths:
            kind = 'npm'
            try:
                actual_parent = tree.resolve(parent)
            except ValueError:
                continue
            path = actual_parent + '/package.json'
        elif parent.endswith('.dist-info') and parent.startswith('venv/'):
            kind = 'python'
            try:
                actual_parent = tree.resolve(parent)
            except ValueError:
                continue
            path = actual_parent + '/METADATA'
        else:
            continue
        found = notices.get(actual_parent, []) + notices.get(actual_parent + '/licenses', [])
        identity = package_identity(kind, parent, evidence_bytes(tree, path))
        present = path in tree.files or path in tree.links
        if not identity:
            tree.blockers.append(issue('metadata-invalid' if present else 'metadata-missing', parent))
        name, version = identity or (None, None)
        components[parent] = {'type': kind, 'metadata': parent + '/' + path.rpartition('/')[2] if present else None,
                              'name': name, 'version': version, 'notices': found}
        if not found:
            tree.blockers.append(issue('notice-missing', parent))
        if (kind == 'python'
                and re.search(r'/pillow[-_.]heif-[^/]+\.dist-info$', parent, re.I | re.ASCII)):
            for notice_path in found:
                if (parent, notice_path) in heif_paths:
                    continue
                text = notice_texts.get(notice_path)
                if text and (notice_path.rpartition('/')[2].lower() == 'licenses_bundled.txt'
                             or 'libheif' in text.lower()):
                    scope = heif_notice(tree, notice_path, text, materials,
                                        parent,
                                        notice_path.rpartition('/')[2].lower() == 'licenses_bundled.txt')
                    if scope:
                        heif_scopes.append(scope)
                    heif_paths.add((parent, notice_path))
    for path in ['app/LICENSE', f'tools/ffmpeg/{U}/share/doc/ffmpeg/copyright',
                 f'tools/node/{U}/share/doc/nodejs/copyright']:
        if path not in notices.get(path.rpartition('/')[0], []):
            tree.blockers.append(issue('notice-missing', path))
    codec_blocker_start = len(tree.blockers)
    codec_edge_count = 0
    codec_unresolved = []
    for name, row in tree.elf.items():
        for lib in row['needed']:
            package = CODEC_PACKAGES.get(lib.partition('.')[0])
            if package:
                codec_edge_count += 1
                hint = material_hint(materials, package) if re.fullmatch(r'[^.]+\.so(?:\.[0-9]+)*', lib) else None
                disposition = codec_disposition(review_codec, lib, package)
                dispositioned = bool(disposition and not disposition.get('blocking')
                                     and disposition.get('disposition') != 'exclude-replace')
                source_state = 'unverified'
                provider = row['providers'].get(lib)
                codec_verified = bool(codec_provenance and provider in codec_provenance['targets']
                                      and package in codec_provenance['packages'])
                if codec_verified:
                    source_state = 'verified-candidate-build'
                    dispositioned = True
                if dispositioned:
                    if not codec_verified:
                        source_state = 'dispositioned:' + disposition['disposition']
                else:
                    codec_unresolved.append(lib)
                if disposition is None or disposition.get('blocking') or not dispositioned:
                    tree.blockers.append(issue('codec-source', name, needed=lib, provider=provider,
                                               corresponding_source=source_state, material_hint=hint,
                                               disposition=(None if disposition is None else disposition.get('disposition')),
                                               review_blocking=not codec_verified))
                else:
                    # Dispositioned codec edges need no blocker only when the
                    # manifest entry is complete; keep per-edge fidelity.
                    tree.blockers.append(issue('codec-source', name, needed=lib, provider=provider,
                                               corresponding_source=source_state, material_hint=hint,
                                               disposition=disposition['disposition'], review_blocking=False))
    for reason in review_reasons:
        tree.blockers.append(issue('license-review', POLICY.get('pending_source_review', ['.'])[0]
                                   if POLICY.get('pending_source_review') else '.', reason=reason))
    for subject in POLICY['pending_source_review']:
        entry = review_entries.get(subject)
        if entry is None:
            tree.blockers.append(issue('source-review', subject,
                                       reason='license-review-missing:' + subject))
        elif not _review_entry_complete(entry, review_date):
            tree.blockers.append(issue('source-review', subject,
                                       reason='license-review-incomplete:' + subject))
        elif entry.get('blocking'):
            for blocker in entry.get('blockers', []):
                if (subject == 'tools/ffmpeg' and codec_provenance
                        and blocker in {'ffmpeg-gpl-version3-corresponding-source-not-retained',
                                        'libavcodec-codec-edges-unresolved'}):
                    continue
                tree.blockers.append(issue('source-review', subject, reason='license-review-blocking:' + blocker))
        elif entry.get('disposition') == 'exclude-replace':
            tree.blockers.append(issue('source-review', subject,
                                       reason='license-review-exclude-replace:' + subject))
        else:
            tree.blockers.append(issue('source-review', subject,
                                       reason='license-review-dispositioned:' + subject,
                                       disposition=entry['disposition']))
    # reviewed is True only when every pending component is completely
    # dispositioned (non-blocking, include-*), the manifest itself is
    # well-formed, and no codec edge in this tree is unresolved.  Even
    # then, only the manifest disposition is recorded as a blocker-free
    # fact for those subjects; other rights blockers (missing notices,
    # metadata, placeholders, libheif mismatch) still keep reviewed
    # False via the blocker count below.
    manifest_ok = not review_reasons
    components_ok = all(
        (entry := review_entries.get(subject)) is not None
        and _review_entry_complete(entry, review_date)
        and not entry.get('blocking')
        and entry.get('disposition') in ('include-with-notices', 'include-clean')
        for subject in POLICY['pending_source_review'])
    codec_ok = codec_edge_count == 0 or not codec_unresolved
    non_review_blockers = [b for b in tree.blockers[rights_start:]
                           if b.get('code') not in ('source-review', 'license-review')
                           and not (b.get('code') == 'codec-source' and not b.get('review_blocking'))]
    # codec-source blockers with review_blocking=False are dispositioned
    # evidence, not unresolved blockers; strip them from the report only
    # when every edge is dispositioned, otherwise they stay.
    if codec_ok and codec_edge_count:
        tree.blockers[:] = [b for b in tree.blockers
                         if not (b.get('code') == 'codec-source' and not b.get('review_blocking'))]
    if components_ok and manifest_ok and codec_ok:
        tree.blockers[:] = [b for b in tree.blockers
                         if not (b.get('code') == 'source-review'
                                 and str(b.get('reason', '')).startswith('license-review-dispositioned:'))
                         and b.get('code') != 'license-review']
    reviewed = bool(components_ok and manifest_ok and codec_ok and not non_review_blockers)
    if not reviewed and components_ok and manifest_ok and codec_ok and non_review_blockers:
        tree.blockers.append(issue('license-review', '.',
                                   reason='license-review-blocked-by-other-rights-facts'))
    return {'notices': notices, 'components': components, 'heif_scopes': heif_scopes,
            'codec_build_verified': bool(codec_provenance),
            'reviewed': reviewed,
            'review_manifest': POLICY.get('license_review_manifest', 'policy/license-review.json'),
            'review_reasons': list(review_reasons)
            + ([] if components_ok else ['license-review-incomplete-pending'])
            + ([] if codec_ok else ['license-review-codec-unresolved'])
            + ([] if not non_review_blockers else ['license-review-other-rights-blockers'])}


def revision(report):
    recipe = {}
    # Fixed recipe paths only; never incorporate arbitrary checkout or .work files.
    for name in ('pins.json', 'node.lock.json', 'materials.lock.json', 'python-diff.json',
                 'policy/runtime.json', 'policy/license-review.json', 'policy/termux-codec-build.json',
                 'm1_audit.py', 'recipe.py', 'offline.py', 'native.sh', 'codec.sh', 'codec_build.py',
                 'm1_python.py', 'm1_node.py', 'm1_inputs.py', 'm1_diff.py', 'm1_pm.py',
                 'provenance.py', 'source-provenance.py',
                 'hermes-ft', 'probe.py', 'python_probe.py', 'node_probe.cjs', 'verify.sh', 'verify_inputs.py',
                 'trust/InRelease', 'trust/Packages', 'trust/key.asc', 'trust/node/InRelease',
                 'trust/node/Packages.bz2', 'trust/node/termux-autobuilds.gpg',
                 'license-sources/icu-78.3/LICENSE',
                 'license-sources/component-notices/npm-agent-5.0.2.txt',
                 'license-sources/component-notices/sigstore-verify-4.1.0.txt',
                 'license-sources/component-notices/proxy-agent-negotiate-1.1.0.txt',
                 'license-sources/component-notices/spdx-exceptions-2.5.0.txt',
                 'license-sources/component-notices/spdx-license-ids-3.0.23.txt',
                 'license-sources/component-notices/fetch-use-0.4.0.txt',
                 '.github/workflows/m1.yml', '.github/workflows/sealed.yml', 'ci/fetch.sh', 'ci/native.py', 'ci/web.py',
                 'ci/cold.sh', 'ci/jail.sh', 'ci/checks.py', 'ci/deb-checks.py',
                 'packaging/deb/build-deb.sh', 'packaging/deb/control.template',
                 'packaging/deb/THIRD-PARTY-NOTICES.txt'):
        if (HERE / name).is_file():
            recipe[name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    inputs = {'recipe': recipe, 'files': report['files'], 'links': report['links'],
              'directories': report['directories']}
    raw = json.dumps(inputs, sort_keys=True, separators=(',', ':')).encode()
    return 'runtime-r%d-%s' % (POLICY['runtime_epoch'], hashlib.sha256(raw).hexdigest()), recipe


def audit(root, mode):
    tree = Tree(root)
    errors, blockers = tree.errors, tree.blockers
    page_limitations = []
    for name, row in tree.elf.items():
        if row['type'] == 1:
            continue
        if row['min_load_align'] < 16384 or row['incongruent_16k']:
            page_limitations.append(issue('load-16k', name))
        if row['relro'] in ('absent', 'writable-tail', 'writable-head'):
            page_limitations.append(issue('relro-16k', name))
    page_scope = '4K-only' if page_limitations else '16K-static-only'
    providers(tree)
    materials = validate_runtime(tree)
    rights_report = rights(tree, materials)
    ready = not errors and not blockers and rights_report['reviewed']
    report = {'mode': mode, 'page_scope': page_scope, 'page_limitations': page_limitations,
              'errors': errors, 'release_blockers': blockers,
              'files': tree.files, 'links': tree.links, 'directories': tree.dirs, 'elf': tree.elf,
              'rights': rights_report, 'release_ready': ready,
              'ok': ready if mode == 'release' else not errors}
    # A report alias can itself be a literal filename in a different payload.
    report['revision'], report['recipe'] = revision(report)
    return report_paths(report, tree.aliases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('check', 'release'))
    parser.add_argument('root', type=Path)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    try:
        root = args.root.resolve(strict=True)
        output = args.report.parent.resolve(strict=True) / args.report.name
        if output.is_relative_to(root) or output.is_symlink() or not root.is_dir():
            raise OSError
        result = audit(root, args.mode)
        # Replace the directory entry, never truncate a pre-existing hard link.
        with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
            tmp = Path(scratch) / 'report'
            tmp.write_bytes((json.dumps(result, sort_keys=True) + '\n').encode())
            tmp.replace(output)
        return 0 if result['ok'] else 1
    except OSError:
        print('audit: input or output unavailable', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
