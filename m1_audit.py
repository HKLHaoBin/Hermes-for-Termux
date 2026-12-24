"""Offline M1 payload audit. Read candidate bytes, never import or execute them."""
import argparse
from collections import namedtuple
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
        end = relro[0].va + relro[0].mem
        if end % 16384 == 0:
            status = 'aligned'
        elif any(h.flags & 2 and h.va < end < h.va + h.mem for h in loads):
            status = 'writable-tail'
        else:
            status = 'end-of-load'
    return {'min_load_align': min(h.align for h in loads),
            'incongruent_16k': any((h.va - h.off) % 16384 != 0 for h in loads),
            'relro': status, 'relro_end': end,
            'loads': [{'offset': h.off, 'address': h.va, 'align': h.align,
                       'flags': h.flags, 'memsz': h.mem, 'filesz': h.size} for h in loads]}


def parse_elf(data):
    header = struct.unpack_from('<16sHHI3QI6H', data)
    ident, kind, machine, version, entry, phoff, _, _, ehsize, stride, count = header[:11]
    require(ident[:7] == b'\x7fELF\x02\x01\x01' and machine == 183, 'elf-abi')
    require(version == 1 and ehsize == 64 and kind in (1, 2, 3))
    row = {'type': kind, 'machine': machine, 'class': 64, 'endian': 'little',
           'interpreter': None, 'needed': [], 'api': None, 'runpath': [], 'rpath': [], 'soname': None}
    if kind == 1:  # ET_REL (e.g., CPython's python.o) is not a loadable DSO.
        require(count == 0)
        return row
    require(stride == 56 and 0 < count <= 512 and phoff >= 64)
    headers = [Segment(*struct.unpack_from('<II6Q', data, phoff + i * stride)) for i in range(count)]
    require(all(h.off + h.size <= len(data) for h in headers))
    loads = [h for h in headers if h.kind == 1]
    require(loads and all(h.mem >= h.size for h in loads))
    row.update(page_properties(headers, loads))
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


def report_paths(value, aliases):
    """Mask contributor filenames only after all real path and ELF checks."""
    if isinstance(value, str) and '@' in value:
        return '/'.join(aliases.get(part, part) for part in value.split('/'))
    if isinstance(value, list):
        return [report_paths(item, aliases) for item in value]
    if isinstance(value, dict):
        result = {report_paths(k, aliases): report_paths(v, aliases) for k, v in value.items()}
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
                    except (struct.error, UnicodeError):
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
        if directory in tree.dirs:
            yield directory


def providers(tree):
    for name, row in tree.elf.items():
        search = list(search_directories(tree, name, row))
        row['search'] = search
        row['providers'] = found = {}
        for lib in row['needed']:
            candidates = [f'{d}/{lib}' for d in search]
            match = next((p for p in candidates if p in tree.files or p in tree.links), None)
            if not match:
                if lib in POLICY['android_libraries']:
                    found[lib] = 'android'
                else:
                    tree.errors.append(issue('missing-needed', name, needed=lib))
                continue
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
    for key in ('pins.json', 'node.lock.json', 'materials.lock.json'):
        reference = HERE / key
        try:
            raw = reference.read_bytes()
            value = json.loads(raw)
            valid = isinstance(value, dict) and value and hashlib.sha256(raw).hexdigest() == \
                tree.files.get(key, {}).get('sha256')
        except (ValueError, OSError):
            valid = False
        if not valid:
            tree.errors.append(issue('lock-mismatch', key))
    for path in [*NATIVE, RG, 'hermes-ft', 'bin/node', 'bin/npm', 'bin/npx']:
        actual = tree.links.get(path, {}).get('resolved', path)
        record = tree.files.get(actual, {})
        if not record.get('size') or (os.name != 'nt' and not record['mode'] & stat.S_IXUSR):
            tree.errors.append(issue('missing-entry', path))
        if path in NATIVE and not tree.elf.get(actual, {}).get('interpreter'):
            tree.errors.append(issue('missing-executable-elf', path))
        if path == RG and tree.elf.get(actual, {}).get('type') != 2:
            tree.errors.append(issue('expected-static-rg', path))
    for name, row in tree.elf.items():
        if row['type'] == 1:
            if not name.endswith('.o'):
                tree.errors.append(issue('unexpected-relocatable', name))
            continue
        if row['type'] == 2 and name != RG:
            tree.errors.append(issue('unexpected-static', name))
        if row['api'] is None and name != RG:
            data_only = re.fullmatch(r'libicudata\.so(?:\.\d+)*', name.split('/')[-1])
            if not data_only or row['needed'] or row['interpreter']:
                tree.errors.append(issue('missing-api', name))
            tree.blockers.append(issue('unverified-api', name))
        if row['rpath'] or len(row['search']) != len(row['runpath']):
            tree.errors.append(issue('unsafe-runpath', name))
            row['runpath'] = row['rpath'] = ['<rejected>']
        for dest in row['search'] + list(row['providers'].values()):
            if dest != 'android' and name.startswith('tools/node/') != (dest + '/').startswith('tools/node/'):
                tree.errors.append(issue('mixed-node-libraries', name, provider=dest))
        for lib in row['providers']:
            if lib in POLICY['android_libraries'] and row['providers'][lib] != 'android':
                tree.errors.append(issue('shadowed-platform', name, needed=lib))


def rights(tree):
    # Discovery is not clearance: never accept a candidate's own approval flag.
    notices = {}
    for path in sorted(set(tree.files) | set(tree.links)):
        parent, _, base = path.rpartition('/')
        if not re.match(r'(?i)^(?:licen[cs]e|notice|copying|copyright|authors|ofl)(?:$|[._-])', base):
            continue
        target = tree.links.get(path, {}).get('resolved', path)
        if tree.files.get(target, {}).get('size'):
            notices.setdefault(parent, []).append(path)
    components = {}
    for path in tree.files:
        parent, _, base = path.rpartition('/')
        if (base == 'package.json' and path.startswith('tools/npm/') and
                re.search(r'/node_modules/(?:@[^/]+/)?[^/]+$', parent)):
            kind = 'npm'
        elif path.endswith('.dist-info/METADATA') and path.startswith('venv/'):
            kind = 'python'
        else:
            continue
        found = notices.get(parent, []) + notices.get(parent + '/licenses', [])
        components[parent] = {'type': kind, 'metadata': path, 'notices': found}
        if not found:
            tree.blockers.append(issue('notice-missing', parent))
    for path in ['app/LICENSE', f'tools/ffmpeg/{U}/share/doc/ffmpeg/copyright',
                 f'tools/node/{U}/share/doc/nodejs/copyright']:
        if path not in notices.get(path.rpartition('/')[0], []):
            tree.blockers.append(issue('notice-missing', path))
    for name, row in tree.elf.items():
        codecs = [lib for lib in row['needed'] if lib.startswith(('libx264.', 'libx265.', 'libxvidcore.'))]
        if codecs:
            tree.blockers.append(issue('codec-source', name, libraries=codecs))
    for subject in POLICY['pending_source_review']:
        tree.blockers.append(issue('source-review', subject))
    return {'notices': notices, 'components': components, 'reviewed': False}


def revision(report):
    recipe = {}
    for name in ['pins.json', 'node.lock.json', 'materials.lock.json', 'm1_audit.py',
                 'recipe.py', 'native.sh', 'm1_python.py', 'm1_node.py', 'm1_inputs.py',
                 'policy/runtime.json', 'verify.sh', 'verify_inputs.py']:
        if (HERE / name).is_file():
            recipe[name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    inputs = {'recipe': recipe, 'files': report['files'], 'links': report['links'],
              'directories': report['directories']}
    raw = json.dumps(inputs, sort_keys=True, separators=(',', ':')).encode()
    return 'runtime-r%d-%s' % (POLICY['runtime_epoch'], hashlib.sha256(raw).hexdigest()), recipe


def audit(root, mode):
    tree = Tree(root)
    errors, blockers = tree.errors, tree.blockers
    for name, row in tree.elf.items():
        if row['type'] == 1:
            continue
        if row['min_load_align'] < 16384 or row['incongruent_16k']:
            blockers.append(issue('load-16k', name))
        if row['relro'] in ('absent', 'writable-tail'):
            blockers.append(issue('relro-16k', name))
    page_scope = '4K-only' if blockers else '16K-static-only'
    providers(tree)
    validate_runtime(tree)
    rights_report = rights(tree)
    ready = not errors and not blockers and rights_report['reviewed']
    report = {'mode': mode, 'page_scope': page_scope, 'errors': errors, 'release_blockers': blockers,
              'files': tree.files, 'links': tree.links, 'directories': tree.dirs, 'elf': tree.elf,
              'rights': rights_report, 'release_ready': ready,
              'ok': ready if mode == 'release' else not errors}
    # A report alias can itself be a literal filename in a different payload.
    report['revision'], report['recipe'] = revision(report)
    return report_paths(report, tree.aliases) if tree.aliases else report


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
