"""Exercise the audit CLI on disposable candidate trees. Never launch a payload."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


U = 'data/data/com.termux/files/usr'
SITE = 'venv/lib/python3.14/site-packages'
NODE = f'tools/node/{U}/bin/node'
PYTHON = f'tools/python/{U}/bin/python3.14'
FFMPEG = f'tools/ffmpeg/{U}/bin/ffmpeg'
UV = f'tools/uv/{U}/bin/uv'
RG = 'tools/ripgrep/rg'


def elf(*needed, api=24, soname=None, runpath=None, interp=None, machine=183,
        align=16384, writable_tail=0, static=False):
    """Synthetic, sectionless, non-runnable program headers and dynamic tags."""
    import struct
    pack = struct.pack
    base = 0x40000
    strings = bytearray(b'\0')
    tags = []
    for tag, value in [*((1, n) for n in needed), (14, soname), (29, runpath)]:
        if value is not None:
            tags.append((tag, len(strings)))
            strings.extend(value.encode() + b'\0')
    tags += [(5, base + 2048), (10, len(strings)), (0, 0)]
    dynamic = b''.join(pack('<QQ', *row) for row in tags)
    data = bytearray(4096)
    headers = []

    def segment(kind, flags, offset, body, memory=None, alignment=4):
        data[offset:offset + len(body)] = body
        headers.append(pack('<II6Q', kind, flags, offset, base + offset, 0, len(body),
                            memory or len(body), alignment))

    segment(1, 6, 0, data[:], 4096 + writable_tail, align)
    segment(0x6474e552, 4, 0, b'', 4096)
    if api is not None:
        segment(4, 4, 512, pack('<III8sI', 8, 4, 1, b'Android\0', api))
    if interp:
        segment(3, 4, 600, interp.encode() + b'\0')
    if not static:
        segment(2, 6, 1024, dynamic, alignment=8)
        data[2048:2048 + len(strings)] = strings
    data[:64] = pack('<16sHHI3QI6H', b'\x7fELF\x02\x01\x01', 2 if static else 3,
                     machine, 1, base if interp or static else 0, 64, 0, 0,
                     64, 56, len(headers), 0, 0, 0)
    data[64:64 + len(headers) * 56] = b''.join(headers)
    return bytes(data)


class AuditTests(unittest.TestCase):
    def setUp(self):
        work = HERE / '.work'
        work.mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=work)
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / 'moved runtime'
        self.root.mkdir()
        self.report = self.base / 'audit.json'
        self.cli = HERE / 'm1_audit.py'

    def audit(self, expected=1, mode='check'):
        self.report.unlink(missing_ok=True)
        r = subprocess.run([sys.executable, '-B', self.cli, mode, self.root, self.report],
                           capture_output=True, timeout=30)
        self.assertTrue(self.report.is_file(), r.stderr)
        raw = self.report.read_text(encoding='utf-8')
        self.assertNotIn(self.base.name, raw)
        data = json.loads(raw)
        self.assertEqual(r.returncode, expected, (data['errors'][:5], r.stderr))
        self.assertEqual(data['ok'], expected == 0)
        return data

    def test_empty_tree_is_not_a_runtime(self):
        data = self.audit()
        self.assertIn('empty-runtime', {e['code'] for e in data['errors']})
        self.assertFalse(data['release_ready'])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_report_is_never_written_in_or_through_the_payload(self):
        victim = self.root / 'untouched'
        victim.write_bytes(b'untouched')
        symlink = self.base / 'redirect'
        symlink.symlink_to(victim)
        directory = self.base / 'alias'
        directory.symlink_to(self.root, target_is_directory=True)
        for dest in (self.root / 'out.json', symlink, directory / 'out.json'):
            with self.subTest(dest=dest.name):
                r = subprocess.run([sys.executable, '-B', self.cli, 'check', self.root, dest],
                                   capture_output=True, timeout=30)
                self.assertEqual(r.returncode, 2)
                self.assertEqual(victim.read_bytes(), b'untouched')
                self.assertFalse((self.root / 'out.json').exists())

    def test_link_resolution_and_relative_content_evidence(self):
        import hashlib
        file = self.root / 'lib' / 'example'
        file.parent.mkdir()
        file.write_bytes(b'actual bytes')
        (self.root / 'valid').symlink_to('lib/example')
        (self.root / 'abs').symlink_to(file)
        (self.root / 'escape').symlink_to('../something')
        (self.root / 'missing').symlink_to('nothing')
        (self.root / 'loop').symlink_to('loop')
        report = self.audit()
        self.assertEqual(report['files']['lib/example']['sha256'],
                         hashlib.sha256(b'actual bytes').hexdigest())
        self.assertEqual(report['links']['valid']['resolved'], 'lib/example')
        self.assertEqual({r['path'] for r in report['errors'] if r['code'] == 'unsafe-link'},
                         {'abs', 'escape', 'missing', 'loop'})
        self.assertIn('empty-runtime', {r['code'] for r in report['errors']})

    def put(self, name, raw):
        file = self.root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(raw)
        file.chmod(0o755)
        return file

    def test_abi_scan_includes_disguised_elf_and_malformed_images(self):
        good = elf('libc.so', runpath='$ORIGIN', soname='libgood.so')
        self.put('app/random.dat', elf(machine=62))
        self.put('dist-webapp/future', elf(api=35))
        self.put('tools/foreign.so', elf(interp='/lib/ld-linux-aarch64.so.1'))
        self.put('tools/truncated', good[:120])
        self.put('tools/pretend.so', b'not a library')
        self.put('runtime-libs/lib/libgood.so', good + b'/work/not-an-actual-tag\0')
        self.put('runtime-libs/lib/libglibc.so', elf('libc.so.6'))
        doc = self.audit()
        actual = {(r['code'], r['path']) for r in doc['errors']}
        for code, name in [('elf-abi', 'app/random.dat'), ('api-level', 'dist-webapp/future'),
                           ('elf-interpreter', 'tools/foreign.so'), ('elf-format', 'tools/truncated'),
                           ('not-elf', 'tools/pretend.so'), ('non-bionic', 'runtime-libs/lib/libglibc.so')]:
            self.assertIn((code, name), actual)
        lib = doc['elf']['runtime-libs/lib/libgood.so']
        self.assertEqual((lib['api'], lib['needed'], lib['soname'], lib['runpath']),
                         (24, ['libc.so'], 'libgood.so', ['$ORIGIN']))

    def candidate(self):
        # Isolate the trusted recipe from both the candidate and sibling modules.
        import shutil
        repo = self.base / 'recipe'
        (repo / 'policy').mkdir(parents=True)
        self.cli = repo / 'm1_audit.py'
        shutil.copyfile(HERE / 'm1_audit.py', self.cli)
        shutil.copyfile(HERE / 'policy/runtime.json', repo / 'policy/runtime.json')
        for lock in ('pins.json', 'node.lock.json', 'materials.lock.json'):
            raw = json.dumps({'fixture': lock}).encode()
            (repo / lock).write_bytes(raw)
            self.put(lock, raw)
        for executable in (NODE, PYTHON, FFMPEG, UV):
            self.put(executable, elf('libc.so', interp='/system/bin/linker64'))
        self.put(RG, elf(static=True, api=None))
        for entry in ('bin/node', 'bin/npm', 'bin/npx', 'hermes-ft'):
            self.put(entry, b'#!/system/bin/sh\nexit 99\n')

    def pinned_record(self):
        import hashlib
        self.candidate()
        name = 'app/contributors/emails/fixture.so'
        payload = b'fixture\n# test metadata\n'
        trusted = self.cli.parent / 'policy/runtime.json'
        policy = json.loads(trusted.read_bytes())
        digest = hashlib.sha256(payload).hexdigest()
        policy['contributor_blobs'] = {hashlib.sha256(name.encode()).hexdigest(): digest}
        trusted.write_text(json.dumps(policy), encoding='utf-8')
        self.put(name, payload).chmod(0o644)
        return name, digest

    def test_pinned_contributor_blob_is_data_not_a_shared_library(self):
        name, digest = self.pinned_record()
        doc = self.audit(expected=0)
        self.assertEqual(doc['files'][name]['sha256'], digest)
        self.assertNotIn(name, doc['elf'])
        (self.root / name).chmod(0o755)
        if (self.root / name).stat().st_mode & 0o111:
            self.assertIn('not-elf', {r['code'] for r in self.audit()['errors']})

    def test_contributor_exception_cannot_hide_fake_libraries_or_real_elf(self):
        name, _ = self.pinned_record()
        record = self.root / name
        folder = 'app/contributors/emails/'
        self.put(folder + 'copy.so', record.read_bytes()).chmod(0o644)
        self.put('tools/fixture.so', record.read_bytes()).chmod(0o644)
        record.write_bytes(b'changed\n# test metadata\n')
        self.put(folder + 'wrong.dat', elf(machine=62))
        self.put(folder + 'fallback.so', elf(runpath='/work/build'))
        self.put(folder + 'broken', elf(align=2048))
        self.put(folder + 'valid.bin', elf('libm.so'))
        doc = self.audit()
        errors = {(r['path'], r['code']) for r in doc['errors']}
        for path in (name, folder + 'copy.so', 'tools/fixture.so'):
            self.assertIn((path, 'not-elf'), errors)
        self.assertIn((folder + 'wrong.dat', 'elf-abi'), errors)
        self.assertIn((folder + 'fallback.so', 'unsafe-runpath'), errors)
        self.assertIn((folder + 'broken', 'load-4k'), errors)
        self.assertEqual(doc['elf'][folder + 'valid.bin']['providers'], {'libm.so': 'android'})

    def test_unused_library_links_must_resolve_to_elf(self):
        pinned, _ = self.pinned_record()
        self.put('lib/image', elf('libc.so'))
        lib = self.root / 'lib'
        (lib / 'libok.so.1').symlink_to('image')
        (lib / 'libok.so').symlink_to('libok.so.1')
        good = self.audit(expected=0)
        self.assertEqual(good['links']['lib/libok.so']['resolved'], 'lib/image')

        self.put('lib/readme', b'text\n').chmod(0o644)
        (lib / 'unused.so').symlink_to('readme')
        (lib / 'unused.so.1.2').symlink_to('unused.so')
        (lib / 'addon.node').symlink_to('../' + pinned)
        doc = self.audit()
        self.assertEqual({(e['code'], e['path']) for e in doc['errors']},
                         {('not-elf', 'lib/unused.so'), ('not-elf', 'lib/unused.so.1.2'),
                          ('not-elf', 'lib/addon.node')})

    def test_pinned_regular_blob_cannot_be_replaced_with_a_link_or_elf(self):
        name, _ = self.pinned_record()
        record = self.root / name
        record.rename(record.with_suffix('.txt'))
        record.symlink_to('fixture.txt')
        self.assertIn('contributor-mismatch', {e['code'] for e in self.audit()['errors']})
        record.unlink()
        self.put(name, elf('libc.so')).chmod(0o644)
        doc = self.audit()
        self.assertIn('contributor-mismatch', {e['code'] for e in doc['errors']})
        self.assertEqual(doc['elf'][name]['providers'], {'libc.so': 'android'})

    def test_contributor_addresses_do_not_escape_in_report_paths(self):
        import hashlib
        self.candidate()
        folder = 'app/contributors/emails/'
        label = 'sample@fixture.invalid'
        name = folder + label
        alias = folder + 'sha256-' + hashlib.sha256(name.encode()).hexdigest()
        self.put(name, elf('libc.so'))
        (self.root / folder / 'pointer').symlink_to(label)
        doc = self.audit(expected=0)
        self.assertFalse(label in json.dumps(doc))
        self.assertIn(alias, doc['files'])
        self.assertIn(alias, doc['elf'])
        self.assertEqual(doc['links'][folder + 'pointer']['resolved'], alias)

    def test_revision_distinguishes_a_contributor_from_its_report_alias(self):
        self.candidate()
        folder = 'app/contributors/emails/'
        label = 'member@fixture.invalid'
        record = self.put(folder + label, b'contributor\n')
        record.chmod(0o644)
        before = self.audit(expected=0)
        self.assertNotIn(label, json.dumps(before))
        alias, = (p for p in before['files'] if p.startswith(folder + 'sha256-'))
        record.rename(self.root / alias)
        after = self.audit(expected=0)
        self.assertEqual(before['files'], after['files'])
        self.assertNotEqual(before['revision'], after['revision'])

    def test_page_alignment_and_relro_restrict_experiment_not_release(self):
        self.candidate()
        webp = 'runtime-libs/lib/libwebp.so'
        self.put(webp, elf('libm.so', align=4096))
        self.put(RG, elf(api=None, static=True, writable_tail=256))
        doc = self.audit(expected=0)
        self.assertFalse(doc['release_ready'])
        self.assertEqual(doc['page_scope'], '4K-only')
        self.assertEqual(doc['elf'][RG]['relro'], 'writable-tail')
        self.assertEqual(doc['elf'][webp]['min_load_align'], 4096)
        self.assertFalse(doc['elf'][webp]['incongruent_16k'])
        gated = self.audit(mode='release')
        self.assertIn(('load-16k', webp), {(r['code'], r['path']) for r in gated['release_blockers']})
        self.put(webp, elf('libm.so', align=2048))
        self.assertIn('load-4k', {r['code'] for r in self.audit()['errors']})

    def test_each_consumer_uses_its_own_reachable_provider(self):
        self.candidate()
        common = 'runtime-libs/lib'
        local = f'tools/node/{U}/lib'
        node = elf('libz.so.1', 'libc.so', interp='/system/bin/linker64', runpath='$ORIGIN/../lib')
        self.put(NODE, node)
        self.put(f'{common}/libz.so.1', elf('libc.so', soname='libz.so.1'))
        # A non-Node copy must not rescue a missing Node dependency.
        report = self.audit()
        self.assertIn(('missing-needed', NODE, 'libz.so.1'),
                      {(r['code'], r['path'], r.get('needed')) for r in report['errors']})
        self.put(f'{local}/libz.so.1', elf('liba.so', runpath='$ORIGIN', soname='libz.so.1'))
        self.assertIn('liba.so', {r.get('needed') for r in self.audit()['errors']})
        self.put(f'{local}/liba.so.1', elf('libc.so', soname='liba.so'))
        (self.root / local / 'liba.so').symlink_to('liba.so.1')
        report = self.audit(expected=0)
        self.assertEqual(report['elf'][NODE]['providers'],
                         {'libz.so.1': f'{local}/libz.so.1', 'libc.so': 'android'})
        self.assertEqual(report['elf'][f'{local}/libz.so.1']['providers']['liba.so'],
                         f'{local}/liba.so.1')
        self.put(f'{local}/liba.so.1', elf(soname='libb.so'))
        self.assertIn('soname-mismatch', {r['code'] for r in self.audit()['errors']})

    def test_abi3_extension_uses_the_packaged_python_shim(self):
        self.candidate()
        module = f'{SITE}/anydoc/_anydoc.abi3.so'
        lib = f'tools/python/{U}/lib'
        shim = f'{lib}/libpython3.so'
        versioned = f'{lib}/libpython3.14.so'
        self.put(module, elf('libpython3.so', runpath=f'$ORIGIN/../../../../../{lib}'))
        self.put(shim, elf('libpython3.14.so', soname='libpython3.so', runpath='$ORIGIN'))
        self.put(versioned, elf(soname='libpython3.14.so'))
        rows = self.audit(expected=0)['elf']
        self.assertEqual(rows[module]['providers'], {'libpython3.so': shim})
        self.assertEqual(rows[shim]['providers'], {'libpython3.14.so': versioned})

    def test_vulkan_soname_exception_requires_exact_request_target_and_copy(self):
        self.candidate()
        consumer = 'runtime-libs/lib/consumer.so'
        target = 'runtime-libs/lib/libvulkan.so'
        loader = elf(soname='libvulkan.so.1')
        self.put(target, loader)
        self.put(target + '.1', loader)
        self.put(consumer, elf('libvulkan.so', runpath='$ORIGIN'))
        good = self.audit(expected=0)
        self.assertEqual(good['elf'][consumer]['providers'], {'libvulkan.so': target})

        def mismatch(needed, provider):
            doc = self.audit()
            self.assertIn({'code': 'soname-mismatch', 'path': consumer, 'needed': needed,
                           'provider': provider}, doc['errors'])
            self.assertNotIn(needed, doc['elf'][consumer]['providers'])

        self.put(target + '.1', loader + b'\0')
        mismatch('libvulkan.so', target)
        self.put(target + '.1', loader)
        other = 'runtime-libs/lib/other/libvulkan.so'
        self.put(other, loader)
        self.put(other + '.1', loader)
        self.put(consumer, elf('libvulkan.so', runpath='$ORIGIN/other'))
        mismatch('libvulkan.so', other)

        (self.root / target).with_name('libother.so').symlink_to('libvulkan.so')
        self.put(consumer, elf('libother.so', runpath='$ORIGIN'))
        mismatch('libother.so', target)

    @unittest.skipIf(sys.platform == 'win32', 'requires POSIX execute bits')
    def test_required_entries_need_owner_execute_on_the_resolved_file(self):
        self.candidate()
        native = self.root / NODE
        entry = self.root / 'bin/npm'
        wrapper = entry.rename(entry.with_name('npm-cli'))
        entry.symlink_to(wrapper.name)
        native.chmod(0o700)
        wrapper.chmod(0o700)
        self.audit(expected=0)

        native.chmod(0o645)
        wrapper.chmod(0o654)
        doc = self.audit()
        self.assertEqual({(e['code'], e['path']) for e in doc['errors']},
                         {('missing-entry', NODE), ('missing-entry', 'bin/npm')})

    def test_runtime_policy_and_revision(self):
        self.put(NODE, elf('libc.so', interp='/system/bin/linker64', runpath='/work/build'))
        self.put('tools/npm/lib/node_modules/npm/package.json', b'{"name":"npm","version":"12.2.2"}')
        doc = self.audit()
        self.assertIn('unsafe-runpath', {x['code'] for x in doc['errors']})
        self.assertIn('lock-mismatch', {x['code'] for x in doc['errors']})
        self.assertIn('notice-missing', {x['code'] for x in doc['release_blockers']})
        self.assertIn('source-review', {x['code'] for x in doc['release_blockers']})
        self.assertNotIn('/work/build', json.dumps(doc))
        self.put('tools/npm/lib/node_modules/npm/LICENSE', b'notice')
        changed = self.audit()
        self.assertNotEqual(doc['revision'], changed['revision'])
        self.root = self.root.rename(self.base / 'elsewhere')
        self.assertEqual(changed['revision'], self.audit()['revision'])


def unpack_m0(path, root):
    """Explicitly requested, authenticated negative control; not a build input."""
    import hashlib
    import io
    import tarfile
    import zipfile

    def verify(data, expected):
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError('wrong M0 comparison archive')

    archive = path.read_bytes()
    verify(archive, '80c08f9a24fe8763ddb306ed404f2de4b4e6052fe9ca26f5993bc66fbf43f877')
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        raw = z.read('hermes-ft-aarch64.tar.gz')
    verify(raw, '96896b6e1f84e0485532d0dd41b43008acfa9c2b4db11f10d79c5b7c923b542a')
    root.mkdir()
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as tar:
        tar.extractall(root, filter='data')


def compare_m0(archive):
    from collections import Counter
    work = HERE / '.work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        root = Path(tmp) / 'control tree'
        out = Path(tmp) / 'audit.json'
        unpack_m0(archive, root)
        result = subprocess.run([sys.executable, '-B', HERE / 'm1_audit.py', 'check', root, out])
        doc = json.loads(out.read_bytes())
        t = unittest.TestCase()
        t.assertEqual(len(doc['files']), 42210)
        t.assertEqual(len(doc['links']), 72)
        t.assertEqual(len(doc['elf']), 386)
        apis = Counter(x['api'] for x in doc['elf'].values())
        t.assertEqual(apis, {24: 380, 21: 1, None: 5})
        t.assertEqual(sum(x.get('incongruent_16k', False) for x in doc['elf'].values()), 5)
        t.assertEqual(doc['elf'][RG]['relro'], 'writable-tail')
        # The reference counts nested packages, separately from npm itself.
        npm = {p for p, c in doc['rights']['components'].items() if c['type'] == 'npm'}
        t.assertIn('tools/npm/lib/node_modules/npm', npm)
        t.assertEqual(len(npm - {'tools/npm/lib/node_modules/npm'}), 147)
        t.assertEqual(result.returncode, 1)
        errors = Counter(x['code'] for x in doc['errors'])
        t.assertEqual(errors['not-elf'], 0, 'contributor records are not shared libraries')
        t.assertEqual(errors['contributor-mismatch'], 0)
        records = json.loads((HERE / 'policy/runtime.json').read_bytes())['contributor_blobs']
        t.assertEqual(len(records), 2)
        for path_id, digest in records.items():
            name = 'app/contributors/emails/sha256-' + path_id
            t.assertEqual(doc['files'][name]['sha256'], digest)
            t.assertNotIn(name, doc['elf'])
        t.assertTrue({'node.lock.json', 'materials.lock.json'} <= {
            x['path'] for x in doc['errors'] if x['code'] == 'lock-mismatch'})
        print('M0 negative control:', len(doc['elf']), 'ELFs, Android API:', apis, 'errors:', errors)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--m0':
        compare_m0(Path(sys.argv[2]))
    else:
        unittest.main()