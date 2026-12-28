"""Exercise the audit CLI on disposable candidate trees. Never launch a payload."""
import json
import os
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
        align=16384, writable_tail=0, static=False, split_writable_load=False,
        writable_load_offset=4096, entry_in_nonexec_load=False,
        executable_load=True, entry_offset=None, load_memory=None,
        relro_offset=0, relro_memory=4096, writable_load_alignment=4096):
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
    data = bytearray(8192)
    headers = []

    def segment(kind, flags, offset, body, memory=None, alignment=4):
        data[offset:offset + len(body)] = body
        headers.append(pack('<II6Q', kind, flags, offset, base + offset, 0, len(body),
                            memory or len(body), alignment))

    load_flags = 7 if (interp or static) and writable_tail else 5 if (interp or static) else 6
    if (interp or static) and not executable_load:
        load_flags &= ~1
    segment(1, load_flags, 0, data[:4096], load_memory or 4096 + writable_tail, align)
    if split_writable_load:
        segment(1, 6, writable_load_offset, b'', memory=4096, alignment=writable_load_alignment)
    segment(0x6474e552, 4, relro_offset, b'', relro_memory)
    if api is not None:
        segment(4, 4, 512, pack('<III8sI', 8, 4, 1, b'Android\0', api))
    if interp:
        segment(3, 4, 600, interp.encode() + b'\0')
    if not static:
        segment(2, 6, 1024, dynamic, alignment=8)
        data[2048:2048 + len(strings)] = strings
    if entry_offset is not None:
        entry = base + entry_offset
    elif entry_in_nonexec_load:
        entry = base + writable_load_offset
    else:
        entry = base if interp or static else 0
    data[:64] = pack('<16sHHI3QI6H', b'\x7fELF\x02\x01\x01', 2 if static else 3,
                     machine, 1, entry, 64, 0, 0,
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
        shutil.copyfile(HERE / 'policy/license-review.json', repo / 'policy/license-review.json')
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

    def test_data_only_icu_without_api_is_known_non_blocking(self):
        self.candidate()
        path = 'runtime-libs/lib/libicudata.so'
        self.put(path, elf(api=None))
        release = self.audit(expected=1, mode='release')
        self.assertNotIn(('unverified-api', path),
                         {(item['code'], item['path']) for item in release['release_blockers']})
        self.assertNotIn(('missing-api', path),
                         {(item['code'], item['path']) for item in release['errors']})

    def test_4k_only_page_limits_are_reported_not_release_blockers(self):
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
        limitations = {(r['code'], r['path']) for r in gated['page_limitations']}
        self.assertIn(('load-16k', webp), limitations)
        self.assertIn(('relro-16k', RG), limitations)
        self.assertNotIn(('load-16k', webp), {(r['code'], r['path']) for r in gated['release_blockers']})
        self.put(webp, elf('libm.so', align=2048))
        self.assertIn('load-4k', {r['code'] for r in self.audit()['errors']})

    def test_entry_must_be_inside_a_pf_x_load(self):
        self.candidate()
        self.put(NODE, elf('libc.so', interp='/system/bin/linker64', executable_load=False))
        report = self.audit()
        self.assertIn({'code': 'missing-executable-entry', 'path': NODE}, report['errors'])

    def test_static_entry_must_be_inside_an_executable_load(self):
        self.candidate()
        self.put(RG, elf(api=None, static=True, align=4096, split_writable_load=True,
                        entry_in_nonexec_load=True))
        report = self.audit()
        self.assertIn({'code': 'missing-executable-entry', 'path': RG}, report['errors'])

    def test_writable_load_starting_at_relro_end_is_a_16k_page_limit(self):
        self.candidate()
        self.put(RG, elf(api=None, static=True, align=4096, split_writable_load=True))
        report = self.audit(expected=0)
        row = report['elf'][RG]
        self.assertEqual(row['relro_end'], 0x41000)
        self.assertEqual(row['relro'], 'writable-tail')
        release = self.audit(mode='release')
        limitations = {(item['code'], item['path']) for item in release['page_limitations']}
        self.assertIn(('relro-16k', RG), limitations)
        self.assertNotIn(('relro-16k', RG), {(item['code'], item['path']) for item in release['release_blockers']})

    def test_writable_load_later_in_relro_page_is_a_16k_page_limit(self):
        self.candidate()
        self.put(RG, elf(api=None, static=True, align=4096, split_writable_load=True,
                        writable_load_offset=8192))
        report = self.audit(expected=0)
        self.assertEqual(report['elf'][RG]['relro'], 'writable-tail')
        release = self.audit(mode='release')
        limitations = {(item['code'], item['path']) for item in release['page_limitations']}
        self.assertIn(('relro-16k', RG), limitations)
        self.assertNotIn(('relro-16k', RG), {(item['code'], item['path']) for item in release['release_blockers']})

    def test_entry_point_must_be_aligned_and_file_backed_in_pf_x_load(self):
        self.candidate()
        for label, options in (('bss-tail', dict(api=None, static=True, writable_tail=256,
                                                  entry_offset=4096)),
                               ('misaligned', dict(api=None, static=True, entry_offset=1))):
            with self.subTest(label=label):
                self.put(RG, elf(**options))
                report = self.audit()
                self.assertIn({'code': 'missing-executable-entry', 'path': RG},
                              report['errors'])

    def test_relro_range_must_be_covered_by_loads(self):
        self.candidate()
        path = 'runtime-libs/lib/libgap.so'
        self.put(path, elf(relro_offset=0x1000, relro_memory=0x1000))
        report = self.audit()
        self.assertIn({'code': 'elf-format', 'path': path}, report['errors'])
        self.assertNotIn(path, report['elf'])

    def test_writable_bytes_before_relro_in_16k_page_is_a_limit(self):
        self.candidate()
        path = 'runtime-libs/lib/libhead.so'
        self.put(path, elf(load_memory=0x3000, relro_offset=0x1000, relro_memory=0x2000))
        report = self.audit(expected=0)
        self.assertEqual(report['elf'][path]['relro'], 'writable-head')
        release = self.audit(mode='release')
        limitations = {(item['code'], item['path']) for item in release['page_limitations']}
        self.assertIn(('relro-16k', path), limitations)
        self.assertNotIn(('relro-16k', path), {(item['code'], item['path']) for item in release['release_blockers']})

    def test_incompatible_load_permissions_sharing_16k_page_is_a_limit(self):
        self.candidate()
        self.put(RG, elf(api=None, static=True, align=16384, split_writable_load=True,
                        writable_load_offset=4096, writable_load_alignment=16384))
        report = self.audit(expected=0)
        self.assertTrue(report['elf'][RG]['incongruent_16k'])
        release = self.audit(mode='release')
        limitations = {(item['code'], item['path']) for item in release['page_limitations']}
        self.assertIn(('load-16k', RG), limitations)
        self.assertNotIn(('load-16k', RG), {(item['code'], item['path']) for item in release['release_blockers']})
        compatible = 'runtime-libs/lib/libcompatible.so'
        self.put(compatible, elf(split_writable_load=True, writable_load_alignment=16384))
        report = self.audit(expected=0)
        self.assertFalse(report['elf'][compatible]['incongruent_16k'])
        release = self.audit(mode='release')
        limitations = {(item['code'], item['path']) for item in release['page_limitations']}
        self.assertNotIn(('load-16k', compatible), limitations)

    def test_unconsumed_node_library_link_cannot_escape_node_subtree(self):
        self.candidate()
        outside = 'runtime-libs/lib/libnode-extra.so'
        self.put(outside, elf('libc.so', soname='libnode-extra.so'))
        link = f'tools/node/{U}/lib/libnode-extra.so'
        link_path = self.root / link
        link_path.parent.mkdir(parents=True, exist_ok=True)
        link_path.symlink_to(os.path.relpath(self.root / outside, link_path.parent))
        report = self.audit()
        self.assertIn({'code': 'mixed-node-libraries', 'path': link, 'provider': outside},
                      report['errors'])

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

    def test_platform_provider_sentinel_does_not_collide_with_payload_root_elf(self):
        self.candidate()
        self.put('android', elf(soname='libc.so'))
        lib = f'tools/node/{U}/lib'
        consumer = f'{lib}/libconsumer.so'
        self.put(consumer, elf('libc.so', runpath='$ORIGIN'))
        link_path = self.root / lib / 'libc.so'
        link_path.parent.mkdir(parents=True, exist_ok=True)
        link_path.symlink_to(os.path.relpath(self.root / 'android', link_path.parent))
        plain = 'runtime-libs/lib/libplain.so'
        self.put(plain, elf('libc.so', runpath='$ORIGIN'))
        report = self.audit()
        errors = {(item['code'], item['path'], item.get('needed'), item.get('provider'))
                  for item in report['errors']}
        self.assertIn(('shadowed-platform', consumer, 'libc.so', None), errors)
        self.assertIn(('mixed-node-libraries', consumer, None, 'android'), errors)
        self.assertEqual(report['elf'][plain]['providers'], {'libc.so': 'android'})
        self.assertFalse(any(item['path'] == plain for item in report['errors']))

    def test_payload_root_origin_runpath_finds_sibling_provider(self):
        self.candidate()
        self.put('libsibling.so', elf('libc.so', soname='libsibling.so'))
        for runpath in ('$ORIGIN', '$ORIGIN/', '${ORIGIN}'):
            with self.subTest(runpath=runpath):
                self.put('libroot-consumer.so',
                         elf('libsibling.so', runpath=runpath, soname='libroot-consumer.so'))
                report = self.audit(expected=0)
                row = report['elf']['libroot-consumer.so']
                self.assertEqual(row['search'], [''])
                self.assertEqual(row['providers'], {'libsibling.so': 'libsibling.so'})
                self.assertNotIn('unsafe-runpath',
                                 {e['code'] for e in report['errors'] if e['path'] == 'libroot-consumer.so'})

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

    def test_rights_identifies_installed_instances_not_just_package_names(self):
        self.candidate()
        py = f'{SITE}/fetch_use-0.4.0.dist-info'
        self.put(py + '/METADATA', b'Metadata-Version: 2.4\nName: fetch-use\nVersion: 0.4.0\n'
                 b'License: not-for-output\nAuthor-email: private@example.invalid\n\nName: body-only\n')
        npm = 'tools/npm/lib/node_modules/npm'
        first = npm + '/node_modules/@npmcli/agent'
        second = npm + '/node_modules/example/node_modules/@npmcli/agent'
        instances = {npm: ('npm', '12.2.2'), first: ('@npmcli/agent', '1.0.0'),
                     npm + '/node_modules/example': ('example', '1.1.0'), second: ('@npmcli/agent', '2.0.0')}
        for root, (name, version) in instances.items():
            self.put(root + '/package.json', json.dumps(dict(name=name, version=version,
                     author='private@example.invalid', license='not-for-output', reviewed=True)).encode())
        self.put(npm + '/LICENSE', b'private-license-text')
        self.put(first + '/NOTICE', b'private-notice-text')
        self.put(first + '/dist/package.json', b'{"type":"module"}')
        check = self.audit(expected=0)
        release = self.audit(mode='release')
        self.assertEqual(check['rights'], release['rights'])
        self.assertFalse(release['rights']['reviewed'])
        self.assertFalse(check['release_ready'])
        for secret in ('private@example.invalid', 'not-for-output', 'body-only',
                       'private-license-text', 'private-notice-text'):
            self.assertNotIn(secret, json.dumps(check))
        components = check['rights']['components']
        self.assertEqual({key: (item.get('name'), item.get('version')) for key, item in components.items()},
                         {**instances, py: ('fetch-use', '0.4.0')})
        self.assertEqual(components[py]['metadata'], py + '/METADATA')
        self.assertEqual(components[first]['notices'], [first + '/NOTICE'])
        self.assertEqual(components[second]['notices'], [])
        self.assertEqual({r['path'] for r in release['release_blockers']
                          if r['code'] == 'notice-missing' and r['path'] in components},
                         {py, second, npm + '/node_modules/example'})

    def test_component_notice_set_removes_only_the_six_missing_notice_blockers(self):
        self.candidate()
        npm = 'tools/npm/lib/node_modules/npm/node_modules/'
        packages = {
            npm + '@npmcli/agent': ('@npmcli/agent', '5.0.2'),
            npm + '@sigstore/verify': ('@sigstore/verify', '4.1.0'),
            npm + 'proxy-agent-negotiate': ('proxy-agent-negotiate', '1.1.0'),
            npm + 'spdx-exceptions': ('spdx-exceptions', '2.5.0'),
            npm + 'spdx-license-ids': ('spdx-license-ids', '3.0.23'),
        }
        for path, (name, version) in packages.items():
            self.put(path + '/package.json', json.dumps({'name': name, 'version': version}).encode())
        py = f'{SITE}/fetch_use-0.4.0.dist-info'
        self.put(py + '/METADATA', b'Name: fetch-use\nVersion: 0.4.0\n')
        before = self.audit(expected=1, mode='release')
        expected = {path for path in packages} | {py}
        before_missing = {x['path'] for x in before['release_blockers']
                          if x['code'] == 'notice-missing'}
        self.assertTrue(expected <= before_missing)
        for path in packages:
            self.put(path + '/LICENSE', b'package provenance notice\n')
        self.put(py + '/LICENSE', b'package provenance notice\n')
        after = self.audit(expected=1, mode='release')
        after_missing = {x['path'] for x in after['release_blockers']
                         if x['code'] == 'notice-missing'}
        self.assertTrue(expected.isdisjoint(after_missing))
        self.assertFalse(after['rights']['reviewed'])
        self.assertFalse(after['release_ready'])

    def test_symlinked_python_dist_info_is_discovered(self):
        self.candidate()
        actual = 'package-store/fetch_use-0.4.0.dist-info'
        alias = f'{SITE}/fetch_use-0.4.0.dist-info'
        self.put(actual + '/METADATA', b'Name: fetch-use\nVersion: 0.4.0\n')
        self.put(actual + '/NOTICE', b'valid notice text\n')
        link = self.root / alias
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(os.path.relpath(self.root / actual, link.parent), target_is_directory=True)
        report = self.audit(expected=0)
        component = report['rights']['components'][alias]
        self.assertEqual((component['name'], component['version']), ('fetch-use', '0.4.0'))
        self.assertEqual(component['metadata'], alias + '/METADATA')
        self.assertEqual(component['notices'], [actual + '/NOTICE'])

    def test_python_identity_uses_installed_instance_directory(self):
        self.candidate()
        target = 'package-store/fetch-target'
        self.put(target + '/METADATA', b'Name: fetch-use\nVersion: 0.4.0\n')
        self.put(target + '/NOTICE', b'valid notice text\n')
        valid = f'{SITE}/fetch_use-0.4.0.dist-info'
        invalid = f'{SITE}/claimed-9.9.9.dist-info'
        for alias in (valid, invalid):
            link = self.root / alias
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(os.path.relpath(self.root / target, link.parent), target_is_directory=True)
        report = self.audit(expected=0)
        components = report['rights']['components']
        self.assertEqual((components[valid]['name'], components[valid]['version']),
                         ('fetch-use', '0.4.0'))
        self.assertEqual(components[valid]['metadata'], valid + '/METADATA')
        self.assertEqual(components[valid]['notices'], [target + '/NOTICE'])
        self.assertNotIn({'code': 'metadata-invalid', 'path': valid}, report['release_blockers'])
        self.assertEqual((components[invalid]['name'], components[invalid]['version']), (None, None))
        self.assertIn({'code': 'metadata-invalid', 'path': invalid}, report['release_blockers'])

    def test_npm_identity_matches_installed_symlink_path_and_metadata(self):
        self.candidate()
        actual = 'package-store/node_modules/actual'
        alias = 'tools/npm/lib/node_modules/claimed'
        self.put(actual + '/package.json', b'{"name":"actual","version":"1.2.3"}')
        self.put(actual + '/NOTICE', b'valid notice text\n')
        link = self.root / alias
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(os.path.relpath(self.root / actual, link.parent), target_is_directory=True)
        report = self.audit(expected=0)
        component = report['rights']['components'][alias]
        self.assertEqual((component['name'], component['version']), (None, None))
        self.assertIn({'code': 'metadata-invalid', 'path': alias}, report['release_blockers'])

    def test_symlinked_npm_package_target_inventories_nested_components(self):
        self.candidate()
        actual = 'package-store/node_modules/actual'
        alias = 'tools/npm/lib/node_modules/actual'
        self.put(actual + '/package.json', b'{"name":"actual","version":"1.2.3"}')
        self.put(actual + '/NOTICE', b'valid notice text\n')
        child = actual + '/node_modules/child'
        self.put(child + '/package.json', b'{"name":"child","version":"2.0.0"}')
        self.put(child + '/NOTICE', b'valid child notice\n')
        deep = child + '/node_modules/@scope/deep'
        self.put(deep + '/package.json', b'{"name":"@scope/deep","version":"3.0.0"}')
        self.put(deep + '/NOTICE', b'valid deep notice\n')
        link = self.root / alias
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(os.path.relpath(self.root / actual, link.parent), target_is_directory=True)
        report = self.audit(expected=0)
        components = report['rights']['components']
        child_key = alias + '/node_modules/child'
        deep_key = child_key + '/node_modules/@scope/deep'
        self.assertEqual((components[alias]['name'], components[alias]['version']), ('actual', '1.2.3'))
        self.assertEqual((components[child_key]['name'], components[child_key]['version']),
                         ('child', '2.0.0'))
        self.assertEqual(components[child_key]['metadata'], child_key + '/package.json')
        self.assertEqual(components[child_key]['notices'], [child + '/NOTICE'])
        self.assertEqual((components[deep_key]['name'], components[deep_key]['version']),
                         ('@scope/deep', '3.0.0'))
        self.assertEqual(components[deep_key]['notices'], [deep + '/NOTICE'])

    def test_no_identity_from_absent_ambiguous_or_untrusted_metadata(self):
        self.candidate()
        npm = 'tools/npm/lib/node_modules/'
        cases = {
            npm + 'bad': b'{"name":"bad","version":"1.2.3+private-value"}',
            npm + 'other': b'{"name":"private-value","version":"1.2.3"}',
            npm + 'dup': b'{"name":"dup","version":"private-value","version":"1.2.3"}',
            npm + 'array': b'[{"name":"array","version":true}]',
            npm + 'oversize': b'{"name":"oversize","version":"1.2.3"}' + b' ' * 1048576,
            npm + 'broken': b'{"private-value":',
            f'{SITE}/demo-1.0.dist-info': b'Name: demo\nVersion: 1.0\nVersion: private-value\n',
            f'{SITE}/sample-1.0.dist-info': b'Name: sample\nVersion: 1.1\n',
            f'{SITE}/hidden-2.dist-info': b'Name: person@example.invalid\nVersion: 2\n',
        }
        for parent, raw in cases.items():
            self.put(parent + ('/METADATA' if parent.startswith('venv/') else '/package.json'), raw)
        absent = {npm + '@example/no-meta', f'{SITE}/absent-1.dist-info'}
        for parent in absent:
            self.put(parent + '/LICENSE', b'private-value')
        linked = npm + 'linked'
        self.put(linked + '/other', b'{"name":"linked","version":"1.2.3"}')
        (self.root / linked / 'package.json').symlink_to('other')
        doc = self.audit(expected=0)
        self.assertNotIn('private-value', json.dumps(doc))
        self.assertNotIn('person@example.invalid', json.dumps(doc))
        rows = doc['rights']['components']
        self.assertEqual(set(rows), set(cases) | absent | {linked})
        self.assertTrue(all(row['name'] is None and row['version'] is None for row in rows.values()))
        failures = {row['path']: row['code'] for row in doc['release_blockers']
                    if row['code'].startswith('metadata-')}
        self.assertEqual(failures, {key: 'metadata-missing' if key in absent else 'metadata-invalid'
                                    for key in rows})

    def test_notice_discovery_rejects_placeholders_including_link_targets(self):
        self.candidate()
        py = f'{SITE}/demo-1.dist-info'
        npm = 'tools/npm/lib/node_modules/npm'
        self.put(py + '/METADATA', b'Name: demo\nVersion: 1\n')
        self.put(npm + '/package.json', b'{"name":"npm","version":"12.2.2"}')
        ff = f'tools/ffmpeg/{U}/share/doc/ffmpeg/copyright'
        node = f'tools/node/{U}/share/doc/libicu/LICENSE'
        self.put(py + '/licenses/LICENSE', b'\xef\xbb\xbf \t\r\n')
        self.put(npm + '/NOTICE', b'  404: Not Found\r\n')
        self.put(node, b'404: Not Found')
        self.put('app/LICENSE', b'')
        self.put('app/COPYING', b'\x00not text')
        self.put('app/NOTICE', b'<html><title>404 Not Found</title></html>')
        self.put('app/LICENSE.md', b'private-license-body')
        target = self.put(f'tools/ffmpeg/{U}/share/LICENSES/text', b' HTTP/1.1 404 Not Found\n')
        (self.root / ff).parent.mkdir(parents=True)
        (self.root / ff).symlink_to('../../LICENSES/text')
        doc = self.audit(expected=0)
        self.assertEqual(doc['rights']['notices'], {'app': ['app/LICENSE.md']})
        self.assertNotIn('private-license-body', json.dumps(doc))
        self.assertNotIn('404', str([row['code'] for row in doc['release_blockers']]))
        for parent in (py, npm):
            self.assertEqual(doc['rights']['components'][parent]['notices'], [])
        blocked = {(r['code'], r['path']) for r in doc['release_blockers']}
        for parent in (py, npm, ff, 'app/LICENSE'):
            self.assertIn(('notice-missing', parent), blocked)
        for path in (ff, node, npm + '/NOTICE', 'app/NOTICE'):
            self.assertIn(('notice-placeholder', path), blocked)
        self.assertIn(('notice-empty', py + '/licenses/LICENSE'), blocked)
        self.assertIn(('notice-invalid', 'app/COPYING'), blocked)
        self.assertEqual(doc['release_blockers'], self.audit(mode='release')['release_blockers'])
        target.write_bytes(b'nonempty notice text')
        after = self.audit(expected=0)
        self.assertEqual(after['rights']['notices'][ff.rpartition('/')[0]], [ff])
        self.assertNotEqual(doc['revision'], after['revision'])
        self.assertFalse(after['release_ready'])

    def test_binary_notice_with_printable_utf8_bytes_is_invalid(self):
        self.candidate()
        py = f'{SITE}/binary-1.dist-info'
        self.put(py + '/METADATA', b'Name: binary\nVersion: 1\n')
        binary = py + '/LICENSE'
        valid = py + '/NOTICE'
        self.put(binary, b'\x01\x02binary-looking text\n')
        self.put(valid, b'valid notice text\n')
        report = self.audit(expected=0)
        self.assertEqual(report['rights']['components'][py]['notices'], [valid])
        self.assertIn({'code': 'notice-invalid', 'path': binary}, report['release_blockers'])

    def test_notice_rejects_control_characters_before_trimming(self):
        self.candidate()
        py = f'{SITE}/control-1.dist-info'
        self.put(py + '/METADATA', b'Name: control\nVersion: 1\n')
        invalid = py + '/LICENSE'
        valid = py + '/NOTICE'
        self.put(invalid, b'\x0bleading vertical tab notice\n')
        # GNU GPL/LGPL texts use form-feed page breaks; those are valid
        # layout whitespace and must not be confused with binary controls.
        self.put(valid, b'valid notice text\x0c')
        report = self.audit(expected=0)
        self.assertEqual(report['rights']['components'][py]['notices'], [valid])
        blockers = {(item['code'], item['path']) for item in report['release_blockers']}
        self.assertIn(('notice-invalid', invalid), blockers)
        self.assertNotIn(('notice-invalid', valid), blockers)

    def use_recipe_materials(self):
        raw = (HERE / 'materials.lock.json').read_bytes()
        (self.cli.parent / 'materials.lock.json').write_bytes(raw)
        self.put('materials.lock.json', raw)
        return json.loads(raw)

    def test_libheif_notice_compares_with_the_recipe_not_a_candidate_claim(self):
        self.candidate()
        lock = self.use_recipe_materials()
        heif, = (r for r in lock['materials'] if r['name'] == 'libheif')
        self.assertEqual(heif['version'], '1.23.6')
        parent = f'{SITE}/pillow_heif-1.9.0.dist-info'
        self.put(parent + '/METADATA', b'Name: pillow-heif\nVersion: 1.9.0\n')
        self.put(parent + '/licenses/LICENSE.txt', b'private-text')
        path = parent + '/licenses/LICENSES_bundled.txt'
        # The real sdist uses Git tree references, not just a Version header.
        notice = self.put(path, b'Name: libheif\n  private-text/libheif/tree/v1.23.7/COPYING\n'
                          b'  private-text/libheif/tree/v1.23.7\nName: x265\nVersion: 4.3\n')
        doc = self.audit(expected=0)
        release = self.audit(mode='release')
        self.assertIn(path, doc['rights']['components'][parent]['notices'])
        self.assertNotIn('private-text', json.dumps(release))
        self.assertEqual(doc['release_blockers'], release['release_blockers'])
        self.assertIn({'code': 'notice-version-mismatch', 'path': path, 'dependency': 'libheif',
                       'notice_versions': ['1.23.7'], 'material_hint': {
                           'name': 'libheif', 'version': '1.23.6', 'sha256': heif['sha256']}},
                      release['release_blockers'])
        heif['version'] = '1.23.7'
        self.put('materials.lock.json', json.dumps(lock).encode())
        forged = self.audit()
        self.assertIn({'code': 'lock-mismatch', 'path': 'materials.lock.json'}, forged['errors'])
        self.assertTrue(any(r['code'] == 'notice-version-unverified' and r['material_hint'] is None
                            for r in forged['release_blockers']))
        # Move the trusted fixture too. Agreement is not provenance or clearance.
        (self.cli.parent / 'materials.lock.json').write_bytes(json.dumps(lock).encode())
        for raw in (b'libheif 1.23.7', b'libheif private-text'):
            notice.write_bytes(raw)
            after = self.audit(expected=0)
            self.assertFalse(after['rights']['reviewed'])
            self.assertFalse(after['release_ready'])
            self.assertTrue(any(r['code'] == 'notice-version-unverified' and r['path'] == path
                                for r in after['release_blockers']))
            self.assertFalse(any(r['code'] == 'notice-version-mismatch' for r in after['release_blockers']))

    def test_libheif_mismatch_checked_for_symlinked_python_component(self):
        self.candidate()
        lock = self.use_recipe_materials()
        heif, = (r for r in lock['materials'] if r['name'] == 'libheif')
        actual = 'package-store/pillow-heif-target'
        alias = f'{SITE}/pillow_heif-1.9.0.dist-info'
        self.put(actual + '/METADATA', b'Name: pillow-heif\nVersion: 1.9.0\n')
        self.put(actual + '/licenses/LICENSE.txt', b'private-text')
        notice = actual + '/licenses/LICENSES_bundled.txt'
        self.put(notice, b'Name: libheif\n  private-text/libheif/tree/v1.23.7/COPYING\n'
                          b'  private-text/libheif/tree/v1.23.7\nName: x265\nVersion: 4.3\n')
        link = self.root / alias
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(os.path.relpath(self.root / actual, link.parent), target_is_directory=True)
        doc = self.audit(expected=0)
        release = self.audit(mode='release')
        self.assertIn(notice, doc['rights']['components'][alias]['notices'])
        self.assertNotIn('private-text', json.dumps(release))
        self.assertIn({'code': 'notice-version-mismatch', 'path': notice, 'dependency': 'libheif',
                       'notice_versions': ['1.23.7'], 'material_hint': {
                           'name': 'libheif', 'version': heif['version'], 'sha256': heif['sha256']}},
                      release['release_blockers'])

    def test_libheif_bundled_wheel_notice_is_scoped_when_sdist_links_external_provider(self):
        self.candidate()
        lock = self.use_recipe_materials()
        heif, = (r for r in lock['materials'] if r['name'] == 'libheif')
        provider = 'runtime-libs/lib/libheif.so.1'
        pillow = f'{SITE}/_pillow_heif.cpython-314-aarch64-linux-android.so'
        parent = f'{SITE}/pillow_heif-1.9.0.dist-info'
        self.put(pillow, elf('libheif.so.1', runpath='$ORIGIN/../../../../runtime-libs/lib'))
        self.put(provider, elf(soname='libheif.so.1', runpath='$ORIGIN'))
        self.put(parent + '/METADATA', b'Name: pillow-heif\nVersion: 1.9.0\n')
        path = parent + '/licenses/LICENSES_bundled.txt'
        self.put(path, b'wheel-only libheif/tree/v1.23.7/COPYING\n')
        other = parent + '/licenses/NOTICE'
        self.put(other, b'external build notice libheif/tree/v1.23.7/COPYING\n')
        self.put(f'{SITE}/_pillow_heif.helper', elf('libheif.so.1', runpath='$ORIGIN/../../../../runtime-libs/lib'))
        report = self.audit(mode='release')
        self.assertIn({'code': 'notice-version-mismatch', 'path': other, 'dependency': 'libheif',
                       'notice_versions': ['1.23.7'], 'material_hint': {
                           'name': 'libheif', 'version': heif['version'], 'sha256': heif['sha256']}},
                      report['release_blockers'])
        self.assertNotIn(path, [r['path'] for r in report['release_blockers']
                                if r['code'].startswith('notice-version-')])
        self.assertEqual(report['rights']['heif_scopes'], [{
            'path': path, 'dependency': 'libheif', 'notice_versions': ['1.23.7'],
            'material_hint': {'name': 'libheif', 'version': heif['version'], 'sha256': heif['sha256']},
            'scope': 'bundled-wheel-only', 'linked_extension': pillow,
            'linked_provider': provider,
        }])
        self.put(f'{SITE}/_pillow_heif.extra.so', elf('libheif.so.1', runpath='$ORIGIN/../../../../runtime-libs/lib'))
        mixed = self.audit(mode='release')
        self.assertTrue(any(r['code'] == 'notice-version-mismatch' and r['path'] == path
                            for r in mixed['release_blockers']))
        stale = f'{SITE}/pillow_heif-0.0.1.dist-info'
        self.put(stale + '/METADATA', b'Name: pillow-heif\nVersion: 0.0.1\n')
        competing = self.audit(mode='release')
        self.assertTrue(any(r['code'] == 'notice-version-mismatch' and r['path'] == path
                            for r in competing['release_blockers']))

    def test_libheif_scope_resolves_arbitrary_dist_info_alias_target(self):
        self.candidate()
        lock = self.use_recipe_materials()
        heif, = (r for r in lock['materials'] if r['name'] == 'libheif')
        actual = 'package-store/pillow_heif-1.9.0.dist-info'
        alias = f'{SITE}/pillow_heif-1.9.0.dist-info'
        pillow = 'package-store/_pillow_heif.cpython-314-aarch64-linux-android.so'
        provider = 'runtime-libs/lib/libheif.so.1'
        self.put(pillow, elf('libheif.so.1', runpath='$ORIGIN/../runtime-libs/lib'))
        self.put(provider, elf(soname='libheif.so.1', runpath='$ORIGIN'))
        self.put(actual + '/METADATA', b'Name: pillow-heif\nVersion: 1.9.0\n')
        notice = actual + '/LICENSES_bundled.txt'
        self.put(notice, b'wheel-only libheif/tree/v1.23.7/COPYING\n')
        link = self.root / alias
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(os.path.relpath(self.root / actual, link.parent), target_is_directory=True)
        module_alias = self.root / f'{SITE}/_pillow_heif.cpython-314-aarch64-linux-android.so'
        module_alias.parent.mkdir(parents=True, exist_ok=True)
        module_alias.symlink_to(os.path.relpath(self.root / pillow, module_alias.parent))
        report = self.audit(mode='release')
        self.assertEqual(report['rights']['heif_scopes'][0]['linked_extension'], pillow)
        self.assertEqual(report['rights']['heif_scopes'][0]['linked_provider'], provider)
        self.assertFalse(any(r['code'].startswith('notice-version-') for r in report['release_blockers']))
        stale = 'package-store/pillow_heif-0.0.1.dist-info'
        self.put(stale + '/METADATA', b'Name: pillow-heif\nVersion: 0.0.1\n')
        competing = self.audit(mode='release')
        self.assertTrue(any(r['code'] == 'notice-version-mismatch' and r['path'] == notice
                            for r in competing['release_blockers']))

    def test_libheif_scope_allows_alias_and_canonical_component_in_one_root(self):
        self.candidate()
        lock = self.use_recipe_materials()
        provider = 'runtime-libs/lib/libheif.so.1'
        actual = f'{SITE}/pillow_heif-1.9.0.dist-info'
        alias = f'{SITE}/pillow_heif-0.0.1.dist-info'
        pillow = f'{SITE}/_pillow_heif.cpython-314-aarch64-linux-android.so'
        self.put(pillow, elf('libheif.so.1', runpath='$ORIGIN/../../../../runtime-libs/lib'))
        self.put(provider, elf(soname='libheif.so.1', runpath='$ORIGIN'))
        self.put(actual + '/METADATA', b'Name: pillow-heif\nVersion: 1.9.0\n')
        notice = actual + '/licenses/LICENSES_bundled.txt'
        self.put(notice, b'wheel-only libheif/tree/v1.23.7/COPYING\n')
        link = self.root / alias
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(os.path.relpath(self.root / actual, link.parent), target_is_directory=True)
        report = self.audit(mode='release')
        self.assertFalse(any(r['code'] == 'notice-version-mismatch' and r['path'] == notice
                             for r in report['release_blockers']))

    def test_libheif_scope_validates_each_logical_alias_of_one_target(self):
        self.candidate()
        self.use_recipe_materials()
        provider = 'runtime-libs/lib/libheif.so.1'
        actual = 'package-store/pillow_heif-1.9.0.dist-info'
        alias_a = f'{SITE}/pillow_heif-1.9.0.dist-info'
        alias_b = f'{SITE}/alternate/pillow_heif-1.9.0.dist-info'
        pillow = 'package-store/_pillow_heif.cpython-314-aarch64-linux-android.so'
        self.put(pillow, elf('libheif.so.1', runpath='$ORIGIN/../runtime-libs/lib'))
        self.put(provider, elf(soname='libheif.so.1', runpath='$ORIGIN'))
        self.put(actual + '/METADATA', b'Name: pillow-heif\nVersion: 1.9.0\n')
        notice = actual + '/LICENSES_bundled.txt'
        self.put(notice, b'wheel-only libheif/tree/v1.23.7/COPYING\n')
        for alias in (alias_a, alias_b):
            link = self.root / alias
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(os.path.relpath(self.root / actual, link.parent), target_is_directory=True)
        self.put(f'{SITE}/alternate/_pillow_heif.extra.so',
                 elf('libheif.so.1', runpath='$ORIGIN/../../../../runtime-libs/lib'))
        report = self.audit(mode='release')
        self.assertTrue(any(r['code'] == 'notice-version-mismatch' and r['path'] == notice
                            for r in report['release_blockers']))

    def test_libheif_scope_keeps_unverified_for_matching_or_unparsed_notice(self):
        self.candidate()
        lock = self.use_recipe_materials()
        heif, = (r for r in lock['materials'] if r['name'] == 'libheif')
        provider = 'runtime-libs/lib/libheif.so.1'
        pillow = f'{SITE}/_pillow_heif.cpython-314-aarch64-linux-android.so'
        parent = f'{SITE}/pillow_heif-1.9.0.dist-info'
        self.put(pillow, elf('libheif.so.1', runpath='$ORIGIN/../../../../runtime-libs/lib'))
        self.put(provider, elf(soname='libheif.so.1', runpath='$ORIGIN'))
        self.put(parent + '/METADATA', b'Name: pillow-heif\nVersion: 1.9.0\n')
        notice = parent + '/licenses/LICENSES_bundled.txt'
        self.put(notice, b'bundled libheif notice without a release version\n')
        unparsed = self.audit(mode='release')
        self.assertTrue(any(r['code'] == 'notice-version-unverified' and r['path'] == notice
                            for r in unparsed['release_blockers']))
        self.put(notice, b'bundled libheif/tree/v1.23.6/COPYING\n')
        matching = self.audit(mode='release')
        self.assertTrue(any(r['code'] == 'notice-version-unverified' and r['path'] == notice
                            for r in matching['release_blockers']))

    def test_libheif_scope_rejects_uppercase_module_decoy(self):
        self.candidate()
        lock = self.use_recipe_materials()
        heif, = (r for r in lock['materials'] if r['name'] == 'libheif')
        provider = 'runtime-libs/lib/libheif.so.1'
        parent = f'{SITE}/pillow_heif-1.9.0.dist-info'
        self.put(f'{SITE}/_PILLOW_HEIF.cpython-314-aarch64-linux-android.SO',
                 elf('libheif.so.1', runpath='$ORIGIN/../../../../runtime-libs/lib'))
        self.put(provider, elf(soname='libheif.so.1', runpath='$ORIGIN'))
        self.put(parent + '/METADATA', b'Name: pillow-heif\nVersion: 1.9.0\n')
        notice = parent + '/licenses/LICENSES_bundled.txt'
        self.put(notice, b'wheel-only libheif/tree/v1.23.7/COPYING\n')
        report = self.audit(mode='release')
        self.assertTrue(any(r['code'] == 'notice-version-mismatch' and r['path'] == notice
                            for r in report['release_blockers']))
        self.assertFalse(report['rights']['heif_scopes'])

    def test_codec_source_is_per_consumer_request_and_actual_static_provider(self):
        self.candidate()
        lock = self.use_recipe_materials()
        shared, local = 'runtime-libs/lib/', f'tools/ffmpeg/{U}/lib/'
        heif = shared + 'libheif.so.1'
        av = local + 'libavcodec.so.62'
        pillow = f'{SITE}/_pillow_heif.cpython-314-aarch64-linux-android.so'
        x264, x265, xvid = 'libx264.so.164', 'libx265.so', 'libxvidcore.so.4'
        self.put(pillow, elf('libheif.so.1', runpath='$ORIGIN/../../../../runtime-libs/lib'))
        self.put(heif, elf(x264, x265, 'libc.so', soname='libheif.so.1', runpath='$ORIGIN'))
        self.put(av, elf(x264, xvid, runpath='$ORIGIN'))
        self.put(shared + 'image', elf('libm.so', soname=x264))
        (self.root / shared / x264).symlink_to('image')
        self.put(shared + x265, elf('libm.so', soname=x265))
        self.put(local + x264, elf('libc.so', soname=x264))
        self.put(local + xvid, elf('libc.so', soname=xvid))
        report = self.audit(expected=0)
        release = self.audit(mode='release')
        self.assertEqual(report['release_blockers'], release['release_blockers'])
        edges = [r for r in report['release_blockers'] if r['code'] == 'codec-source']
        self.assertCountEqual([(r['path'], r.get('needed'), r.get('provider')) for r in edges], [
            (pillow, 'libheif.so.1', heif), (heif, x264, shared + 'image'), (heif, x265, shared + x265),
            (av, x264, local + x264), (av, xvid, local + xvid)])
        for row in edges:
            self.assertEqual(row['corresponding_source'], 'unverified')
            self.assertEqual(report['elf'][row['path']]['providers'][row['needed']], row['provider'])
            self.assertIn(row['provider'], report['files'])
            package = {x264: 'libx264', x265: 'libx265', xvid: 'xvidcore', 'libheif.so.1': 'libheif'}[row['needed']]
            material, = (r for r in lock['materials'] if r['name'] == package)
            self.assertEqual(row['material_hint'], {k: material[k] for k in ('name', 'version', 'sha256')})
        # Neither a different consumer's provider nor a material pin rescues this request.
        (self.root / local / x264).unlink()
        missing = self.audit()
        self.assertIn({'code': 'missing-needed', 'path': av, 'needed': x264}, missing['errors'])
        edge, = (r for r in missing['release_blockers'] if r['code'] == 'codec-source'
                 and r['path'] == av and r['needed'] == x264)
        self.assertIsNone(edge['provider'])
        self.assertEqual(edge['corresponding_source'], 'unverified')

    def test_material_hint_preserves_release_candidate_but_never_invents_provenance(self):
        self.candidate()
        lock = self.use_recipe_materials()
        material, = (r for r in lock['materials'] if r['name'] == 'libwebp')
        self.put('lib/consumer.so', elf('libwebpmux.so', runpath='$ORIGIN'))
        self.put('lib/libwebpmux.so', elf(soname='libwebpmux.so'))

        def edge():
            doc = self.audit(expected=0)
            entry, = (row for row in doc['release_blockers'] if row['code'] == 'codec-source')
            self.assertEqual(entry['corresponding_source'], 'unverified')
            self.assertNotIn('hidden-marker', json.dumps(doc))
            return entry

        self.assertEqual(edge()['material_hint'], {k: material[k] for k in ('name', 'version', 'sha256')})
        for entries in ([], [material, material], [dict(material, version='1.6.0-hidden-marker')]):
            raw = json.dumps({'materials': entries}).encode()
            (self.cli.parent / 'materials.lock.json').write_bytes(raw)
            self.put('materials.lock.json', raw)
            self.assertIsNone(edge()['material_hint'])

    def test_revision_binds_assembly_and_verification_recipe_changes(self):
        import hashlib
        self.candidate()
        additions = ('offline.py', 'm1_pm.py', 'm1_diff.py', 'python-diff.json',
                     'hermes-ft', 'probe.py', 'python_probe.py', 'node_probe.cjs',
                     'ci/native.py', 'ci/web.py', 'ci/cold.sh', 'ci/checks.py',
                     '.github/workflows/m1.yml', 'trust/node/InRelease',
                     'packaging/deb/THIRD-PARTY-NOTICES.txt', 'packaging/deb/build-deb.sh',
                     'packaging/deb/control.template', 'ci/deb-checks.py')
        for name in additions:
            path = self.cli.parent / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(b'fixture recipe bytes')
        before = self.audit(expected=0)
        for name in (*additions, 'm1_audit.py', 'policy/runtime.json', 'materials.lock.json'):
            digest = hashlib.sha256((self.cli.parent / name).read_bytes()).hexdigest()
            self.assertEqual(before['recipe'].get(name), digest, name)
        (self.cli.parent / 'offline.py').write_bytes(b'changed recipe bytes')
        after = self.audit(expected=0)
        self.assertEqual(before['files'], after['files'])
        self.assertNotEqual(before['revision'], after['revision'])
        self.assertEqual(after['revision'], self.audit(mode='release')['revision'])
        (self.cli.parent / 'packaging/deb/THIRD-PARTY-NOTICES.txt').write_bytes(b'changed notice')
        changed = self.audit(expected=0)
        self.assertEqual(after['files'], changed['files'])
        self.assertNotEqual(after['revision'], changed['revision'])
        self.assertFalse(changed['release_ready'])

    def test_notice_and_metadata_paths_do_not_disclose_accounts(self):
        self.candidate()
        py = f'{SITE}/example-2.dist-info'
        self.put(py + '/METADATA', b'Name: example\nVersion: 2\n')
        label = 'owner@example.invalid'
        text = self.put(py + '/licenses/LICENSE-' + label, b'not-for-output')
        (text.parent / 'NOTICE').symlink_to(text.name)
        bad = 'tools/npm/lib/node_modules/' + label
        self.put(bad + '/package.json', json.dumps(dict(name=label, version='1.0.0')).encode())
        scoped = 'tools/npm/lib/node_modules/@example/ok'
        self.put(scoped + '/package.json', b'{"name":"@example/ok","version":"1.2.3"}')
        doc = self.audit(expected=0)
        self.assertFalse(label in json.dumps(doc))
        self.assertFalse('not-for-output' in json.dumps(doc))
        rows = doc['rights']['components']
        self.assertEqual(rows[scoped]['name'], '@example/ok')
        resolved = doc['links'][py + '/licenses/NOTICE']['resolved']
        self.assertIn(resolved, doc['files'])
        self.assertIn(resolved, rows[py]['notices'])
        self.assertIn(doc['links'][py + '/licenses/NOTICE']['target'], resolved)
        (self.root / 'missing').symlink_to('different@example.invalid')
        self.assertFalse('different@example.invalid' in json.dumps(self.audit()))

    def _review_fixture(self, disposition='include-with-notices', blocking=False, drop=None, codec_blocking=False):
        pending = list(json.loads((self.cli.parent / 'policy/runtime.json').read_bytes())['pending_source_review'])
        entries = []
        for comp in pending:
            if drop and comp in drop:
                continue
            entries.append({'component': comp, 'license': 'MIT', 'evidence': 'fixture evidence',
                            'corresponding_source': 'fixture source available', 'disposition': disposition,
                            'review_date': '2026-12-26', 'blocking': blocking,
                            'blockers': ['fixture-blocker'] if blocking else []})
        codec = [{'needed_prefix': 'libx264', 'package': 'libx264',
                  'build_config': 'fixture build --enable-gpl', 'corresponding_source': 'fixture source',
                  'disposition': 'exclude-replace' if codec_blocking else 'include-with-notices',
                  'blocking': codec_blocking}]
        manifest = {'schema': 1, 'review_date': '2026-12-26', 'components': entries, 'codec_edges': codec}
        (self.cli.parent / 'policy/license-review.json').write_text(json.dumps(manifest), encoding='utf-8')
        return manifest

    def test_license_review_complete_manifest_allows_reviewed(self):
        self.candidate()
        self._review_fixture()
        # rights() requires notices for app/ffmpeg/node paths and non-license
        # blockers would still gate reviewed; provide the mandated notices.
        self.put('app/LICENSE', b'fixture license text\n')
        self.put(f'tools/ffmpeg/{U}/share/doc/ffmpeg/copyright', b'fixture copyright\n')
        self.put(f'tools/node/{U}/share/doc/nodejs/copyright', b'fixture copyright\n')
        doc = self.audit(expected=0)
        self.assertTrue(doc['rights']['reviewed'], doc['rights'])
        self.assertTrue(doc['release_ready'], doc['release_blockers'])
        self.assertEqual(doc['release_blockers'], [])

    def test_license_review_missing_entry_fails_closed(self):
        self.candidate()
        self._review_fixture(drop={'tools/uv'})
        self.put('app/LICENSE', b'fixture license text\n')
        self.put(f'tools/ffmpeg/{U}/share/doc/ffmpeg/copyright', b'fixture copyright\n')
        self.put(f'tools/node/{U}/share/doc/nodejs/copyright', b'fixture copyright\n')
        doc = self.audit(expected=0)
        self.assertFalse(doc['rights']['reviewed'])
        self.assertFalse(doc['release_ready'])
        self.assertTrue(any(b['code'] == 'source-review' and b['path'] == 'tools/uv'
                            and 'missing' in str(b.get('reason','')) for b in doc['release_blockers']),
                        doc['release_blockers'])

    def test_license_review_unresolved_codec_edge_fails_closed(self):
        self.candidate()
        self._review_fixture(codec_blocking=True)
        self.put('app/LICENSE', b'fixture license text\n')
        self.put(f'tools/ffmpeg/{U}/share/doc/ffmpeg/copyright', b'fixture copyright\n')
        self.put(f'tools/node/{U}/share/doc/nodejs/copyright', b'fixture copyright\n')
        shared = 'runtime-libs/lib/'
        self.put(shared + 'libx264.so.164', elf(soname='libx264.so.164'))
        self.put(shared + 'libconsumer.so', elf('libx264.so.164', runpath='$ORIGIN', soname='libconsumer.so'))
        doc = self.audit(expected=0)
        self.assertFalse(doc['rights']['reviewed'])
        edges = [b for b in doc['release_blockers'] if b['code'] == 'codec-source']
        self.assertTrue(edges)
        self.assertTrue(all(e.get('review_blocking') for e in edges))
        release = self.audit(mode='release')
        self.assertFalse(release['release_ready'])

    def test_license_review_blocking_entry_stays_blocking(self):
        self.candidate()
        self._review_fixture()
        manifest = json.loads((self.cli.parent / 'policy/license-review.json').read_bytes())
        for e in manifest['components']:
            if e['component'] == 'tools/ffmpeg':
                e['blocking'] = True; e['blockers'] = ['gpl-corresponding-source-missing']; e['disposition'] = 'exclude-replace'
        (self.cli.parent / 'policy/license-review.json').write_text(json.dumps(manifest), encoding='utf-8')
        self.put('app/LICENSE', b'fixture license text\n')
        self.put(f'tools/ffmpeg/{U}/share/doc/ffmpeg/copyright', b'fixture copyright\n')
        self.put(f'tools/node/{U}/share/doc/nodejs/copyright', b'fixture copyright\n')
        doc = self.audit(expected=0)
        self.assertFalse(doc['rights']['reviewed'])
        self.assertTrue(any(b['path'] == 'tools/ffmpeg' and 'blocking' in str(b.get('reason',''))
                            for b in doc['release_blockers']))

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