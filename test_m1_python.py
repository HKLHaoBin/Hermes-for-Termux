"""Host contracts. Never execute the target interpreter or an Android ELF here."""
import ast
import ctypes.util
import json
import re
import shlex
import shutil
import struct
import sys
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import python_probe as probe


HERE = Path(__file__).resolve().parent
PRELOAD = ctypes.util.find_library('c') or 'libc.so.6'
PREFIX = '/data/data/com.termux/files/usr'


class LauncherTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / 'moved root'
        reporter = self.root/'venv/bin/python'
        reporter.parent.mkdir(parents=True)
        (self.root/'hermes-ft').write_bytes((HERE/'hermes-ft').read_bytes())
        # A shell endpoint at the actual venv location, not a model of the launcher.
        reporter.write_bytes(b'''#!/bin/sh
printf '%s\\n' "$LD_LIBRARY_PATH" "$PYTHONPATH" "$PYTHONHOME" "$VIRTUAL_ENV" "$PATH" "$HERMES_NODE" "$HERMES_PYTHON" "$HERMES_HOME" "$HERMES_INSTALL_STATE_DIR" "$@"
''')
        reporter.chmod(0o755)
        self.env = dict(os.environ, HERMES_HOME='/work/old', HERMES_NODE='/work/node',
                        LD_LIBRARY_PATH='/work/lib', PYTHONPATH='/work/site',
                        VIRTUAL_ENV='/work/venv', PYTHONHOME='/work/python')

    def launch(self, *args, home='/isolated/home dir'):
        return subprocess.run(['sh', '-c', 'pwd -P; exec sh ./hermes-ft "$@"', 'sh', *args],
                              env=dict(self.env, HFT_HOME=home), cwd=self.root,
                              capture_output=True, text=True, timeout=10)

    def test_entry_does_not_export_private_search_paths(self):
        result = self.launch('--verify-runtime')
        self.assertEqual(result.returncode, 0, result.stderr)
        cwd, ld, pp, ph, venv, path, node, python, home, state, *args = result.stdout.splitlines()
        self.assertEqual((ld, pp, ph, venv), ('', '', '', ''))
        self.assertEqual(path.split(':')[:2], [cwd+'/bin', cwd+'/venv/bin'])
        self.assertEqual((node, python), (cwd+'/bin/node', cwd+'/venv/bin/python'))
        self.assertEqual((home, state), ('/isolated/home dir', '/isolated/home dir/install-state'))
        self.assertEqual(args[-1], cwd+'/probe.py')

    def test_entry_clears_inherited_preload(self):
        self.env['LD_PRELOAD'] = PRELOAD
        reporter = self.root/'venv/bin/python'
        reporter.write_text('#!/bin/sh\nprintf "%s\\n" "$LD_PRELOAD"\n')
        reporter.chmod(0o755)
        result = self.launch('--verify-runtime')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [str(self.root), ''])

    @unittest.skipUnless(os.name == 'posix', 'POSIX launcher')
    def test_children_entry_requires_real_tool_paths(self):
        # Source contract at the launcher's actual destination. No upstream import
        # or platform spoofing: the host interpreter must refuse this entry.
        script = self.root/'python_probe.py'
        shutil.copyfile(HERE/script.name, script)
        route = self.launch('--verify-children')
        self.assertEqual(route.returncode, 0, route.stderr)
        self.assertEqual(route.stdout.splitlines()[-3:], ['-I', '-B', str(script)])
        tree = ast.parse(script.read_bytes())
        fields = {node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)
                  and isinstance(node.value, str)} | {node.arg for node in ast.walk(tree) if isinstance(node, ast.keyword)}
        self.assertTrue('tool_paths' in fields, 'children report omits tool_paths')
        calls = {ast.unparse(node.func).split('.')[-1] for node in ast.walk(tree) if isinstance(node, ast.Call)}
        self.assertTrue({'terminal_tool', 'execute_code'} <= calls, 'missing upstream calls')
        (self.root/'venv/bin/python').write_text('#!/bin/sh\nexec '+shlex.quote(sys.executable)+' "$@"\n')
        denied = self.launch('--verify-children')
        self.assertNotEqual(denied.returncode, 0)
        self.assertEqual(denied.stdout.splitlines(), [str(self.root)])  # launch() prints pwd
        self.assertNotIn(str(self.root), denied.stderr)
        self.assertIn('requires ARM64 Bionic', denied.stderr)

    def test_cli_uses_gateway_module_identity_and_forwards_argv(self):
        args = ['--profile', 'default', 'gateway', 'run', '--help', 'two words', '*' if os.name == 'posix' else '--other']
        result = self.launch(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[10:], ['-I', '-B', '-m', 'hermes_cli.main', *args])
        self.assertNotEqual(self.launch(*args, home='relative').returncode, 0)

    def test_bare_launcher_needs_no_helpers_from_inherited_path(self):
        result = subprocess.run([shutil.which('sh') or '/bin/sh', 'hermes-ft', '--version'], cwd=self.root,
                                env=dict(self.env, PATH='/absent', PAGE_SIZE='16384', HFT_HOME='/isolated'),
                                capture_output=True, text=True, timeout=10)
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertEqual(result.stdout.splitlines()[-5:], ['-I', '-B', '-m', 'hermes_cli.main', '--version'])


PY = Path('tools/python'+PREFIX)
FF = Path('tools/ffmpeg'+PREFIX)
UV = Path('tools/uv'+PREFIX)
SITE = Path('venv/lib/python3.14/site-packages')
SHARED = Path('runtime-libs/lib')
ABI3 = SITE/'anydoc/_anydoc.abi3.so'


@unittest.skipUnless(os.name == 'posix', 'POSIX path contract')
class PythonEvidenceTests(unittest.TestCase):
    """Synthetic observations only. No actual Hermes tools, target executable or receipt."""
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.root = self.temp/"moved root's files"
        self.prefix = self.temp/'external prefix'
        context = patch.multiple(probe, ROOT=self.root, PREFIX=self.prefix,
                                 PY=self.root/PY, SITE=self.root/SITE, SHARED=self.root/SHARED)
        context.start()
        self.addCleanup(context.stop)

    def sample(self, internal=False):
        prefix = self.root/PY if internal else self.prefix
        stdlib = prefix/'lib/python3.14'
        dyn = stdlib/'lib-dynload'
        shared = self.root/SHARED if internal else prefix/'lib'
        origins = {name: dyn/(name+'.cpython-314.so') for name in ('array', '_ssl', '_sqlite3')}
        libs = [prefix/'lib/libpython3.14.so', *origins.values(), shared/'libssl.so.3',
                shared/'libcrypto.so.3', shared/'libsqlite3.so']
        imports = ['array', 'ssl', 'sqlite3']
        if internal:
            libs.extend((prefix/'lib/libpython3.so', self.root/ABI3))
            imports.append('anydoc')
            origins['anydoc._anydoc'] = self.root/ABI3
        origins.update(ssl=stdlib/'ssl.py', sqlite3=stdlib/'sqlite3/__init__.py')
        exe = prefix/'bin/python3.14'
        for p in [exe, *libs, *origins.values()]:
            p.parent.mkdir(exist_ok=True, parents=True)
            p.touch()  # Non-executable path identities only
        return dict(exe=str(exe), base=str(prefix), prefix=str(self.root/'venv' if internal else prefix),
                    version='3.14.6', paths=[str(stdlib)], imports=imports,
                    modules={k:str(p) for k,p in origins.items()}, libs=list(map(str, libs)))

    def test_external_rejects_second_ssl_outside_the_prefix(self):
        sample = self.sample()
        sample['origins'] = list(sample['modules'].values())  # also exercise the legacy control
        with patch.object(probe, 'run', return_value=json.dumps(sample)):
            self.assertEqual(probe.python_child(Path(sample['exe']), False)['imports'], sample['imports'])
        foreign = self.temp/'another tree/libssl.so.4'
        foreign.parent.mkdir()
        foreign.touch()
        sample['libs'].append(str(foreign))
        with patch.object(probe, 'run', return_value=json.dumps(sample)), self.assertRaises(RuntimeError):
            probe.python_child(Path(sample['exe']), False)


    def test_mappings_and_origins_are_bound_to_each_runtime(self):
        for internal in (True, False):
            with self.subTest(internal=internal):
                data = self.sample(internal)
                exe = Path(data['exe'])
                proof = probe.python_evidence(data, exe, internal)
                self.assertEqual(proof['exe'], str(PY/'bin/python3.14' if internal else 'bin/python3.14'))
                self.assertNotIn(str(self.temp), json.dumps(proof))
                self.assertEqual(len(proof['libraries']), 9 if internal else 7)
                for name in ('array', '_ssl', '_sqlite3'):
                    self.assertIn(proof['modules'][name], proof['libraries'])
                # Each library must be present in addition to the import and __file__.
                for lib in data['libs']:
                    with self.subTest(missing=Path(lib).name), self.assertRaises(RuntimeError):
                        probe.python_evidence(dict(data, libs=[p for p in data['libs'] if p != lib]), exe, internal)
                other = self.sample(not internal)
                for key in ('base', 'prefix', 'paths', 'exe'):
                    with self.subTest(field=key), self.assertRaises(RuntimeError):
                        probe.python_evidence(dict(data, **{key: other[key]}), exe, internal)
                for name in ('array', 'ssl', 'sqlite3', '_ssl', '_sqlite3'):
                    bad = dict(data['modules'], **{name: other['modules'][name]})
                    with self.subTest(origin=name), self.assertRaises(RuntimeError):
                        probe.python_evidence(dict(data, modules=bad), exe, internal)

    def test_in_tree_contamination_and_duplicate_libpython_do_not_pass(self):
        data = self.sample(True)
        with self.subTest(case='wrong search directory'), self.assertRaises(RuntimeError):
            probe.python_evidence(dict(data, paths=[str(self.root/'tools/node')]), Path(data['exe']), True)
        data = self.sample()
        duplicate = self.prefix/'lib/libpython3.14.so.1.0'
        duplicate.touch()
        data['libs'].append(str(duplicate))
        with self.assertRaises(RuntimeError):
            probe.python_evidence(data, Path(data['exe']), False)

    def test_maps_preserve_spaces_and_distinct_same_named_objects(self):
        a, b = self.root/'lib x.so', self.prefix/'lib x.so'
        (self.temp/'maps').write_text(''.join('1-3 r--p 00 01:00 77 '+str(p)+'\n' for p in (a, b, a))+
                                      '1-3 r--p 00 01:00 0 [heap]\n')
        self.assertEqual(probe.mapped(self.temp), sorted(map(str, (a, b))))

    def test_observe_waits_for_child_quiescence_before_publishing_maps(self):
        proc_root = self.temp/'proc'
        pid = 123
        proc = proc_root/str(pid)
        proc.mkdir(parents=True)
        exe = self.root/'tools/ffmpeg/bin/ffmpeg'
        late = self.root/'tools/ffmpeg/lib/libavcodec.so.62'
        required = self.root/'runtime-libs/lib/libz.so.1'
        for path in (exe, late, required):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        (proc/'exe').symlink_to(exe)
        self._alias_stdin(proc)
        maps = proc/'maps'
        stat = proc/'stat'
        syscall = proc/'syscall'
        snapshots = [
            ''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required)),
            ''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required)),
            ''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required, late)),
            ''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required, late)),
        ]
        states = ['R', 'R', 'S', 'S']
        calls = ['98 0x7f00 0x1 0x0 0x0 0x0 0x0 0x0 0x0'] * 2 + [
            '63 0x0 0x4000 0x100 0x0 0x0 0x0 0x0 0x0'] * 2
        reads = 0
        original_path = probe.Path
        original_read_text = original_path.read_text

        def path(value, *args):
            return proc_root if value == '/proc' else original_path(value, *args)

        def read_text(target, *args, **kwargs):
            nonlocal reads
            if target == maps:
                index = min(reads, len(snapshots)-1)
                stat.write_text(f'(child) {states[index]} 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0')
                syscall.write_text(calls[index])
                reads += 1
                return snapshots[index]
            return original_read_text(target, *args, **kwargs)

        child = type('Child', (), {'pid': pid, 'poll': lambda self: None})()
        with patch.object(original_path, 'read_text', read_text), \
                patch.object(probe, 'Path', side_effect=path), \
                patch.object(probe.time, 'sleep'):
            result = probe.observe(child, exe, (self.root,), [('libz.so', required.parent)])
            self.assertIn(str(late.relative_to(self.root)), result)
        self.assertGreaterEqual(reads, 3)

    def test_observe_uses_mapping_basenames_not_directory_names(self):
        proc_root = self.temp/'proc'
        pid = 124
        proc = proc_root/str(pid)
        proc.mkdir(parents=True)
        exe = self.root/'.software/hft/bin/ffmpeg'
        library = self.root/'runtime-libs/lib/libz.so.1'
        for path in (exe, library):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        (proc/'exe').symlink_to(exe)
        self._alias_stdin(proc)
        maps = proc/'maps'
        maps.write_text(''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, library)))
        stat = proc/'stat'
        stat.write_text('(child) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0')
        (proc/'syscall').write_text('63 0x0 0x4000 0x100 0x0 0x0 0x0 0x0 0x0')
        original_path = probe.Path

        def path(value, *args):
            return proc_root if value == '/proc' else original_path(value, *args)

        child = type('Child', (), {'pid': pid, 'poll': lambda self: None})()
        with patch.object(probe, 'Path', side_effect=path), patch.object(probe.time, 'sleep'):
            result = probe.observe(child, exe, (self.root,), [('libz.so', library.parent)])
        self.assertEqual(result, [str(library.relative_to(self.root))])

    def test_observe_rejects_foreign_mapping_instead_of_dropping_it(self):
        proc_root = self.temp/'proc'
        pid = 125
        proc = proc_root/str(pid)
        proc.mkdir(parents=True)
        exe = self.root/'tools/ffmpeg/bin/ffmpeg'
        required = self.root/'runtime-libs/lib/libz.so.1'
        foreign = self.temp/'home/other/libcrypto.so.3'
        for path in (exe, required, foreign):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        (proc/'exe').symlink_to(exe)
        self._alias_stdin(proc)
        (proc/'maps').write_text(''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required, foreign)))
        (proc/'stat').write_text('(child) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0')
        (proc/'syscall').write_text('63 0x0 0x4000 0x100 0x0 0x0 0x0 0x0 0x0')
        original_path = probe.Path

        def path(value, *args):
            return proc_root if value == '/proc' else original_path(value, *args)

        child = type('Child', (), {'pid': pid, 'poll': lambda self: None})()
        with patch.object(probe, 'Path', side_effect=path), patch.object(probe.time, 'sleep'), \
                self.assertRaisesRegex(RuntimeError, 'foreign library'):
            probe.observe(child, exe, (self.root,), [('libz.so', required.parent)])

    def test_observe_does_not_publish_maps_during_startup_futex_wait(self):
        proc_root = self.temp/'proc'
        pid = 126
        proc = proc_root/str(pid)
        proc.mkdir(parents=True)
        exe = self.root/'tools/ffmpeg/bin/ffmpeg'
        late = self.root/'tools/ffmpeg/lib/libavcodec.so.62'
        required = self.root/'runtime-libs/lib/libz.so.1'
        for path in (exe, late, required):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        (proc/'exe').symlink_to(exe)
        self._alias_stdin(proc)
        maps, stat, syscall = proc/'maps', proc/'stat', proc/'syscall'
        snapshots = [
            ''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required)),
            ''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required)),
            ''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required, late)),
            ''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required, late)),
        ]
        calls = ['98 0x7f00 0x1 0x0 0x0 0x0 0x0 0x0 0x0'] * 2 + [
            '63 0x0 0x4000 0x100 0x0 0x0 0x0 0x0 0x0'] * 2
        reads = 0
        original_path = probe.Path
        original_read_text = original_path.read_text

        def path(value, *args):
            return proc_root if value == '/proc' else original_path(value, *args)

        def read_text(target, *args, **kwargs):
            nonlocal reads
            if target == maps:
                index = min(reads, len(snapshots)-1)
                stat.write_text('(child) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0')
                syscall.write_text(calls[index])
                reads += 1
                return snapshots[index]
            return original_read_text(target, *args, **kwargs)

        child = type('Child', (), {'pid': pid, 'poll': lambda self: None})()
        with patch.object(original_path, 'read_text', read_text), \
                patch.object(probe, 'Path', side_effect=path), patch.object(probe.time, 'sleep'):
            result = probe.observe(child, exe, (self.root,), [('libz.so', required.parent)])
            self.assertIn(str(late.relative_to(self.root)), result)
        self.assertGreaterEqual(reads, 4)

    def _alias_stdin(self, proc, fd=0):
        import os
        target = proc/'stdin object'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.touch()
        dest = proc/'fd'/str(fd)
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            dest.symlink_to(target)
        except FileExistsError:
            pass
        return target

    def test_waiting_for_input_requires_stdin_wait_not_generic_sleep(self):
        proc = self.temp/'proc'/'127'
        (proc/'fdinfo').mkdir(parents=True)
        self._alias_stdin(proc)
        (proc/'stat').write_text('(child) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0')
        (proc/'syscall').write_text('98 0x7f00 0x1 0x0 0x0 0x0 0x0 0x0 0x0')
        self.assertFalse(probe.waiting_for_input(proc))
        (proc/'syscall').write_text('63 0x3 0x4000 0x100 0x0 0x0 0x0 0x0 0x0')
        self.assertFalse(probe.waiting_for_input(proc))
        (proc/'syscall').write_text('63 0x0 0x4000 0x100 0x0 0x0 0x0 0x0 0x0')
        self.assertTrue(probe.waiting_for_input(proc))
        (proc/'syscall').write_text('22 0x7 0x4000 0x100 0xffffffff 0x0 0x0 0x0 0x0')
        (proc/'fdinfo'/'7').write_text('pos: 0\nflags: 02000002\ntfd:        0 events:       1 data: 0\n')
        self.assertTrue(probe.waiting_for_input(proc))
        (proc/'fdinfo'/'7').write_text('pos: 0\nflags: 02000002\ntfd:        5 events:       25 data: 0\n')
        self.assertFalse(probe.waiting_for_input(proc))

    def test_waiting_for_input_accepts_worker_thread_stdin_read(self):
        # ffmpeg reads pipe:0 on a worker thread; its leader waits elsewhere.
        proc = self.temp/'proc'/'128'
        (proc/'fdinfo').mkdir(parents=True)
        self._alias_stdin(proc)
        (proc/'stat').write_text('(ffmpeg) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0')
        (proc/'syscall').write_text('98 0x7f00 0x1 0x0 0x0 0x0 0x0 0x0 0x0')
        self.assertFalse(probe.waiting_for_input(proc))
        worker = proc/'task'/'129'
        worker.mkdir(parents=True)
        (worker/'stat').write_text('(ffmpeg) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0')
        (worker/'syscall').write_text('63 0x0 0x4000 0x100 0x0 0x0 0x0 0x0 0x0')
        self.assertTrue(probe.waiting_for_input(proc))

    def test_waiting_for_input_accepts_stdin_dup_read(self):
        # ffmpeg dups pipe:0 to a higher fd and reads there, never on 0.
        proc = self.temp/'proc'/'131'
        (proc/'fdinfo').mkdir(parents=True)
        target = self._alias_stdin(proc)
        (proc/'fd'/'3').symlink_to(target)
        (proc/'fd'/'4').symlink_to(proc/'other object')
        (proc/'stat').write_text('(ffmpeg) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0')
        (proc/'syscall').write_text('63 0x3 0x4000 0x100 0x0 0x0 0x0 0x0 0x0')
        self.assertTrue(probe.waiting_for_input(proc))
        # A read on an unrelated descriptor is still not a stdin wait.
        (proc/'syscall').write_text('63 0x4 0x4000 0x100 0x0 0x0 0x0 0x0 0x0')
        self.assertFalse(probe.waiting_for_input(proc))
        # An epoll set watching the dup (never fd 0 in tfd) counts.
        (proc/'syscall').write_text('22 0x7 0x4000 0x100 0xffffffff 0x0 0x0 0x0 0x0')
        (proc/'fdinfo'/'7').write_text('pos: 0\nflags: 02000002\ntfd:        3 events:       1 data: 0\n')
        self.assertTrue(probe.waiting_for_input(proc))
        (proc/'fdinfo'/'7').write_text('pos: 0\nflags: 02000002\ntfd:        4 events:       1 data: 0\n')
        self.assertFalse(probe.waiting_for_input(proc))

    def test_observe_confirms_child_reading_stdin_dup(self):
        proc_root = self.temp/'proc'
        pid = 132
        proc = proc_root/str(pid)
        proc.mkdir(parents=True)
        exe = self.root/'tools/ffmpeg/bin/ffmpeg'
        required = self.root/'runtime-libs/lib/libz.so.1'
        for path in (exe, required):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        (proc/'exe').symlink_to(exe)
        (proc/'maps').write_text(''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required)))
        (proc/'stat').write_text('(ffmpeg) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0')
        (proc/'syscall').write_text('63 0x3 0x4000 0x10000 0x0 0x0 0x0 0x0 0x0')
        target = self._alias_stdin(proc)
        (proc/'fd'/'3').symlink_to(target)
        original_path = probe.Path

        def path(value, *args):
            return proc_root if value == '/proc' else original_path(value, *args)

        child = type('Child', (), {'pid': pid, 'poll': lambda self: None})()
        with patch.object(probe, 'Path', side_effect=path), patch.object(probe.time, 'sleep'):
            result = probe.observe(child, exe, (self.root,), [('libz.so', required.parent)])
        self.assertEqual(result, [str(required.relative_to(self.root))])

    def test_observe_accepts_exact_staged_stub_and_never_publishes_it(self):
        # ffmpeg maps the staged stub copies (private temp subdir), not
        # PREFIX/lib. The accept must cover exactly that dir+SONAME shape
        # and the published list stays payload-only (FF/lib + SHARED).
        proc_root = self.temp/'proc'
        pid = 133
        proc = proc_root/str(pid)
        proc.mkdir(parents=True)
        exe = self.root/'tools/ffmpeg/bin/ffmpeg'
        required = self.root/'runtime-libs/lib/libz.so.1'
        staged_dir = self.prefix/'tmp/hft-stubs-test'
        staged = staged_dir/'libandroid.so'
        for path in (exe, required, staged):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        (proc/'exe').symlink_to(exe)
        self._alias_stdin(proc)
        (proc/'maps').write_text(''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required, staged)))
        (proc/'stat').write_text('(ffmpeg) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0')
        (proc/'syscall').write_text('63 0x0 0x4000 0x100 0x0 0x0 0x0 0x0 0x0')
        original_path = probe.Path

        def path(value, *args):
            return proc_root if value == '/proc' else original_path(value, *args)

        child = type('Child', (), {'pid': pid, 'poll': lambda self: None})()
        with patch.object(probe, 'Path', side_effect=path), patch.object(probe.time, 'sleep'):
            result = probe.observe(child, exe, (self.root,), [('libz.so', required.parent)], stubs=staged_dir)
        # Only the payload library publishes; the staged stub never does.
        self.assertEqual(result, [str(required.relative_to(self.root))])
        self.assertNotIn(str(staged), result)
        # The same maps without the bound staged dir are still foreign.
        with patch.object(probe, 'Path', side_effect=path), patch.object(probe.time, 'sleep'), \
                self.assertRaisesRegex(RuntimeError, 'foreign library'):
            probe.observe(child, exe, (self.root,), [('libz.so', required.parent)])

    def test_observe_accepts_builder_stub_dependency_and_never_publishes_it(self):
        # Loading a staged stub maps its builder dependency
        # PREFIX/lib/libtermux-platform-ns.so (absolute RUNPATH of the
        # builder libandroid/libmediandk copies). Accept exactly that shape
        # with the staged dir bound; publishes stay payload-only, and the
        # bound dir is still required.
        proc_root = self.temp/'proc'
        pid = 134
        proc = proc_root/str(pid)
        proc.mkdir(parents=True)
        exe = self.root/'tools/ffmpeg/bin/ffmpeg'
        required = self.root/'runtime-libs/lib/libz.so.1'
        staged_dir = self.prefix/'tmp/hft-stubs-test'
        helper = self.prefix/'lib/libtermux-platform-ns.so'
        for path in (exe, required, helper):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        (proc/'exe').symlink_to(exe)
        self._alias_stdin(proc)
        (proc/'maps').write_text(''.join(f'1-2 r-xp 00 00:00 1 {path}\n' for path in (exe, required, helper)))
        (proc/'stat').write_text('(ffmpeg) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0')
        (proc/'syscall').write_text('63 0x0 0x4000 0x100 0x0 0x0 0x0 0x0 0x0')
        original_path = probe.Path

        def path(value, *args):
            return proc_root if value == '/proc' else original_path(value, *args)

        child = type('Child', (), {'pid': pid, 'poll': lambda self: None})()
        with patch.object(probe, 'Path', side_effect=path), patch.object(probe.time, 'sleep'):
            result = probe.observe(child, exe, (self.root,), [('libz.so', required.parent)], stubs=staged_dir)
        self.assertEqual(result, [str(required.relative_to(self.root))])
        self.assertNotIn(str(helper), result)
        with patch.object(probe, 'Path', side_effect=path), patch.object(probe.time, 'sleep'), \
                self.assertRaisesRegex(RuntimeError, 'foreign library'):
            probe.observe(child, exe, (self.root,), [('libz.so', required.parent)])

    def test_failure_label_publishes_only_audited_check_names(self):
        self.assertEqual(probe.failure_label(RuntimeError('PM Python')), 'PM Python')
        self.assertEqual(probe.failure_label(RuntimeError('wrong libssl')), 'wrong libssl')
        self.assertEqual(probe.failure_label(RuntimeError('unexpected PATH selection: rg')),
                         'unexpected PATH selection')
        self.assertEqual(probe.failure_label(RuntimeError('rg failed')), 'rg failed')
        self.assertEqual(probe.failure_label(
            RuntimeError('child executable or mappings not confirmed: ffmpeg')),
            'child executable or mappings not confirmed')
        # Values, paths and non-audited text never leave: only the type name.
        self.assertEqual(probe.failure_label(RuntimeError('/isolated/work/hft test/secret')),
                         'RuntimeError')
        self.assertEqual(probe.failure_label(OSError('Permission denied: /work/old')), 'OSError')
        self.assertEqual(probe.failure_label(SystemExit(1)), 'SystemExit')

    def test_early_child_exit_label_carries_only_tool_and_code(self):
        self.assertEqual(probe.failure_label(
            RuntimeError('early child exit: ffmpeg code=127 missing-library')),
            'early child exit: ffmpeg code=127 missing-library')
        self.assertEqual(probe.failure_label(
            RuntimeError('early child exit: node code=-6')), 'early child exit: node code=-6')
        # A path-shaped or embellished lookalike never publishes its values.
        self.assertEqual(probe.failure_label(
            RuntimeError('early child exit: /isolated/work/ffmpeg code=127')), 'RuntimeError')
        self.assertEqual(probe.failure_label(
            RuntimeError('early child exit: ffmpeg code=127 /isolated/work/hft test/libandroid.so')),
            'RuntimeError')

    def test_observe_early_exit_classifies_loader_failure_without_leaking(self):
        import io
        proc_root = self.temp/'proc'
        pid = 130
        proc = proc_root/str(pid)
        proc.mkdir(parents=True)
        exe = self.root/'tools/ffmpeg/bin/ffmpeg'
        (proc/'maps').write_text('')
        stderr = io.BytesIO(
            b'CANNOT LINK EXECUTABLE "ffmpeg": library "'
            + str(self.temp/'secret dir/libandroid.so').encode() + b'" not found\n')
        child = type('Child', (), {'pid': pid, 'poll': lambda self: 127})()
        with patch.object(probe, 'Path', side_effect=lambda v, *a: proc_root if v == '/proc' else Path(v, *a)), \
                self.assertRaises(RuntimeError) as caught:
            probe.observe(child, exe, (self.root,), [], stderr_file=stderr)
        self.assertEqual(str(caught.exception), 'early child exit: ffmpeg code=127 missing-library')
        self.assertNotIn(str(self.temp), probe.failure_label(caught.exception))
        # A plain nonzero exit without a loader diagnostic stays unclassified.
        child = type('Child', (), {'pid': pid, 'poll': lambda self: 1})()
        with patch.object(probe, 'Path', side_effect=lambda v, *a: proc_root if v == '/proc' else Path(v, *a)), \
                self.assertRaises(RuntimeError) as caught:
            probe.observe(child, exe, (self.root,), [], stderr_file=io.BytesIO(b'Invalid argument\n'))
        self.assertEqual(str(caught.exception), 'early child exit: ffmpeg code=1')

    def test_platform_stub_staging_and_mapping_scope_are_exact(self):
        from contextlib import ExitStack
        lib = self.prefix/'lib'
        lib.mkdir(parents=True)
        (lib/'libandroid.so').touch()
        (lib/'libtermux-platform-ns.so').touch()
        (self.prefix/'tmp').mkdir()
        with ExitStack() as stack:
            folder = probe.platform_stub_dir(stack)
            self.assertEqual([p.name for p in folder.iterdir()], ['libandroid.so'])
            self.assertEqual((folder/'libandroid.so').resolve(), lib/'libandroid.so')
        self.assertFalse(folder.exists())  # ExitStack cleanup removed it.
        # The platform-ns helper is a dependency of the staged stubs, never
        # staged itself: platform_stub_dir stages only PLATFORM_STUBS.
        self.assertNotIn('libtermux-platform-ns.so', probe.PLATFORM_STUBS)
        # Only the two named stubs directly under PREFIX/lib are system-like;
        # any other prefix library, nested lookalike remains foreign.
        probe.reject_foreign([lib/'libandroid.so', lib/'libmediandk.so'], (self.root,))
        # The builder stubs DT_NEEDED libtermux-platform-ns.so via their
        # absolute PREFIX/lib RUNPATH, so loading a staged stub maps exactly
        # PREFIX/lib/libtermux-platform-ns.so. Accept only that exact shape,
        # and only with a staged dir bound; it never publishes. Without the
        # bound dir (shell/Node clean env) the same path stays foreign.
        staged_dir = self.prefix/'tmp/hft-stubs-test'
        probe.reject_foreign([lib/'libtermux-platform-ns.so'], (self.root,), staged_dir)
        with self.assertRaisesRegex(RuntimeError, 'foreign library'):
            probe.reject_foreign([lib/'libtermux-platform-ns.so'], (self.root,))
        for foreign in (lib/'libtermux-platform-ns.so.1', staged_dir/'libtermux-platform-ns.so',
                        lib/'sub/libtermux-platform-ns.so'):
            with self.subTest(foreign=foreign.name), self.assertRaisesRegex(RuntimeError, 'foreign library'):
                probe.reject_foreign([foreign], (self.root,), staged_dir)
        for foreign in (lib/'libssl.so.3', lib/'sub/libandroid.so', lib/'libandroid.so.1'):
            with self.subTest(foreign=foreign.name), self.assertRaisesRegex(RuntimeError, 'foreign library'):
                probe.reject_foreign([foreign], (self.root,))
        # Staged copies live in a private temp subdir, not PREFIX/lib: the
        # loader opens the staging path, so maps reports that shape. Only
        # the exact staged dir + exact SONAMEs are accepted, never published.
        staged_dir.mkdir(parents=True)
        for name in probe.PLATFORM_STUBS:
            (staged_dir/name).touch()
        probe.reject_foreign([staged_dir/name for name in probe.PLATFORM_STUBS], (self.root,), staged_dir)
        for foreign in (staged_dir/'libssl.so.3', staged_dir/'libandroid.so.1',
                        staged_dir/'sub/libandroid.so', self.prefix/'tmp/other/libandroid.so',
                        self.temp/'elsewhere/libandroid.so'):
            foreign.parent.mkdir(parents=True, exist_ok=True)
            foreign.touch()
            with self.subTest(foreign=str(foreign)), self.assertRaisesRegex(RuntimeError, 'foreign library'):
                probe.reject_foreign([foreign], (self.root,), staged_dir)
        # Without the staged dir bound, the same temp shape stays foreign.
        with self.assertRaisesRegex(RuntimeError, 'foreign library'):
            probe.reject_foreign([staged_dir/'libandroid.so'], (self.root,))
        (lib/'libandroid.so').unlink()
        with ExitStack() as stack:
            self.assertIsNone(probe.platform_stub_dir(stack))

    def test_ffprobe_tail_run_gets_staged_stub_env_rg_uv_do_not(self):
        # ffprobe shares libavcodec/libavutil with ffmpeg, so it needs the
        # same staged platform stubs; hermes-ft unsets LD_LIBRARY_PATH, so
        # a bare run(['ffprobe', ...]) dies in the loader off Android.
        # The env must carry ONLY the bound staging dir, and rg/uv -- which
        # passed without stubs -- must keep the clean inherited env.
        with patch.dict(os.environ, {'LD_LIBRARY_PATH': '/must/not/leak', 'MARKER': 'kept'}):
            env = probe.platform_stub_env(self.temp/'hft-stubs-x')
            self.assertEqual(env['LD_LIBRARY_PATH'], str(self.temp/'hft-stubs-x'))
            self.assertEqual(env['MARKER'], 'kept')
            self.assertNotIn('/must/not/leak', env['LD_LIBRARY_PATH'])
            self.assertIsNone(probe.platform_stub_env(None))
        # Structural contract: the ffprobe run() call in children() is
        # inside the ExitStack that owns the staging dir (so the dir is
        # still alive) and passes env=video_env; rg/uv pass no env at all.
        source = (HERE/'python_probe.py').read_text()
        tree = ast.parse(source)
        children = next(n for n in ast.walk(tree)
                        if isinstance(n, ast.FunctionDef) and n.name == 'children')

        def runs(node, inside_stack=False):
            found = []
            for child in ast.iter_child_nodes(node):
                found.extend(runs(child, inside_stack or (
                    isinstance(child, ast.With) and 'ExitStack' in ast.unparse(child.items[0].context_expr))))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'run':
                first = node.args[0] if node.args else None
                tool = (first.elts[0].value if isinstance(first, ast.List) and first.elts
                        and isinstance(first.elts[0], ast.Constant) else None)
                if tool in ('rg', 'uv', 'ffprobe'):
                    env_kw = next((k for k in node.keywords if k.arg == 'env'), None)
                    found.append((tool, inside_stack,
                                  ast.unparse(env_kw.value) if env_kw else None))
            return found

        seen = dict((tool, (inside, env)) for tool, inside, env in runs(children))
        self.assertEqual(seen['ffprobe'], (True, 'video_env'),
                         'ffprobe must run inside the stub ExitStack with video_env')
        for tool in ('rg', 'uv'):
            self.assertIsNone(seen[tool][1], tool+' must keep the clean inherited env')

    def test_dangling_or_cross_tree_interpreter_is_not_absent(self):
        directory = self.prefix/'bin'
        directory.mkdir(parents=True)
        self.assertIsNone(probe.external_interpreter())
        path = directory/'python3'
        path.symlink_to('missing')
        with self.assertRaises(OSError):
            probe.external_interpreter()
        path.unlink()
        path.symlink_to(sys.executable)
        with self.assertRaises(RuntimeError):
            probe.external_interpreter()

    def test_uninstalled_is_explicit_and_incomplete_on_all_routes(self):
        seen = []
        def measure(tools, route, exe, internal):
            seen.append((route, internal))
            return {'fixture': internal}
        with patch.object(probe, 'load_tools', return_value=()), patch.object(probe, 'tool_child', measure):
            controls = {'internal': {'fixture': True}, 'external_python': {'fixture': False}}
            for external in (None, self.prefix/'bin/python3'):
                seen.clear()
                paths = probe.tool_paths(external, controls)
                routes = ('foreground', 'background', 'pty', 'execute_code')
                self.assertEqual(paths.keys(), {'upstream', 'complete', *routes})
                self.assertIs(paths['complete'], external is not None)
                self.assertEqual(seen, [(k, v) for k in routes for v in ([True, False] if external else [True])])
                for key in routes:
                    self.assertEqual(paths[key]['external_python'], controls['external_python'] if external
                                     else {'status': 'not-installed'})
            controls['internal']['fixture'] = False
            with self.assertRaises(RuntimeError):
                probe.tool_paths(None, controls)


    def test_live_host_pipe_exchange_is_not_a_target_receipt(self):
        # A real host interpreter exercises runpy, the quoted command, challenge,
        # /proc handshake and reaping. It must NOT pass Android path validation.
        self.root.mkdir()
        script = self.root/'python_probe.py'
        shutil.copyfile(HERE/script.name, script)
        events = []

        class HostPipe:
            def terminal_tool(self, *, command, task_id, background, pty, timeout, workdir):
                events.append((background, pty))
                done = subprocess.run(['sh', '-c', command], cwd=workdir, timeout=timeout,
                                      env={'PATH': '/usr/bin:/bin', 'HOME': str(script.parent),
                                           'TMPDIR': tempfile.gettempdir(), 'PYTHONNOUSERSITE': '1'},
                                      stdin=subprocess.DEVNULL, capture_output=True, text=True)
                return json.dumps({'output': done.stdout, 'exit_code': done.returncode, 'error': None})

        def require_host(info, exe, internal, kernel):
            self.assertFalse(internal)
            self.assertIsNone(kernel)
            self.assertEqual(Path(info['exe']), Path(sys.executable).resolve())
            self.assertIn(info['modules']['_ssl'], info['libs'])
            self.assertIn(info['modules']['_sqlite3'], info['libs'])
            events.append(tuple(info['imports']))
            return {'fixture': 'host'}

        with patch.object(probe, '__file__', str(script)), patch.object(probe, 'python_evidence', require_host):
            result = probe.tool_child((HostPipe(), None, None, None), 'foreground', Path(sys.executable), False)
        self.assertEqual(events, [(False, False), ('array', 'ssl', 'sqlite3')])
        self.assertEqual(result, dict(fixture='host', isatty=False, challenge_verified=True,
                                      child_verified=True, status='verified', exit_code=0))

    def test_challenge_reply_tolerates_wrapper_echo_but_never_substitutes(self):
        # Regression (fix41): verify_reply used json.loads(result['output']) on
        # the whole capture. A PTY route echoes the spawn command ahead of the
        # child's one-line JSON reply (and login/snapshot wrappers can prepend
        # lines), so the whole-capture parse raised a raw JSONDecodeError that
        # published only the exception type. The reply extractor must find the
        # child's JSON line, and must still reject a wrong reply / no reply.
        import importlib.util
        spec = importlib.util.spec_from_file_location('probe_under_test', HERE/'python_probe.py')
        probe_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe_mod)
        pid, answer = 12, [1, 2, 3, 4]
        clean = json.dumps([pid, answer])
        echoed = "exec '/isolated/work/hft test/venv/bin/python' -B -P -c \"respond(...)\"\r\n" + clean
        wrapped = 'snapshot noise line\n' + clean + '\n'
        self.assertEqual(probe_mod._challenge_reply(clean), [pid, answer])
        self.assertEqual(probe_mod._challenge_reply(echoed), [pid, answer])
        self.assertEqual(probe_mod._challenge_reply(wrapped), [pid, answer])
        for bad in ('', 'no json here', '[1, 2', '[{"x": 1}] trailing junk'):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                probe_mod._challenge_reply(bad)
        # A forged earlier line never wins over the real trailing reply, and a
        # wrong trailing reply is returned for the exact-match check to reject
        # (verify_reply), never silently accepted.
        self.assertEqual(probe_mod._challenge_reply('[999, [0]]\n' + clean), [pid, answer])
        self.assertEqual(probe_mod._challenge_reply('[999, [0]]'), [999, [0]])

    def test_reject_replay_fake_pid_live_child_and_exit_confusion(self):
        proc = self.temp/'proc'
        proc.mkdir()
        pid, answer = 12, [1, 2, 3, 4]
        evidence = (proc, 11, [pid, answer], {})
        reply = {'exit_code': 0, 'output': json.dumps([pid, answer])}
        for fault in ({'exit_code': False}, {'exit_code': 1}, {'session_id': 'still-running'},
                      {'output_cut': 8}, {'error': 'refused'}, {'output': '[12, [1,2,3,5]]'},
                      {'output': '[13, [1,2,3,4]]'}, {'output': '[12, [true,2,3,4]]'}):
            with self.subTest(fault=fault), self.assertRaises(RuntimeError):
                probe.verify_reply(evidence, {**reply, **fault}, {})
        with patch.object(probe, 'identity', return_value=(1, 11)), self.assertRaises(RuntimeError):
            probe.verify_reply(evidence, reply, {})

    def test_background_only_waits_for_owned_session_and_rejects_pipe_fallback(self):
        from types import SimpleNamespace
        task, sid = 'mine', 'proc_0123456789ab'
        session = SimpleNamespace(id=sid, owner_task_id=task, command='cmd', pid=10,
                                  detached=False, exited=False, _pty=object(), pty_fallback='')
        events = []
        def poll(key):
            events.append(('poll', key))
            return dict(status='running', session_id=key, pid=10)
        def wait(key, timeout):
            events.append(('wait', key))
            session.exited = True
            return dict(status='exited', exit_code=0, command='cmd', output='[]', completion_reason='exited',
                        termination_source='')
        registry = SimpleNamespace(get=lambda key: session, poll=poll, wait=wait)
        launch = dict(session_id=sid, pid=10, error=None, exit_code=0)
        def dispatch():
            with tempfile.TemporaryDirectory() as t:
                return probe.background_result(registry, launch, 'cmd', task, 'pty', Path(t), Path('exe'), True)
        with patch.object(probe, 'witness', return_value='fixture'):
            data, done, extra = dispatch()
            self.assertEqual((data, done['exit_code'], extra), ('fixture', 0, {'process_status':['running','exited']}))
            self.assertEqual(events, [('poll', sid), ('wait', sid)])
            events.clear()
            session.exited, session.pty_fallback, session._pty = False, 'pipe', None
            with self.assertRaises(RuntimeError):
                dispatch()
            self.assertEqual(events, [('poll', sid), ('wait', sid)])
            events.clear()
            session.owner_task_id = 'other'
            with self.assertRaises(RuntimeError):
                dispatch()
            self.assertEqual(events, [])

    def test_execute_code_project_selection_and_owned_kernel_disposal(self):
        from types import SimpleNamespace
        calls = []
        reply = dict(status='success', tool_calls_made=0, stdout_truncated=False, exit_code=0,
                     kernel=dict(mode='session', execution_count=1, reused=False, state_reset=False, ended=True))
        def invoke(*, code, task_id, enabled_tools, reset):
            calls.append((code, task_id, enabled_tools, reset, os.environ.get('VIRTUAL_ENV')))
            return json.dumps(reply)
        kernels = SimpleNamespace(_resolve_owner=lambda key: key, shutdown_kernels_for_owner=calls.append)
        with patch.dict(os.environ, {}, clear=True):
            for internal in (True, False):
                calls.clear()
                result, fields = probe.code_result(SimpleNamespace(execute_code=invoke), kernels, 'pass', 'mine', internal)
                self.assertEqual(result, reply)
                self.assertEqual(fields, {'cell_status': 'success', 'kernel_ended': True})
                self.assertEqual(calls, [('pass\nraise SystemExit(0)', 'mine', [], False,
                                           None if internal else str(self.prefix)), 'mine'])
                self.assertNotIn('VIRTUAL_ENV', os.environ)
            for key, value in [('ended', False), ('execution_count', 2), ('reused', True)]:
                with self.subTest(key=key), patch.dict(reply['kernel'], {key:value}), self.assertRaises(RuntimeError):
                    probe.code_result(SimpleNamespace(execute_code=invoke), kernels, 'pass', 'mine', False)
                self.assertNotIn('VIRTUAL_ENV', os.environ)
                self.assertEqual(calls[-1], 'mine')


def elf(*needed, static=False, mixed=False):
    """No machine code: minimal ELF64 tables for host patchelf/readelf."""
    names = b'\0.dynstr\0.dynamic\0.shstrtab\0'
    strings = bytearray(b'\0')
    tags = [(5, 512)]  # DT_STRTAB
    for name in needed:
        tags.append((1, len(strings)))
        strings.extend(name.encode()+b'\0')
    tags.append((29, len(strings)))
    strings.extend(PREFIX.encode()+b'/lib\0')
    tags.extend([(10, len(strings)), (0, 0)])
    dynamic = b''.join(struct.pack('<QQ', *pair) for pair in tags)
    data = bytearray(1280)
    struct.pack_into('<16sHHIQQQIHHHHHH', data, 0, b'\x7fELF\2\1\1', 2 if static else 3,
                     183, 1, 0, 64, 1024, 0, 64, 56, 1 if static else 2, 64, 4, 3)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 6, 0, 0, 0, 1024, 1024, 16384)
    if not static:
        # Reserve space for a fourth program header when patchelf grows .dynstr.
        struct.pack_into('<IIQQQQQQ', data, 120, 2, 6, 320, 320, 320, len(dynamic), len(dynamic), 8)
        data[320:320+len(dynamic)] = dynamic
        data[512:512+len(strings)] = strings
        struct.pack_into('<IIQQQQIIQQ', data, 1088, 1, 3, 2, 512, 512, len(strings), 0, 0, 1, 0)
        struct.pack_into('<IIQQQQIIQQ', data, 1152, 9, 6, 3, 320, 320, len(dynamic), 1, 0, 8, 16)
        if mixed:
            # Like the affected Rust wheels: a trailing 64 KiB LOAD after
            # a 16 KiB LOAD. Unmapped tail forces a new LOAD on 0.18.0.
            struct.pack_into('<H', data, 56, 3)
            struct.pack_into('<II6Q', data, 176, 1, 6, 0x10000, 0x20000, 0x20000,
                             0x100, 0x100, 0x10000)
            data.extend(bytes(0x24100-len(data)))
    data[768:768+len(names)] = names
    struct.pack_into('<IIQQQQIIQQ', data, 1216, 18, 3, 0, 0, 768, len(names), 0, 0, 1, 0)
    return bytes(data)


@unittest.skipUnless(os.name == 'posix', 'Linux assembly requires POSIX links and patchelf')
class InstallTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)/'unsealed build'
        def add(name, data):
            path = self.root/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o755)

        for name, deps in {
            PY/'bin/python3.14': ['libpython3.14.so', 'libandroid-support.so'],
            PY/'lib/libpython3.14.so': ['libandroid-support.so'],
            PY/'lib/libpython3.so': ['libpython3.14.so'],
            PY/'lib/python3.14/lib-dynload/_ssl.so': ['libssl.so.3'],
            ABI3: ['libpython3.so'], SITE/'_pillow_heif.cp.so': ['libpython3.14.so', 'libheif.so.1'],
            SITE/'pydantic_core/_pydantic_core.cp.so': ['libpython3.14.so'],
            SITE/'psutil/_psutil.abi3.so': ['libpython3.14.so'],
            SHARED/'libandroid-support.so': [], SHARED/'libheif.so.1': ['libc++_shared.so'],
            SHARED/'libc++_shared.so': [], SHARED/'libssl.so.3': ['libcrypto.so.3'],
            SHARED/'libcrypto.so.3': [], FF/'lib/libavcodec.so.62': ['libssl.so.3'],
            FF/'bin/ffmpeg': ['libavcodec.so.62'], FF/'bin/ffprobe': ['libavcodec.so.62'],
            UV/'bin/uv': [], UV/'bin/uvx': [],
        }.items():
            add(name, elf(*deps, 'libc.so'))
        add('tools/ripgrep/rg', elf(static=True))
        add('tools/node/not-ours.so', b'untouched')
        for name in ('node', 'npm', 'npx'):
            add('bin/'+name, b'untouched')
        add('venv/pyvenv.cfg', b'version = 3.14.6\ninclude-system-site-packages = false\n')
        exe = PY/'bin/python3.14'
        (self.root/'venv/bin').mkdir()
        (self.root/'venv/bin/python').symlink_to(Path('../..')/exe)
        for name in ('python3', 'python3.14'):
            (self.root/'venv/bin'/name).symlink_to('python')
        add('manifest.json', json.dumps({'target':'linux-arm64-bionic', 'repo':'app',
            'venv':'venv', 'store':'tools', 'runtime':{'commands':{'hermes':'hermes-ft'},
            'storePython':str(exe), 'sitePackages':str(SITE)}}).encode())

    def install(self, **env):
        return subprocess.run([sys.executable, '-B', HERE/'m1_python.py', 'install', self.root],
                              capture_output=True, text=True, timeout=120, env=dict(os.environ, **env))

    def test_moved_abi3_and_tool_dependencies_resolve_without_environment(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        root = self.root.rename(self.root.with_name('installed elsewhere'))
        for source, dependency in (
            (ABI3, PY/'lib/libpython3.so'), (PY/'lib/libpython3.so', PY/'lib/libpython3.14.so'),
            (PY/'bin/python3.14', SHARED/'libandroid-support.so'),
            (PY/'lib/python3.14/lib-dynload/_ssl.so', SHARED/'libssl.so.3'),
            (SITE/'_pillow_heif.cp.so', SHARED/'libheif.so.1'),
            (SHARED/'libssl.so.3', SHARED/'libcrypto.so.3'),
            (FF/'bin/ffmpeg', FF/'lib/libavcodec.so.62'),
            (FF/'lib/libavcodec.so.62', SHARED/'libssl.so.3'),
        ):
            path = root/source
            dyn = subprocess.check_output(['readelf', '-dW', path], text=True, env=dict(os.environ, LC_ALL='C'))
            self.assertIn('['+dependency.name+']', dyn)
            self.assertNotIn('(RPATH)', dyn)
            paths, = re.findall(r'\(RUNPATH\).*?\[(.*?)\]', dyn)
            found = []
            for entry in paths.split(':'):
                self.assertIn(entry.split('/')[0], ['$ORIGIN'])
                directory = (path.parent / entry.removeprefix('$ORIGIN').lstrip('/')).resolve()
                self.assertIn(directory, (root/PY/'lib', root/SHARED, root/FF/'lib'))
                if (directory/dependency.name).exists():
                    found.append(directory/dependency.name)
            self.assertEqual(found, [root/dependency])
        self.assertEqual((root/'tools/ripgrep/rg').read_bytes(), elf(static=True))
        self.assertNotIn(PREFIX, subprocess.check_output(['patchelf', '--print-rpath', root/UV/'bin/uv'], text=True))
        for untouched in ('tools/node/not-ours.so', 'bin/node', 'bin/npm', 'bin/npx'):
            self.assertEqual((root/untouched).read_bytes(), b'untouched')

    def test_growing_abi3_runpath_respects_each_load_alignment(self):
        image = self.root/SITE/'mixed.abi3.so'
        image.write_bytes(elf('libpython3.14.so', 'libssl.so.3', 'libc.so', mixed=True))
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        text = subprocess.check_output(['readelf', '-Wld', image], text=True, env=dict(os.environ, LC_ALL='C'))
        self.assertEqual(re.findall(r'\(NEEDED\).*?\[(.*?)\]', text),
                         ['libpython3.14.so', 'libssl.so.3', 'libc.so'])
        paths, = re.findall(r'\(RUNPATH\).*?\[(.*?)\]', text)
        self.assertEqual(paths.split(':'), ['$ORIGIN/../../../../tools/python'+PREFIX+'/lib',
                                           '$ORIGIN/../../../../runtime-libs/lib'])
        loads = [line.split() for line in text.splitlines() if line.strip().startswith('LOAD ')]
        self.assertIn(0x10000, [int(row[-1], 16) for row in loads])
        for row in loads:
            offset, va, align = (int(row[i], 16) for i in (1, 2, -1))
            self.assertGreaterEqual(align, 4096)
            self.assertEqual(align & (align-1), 0)
            self.assertEqual((va - offset) % align, 0, row)

    def test_reject_successful_tool_with_corrupted_load_before_publication(self):
        image = self.root/SITE/'mixed.abi3.so'
        image.write_bytes(elf('libpython3.14.so', 'libc.so', mixed=True))
        exe = self.root/PY/'bin/python3.14'
        original = (image.read_bytes(), exe.read_bytes())
        # Invoke real patchelf. Fault only one staged image after the tool
        # succeeds, leaving all its section headers and dynamic tags intact.
        shim = self.root.parent/'patchelf'
        shim.write_text("""#!/bin/sh
set -eu
"$REAL_PATCHELF" "$@"
for image; do :; done
case "$image" in
  */mixed.abi3.so) "$HOST_PYTHON" -B - "$image" <<'PY'
from pathlib import Path
import struct, sys
path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
start, = struct.unpack_from('<Q', data, 32)
stride, count = struct.unpack_from('<HH', data, 54)
headers = range(start, start + stride * count, stride)
pos = next(i for i in headers if struct.unpack_from('<I', data, i)[0] == 1 and
           struct.unpack_from('<Q', data, i + 8)[0] == 0x10000)
struct.pack_into('<Q', data, pos + 16, 0x24000)  # 16 KiB OK; 64 KiB broken
path.write_bytes(data)
PY
  ;;
esac
""")
        shim.chmod(0o755)
        result = self.install(PATH=str(shim.parent)+os.pathsep+os.environ['PATH'],
                              REAL_PATCHELF=shutil.which('patchelf'), HOST_PYTHON=sys.executable)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('PT_LOAD', result.stderr)
        self.assertIn(image.name, result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertEqual((image.read_bytes(), exe.read_bytes()), original)
        self.assertFalse((self.root/'hermes-ft').exists())

    def test_refuse_incomplete_or_misdirected_payload_before_changing_it(self):
        launcher = self.root/'hermes-ft'
        launcher.write_text('untouched')
        exe = self.root/PY/'bin/python3.14'
        original = exe.read_bytes()
        for name in (ABI3, PY/'lib/libpython3.so', SHARED/'libcrypto.so.3', 'venv/bin/python', 'venv/pyvenv.cfg'):
            with self.subTest(name=name):
                path = self.root/name
                backup = path.rename(path.with_suffix('.backup'))
                if name == 'venv/bin/python':
                    path.symlink_to(exe)  # works in staging only
                elif name == 'venv/pyvenv.cfg':
                    path.write_text('home = /work/builder\n')
                try:
                    self.assertNotEqual(self.install().returncode, 0)
                    self.assertEqual(exe.read_bytes(), original)
                    self.assertEqual(launcher.read_text(), 'untouched')
                finally:
                    path.unlink(missing_ok=True)
                    backup.rename(path)

    def test_distributes_private_site_and_both_probes(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ('hermes-ft', 'probe.py', 'python_probe.py', SITE/'sitecustomize.py'):
            self.assertTrue((self.root/name).is_file(), name)

    def test_children_routed_separately(self):
        # Check at the real launcher boundary, not via a source string.
        client = LauncherTests('test_entry_does_not_export_private_search_paths')
        client.setUp()
        self.addCleanup(client.doCleanups)
        result = client.launch('--verify-children')
        self.assertEqual(result.returncode, 0, result.stderr)
        cwd, *lines = result.stdout.splitlines()
        self.assertEqual(lines[-1], cwd+'/python_probe.py')
