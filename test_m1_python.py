"""Host contracts. Never execute the target interpreter or an Android ELF here."""
import json
import re
import shutil
import struct
import sys
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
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

    def test_cli_uses_gateway_module_identity_and_forwards_argv(self):
        args = ['--profile', 'default', 'gateway', 'run', '--help', 'two words', '*' if os.name == 'posix' else '--other']
        result = self.launch(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[10:], ['-I', '-B', '-m', 'hermes_cli.main', *args])
        self.assertNotEqual(self.launch(*args, home='relative').returncode, 0)


PY = Path('tools/python'+PREFIX)
FF = Path('tools/ffmpeg'+PREFIX)
UV = Path('tools/uv'+PREFIX)
SITE = Path('venv/lib/python3.14/site-packages')
SHARED = Path('runtime-libs/lib')
ABI3 = SITE/'anydoc/_anydoc.abi3.so'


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
