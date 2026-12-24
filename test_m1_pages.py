"""Exercise the public shell launchers with host fixtures, never an Android ELF."""
import os
import ctypes.util
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile
import unittest

import m1_node


HERE = Path(__file__).resolve().parent
PRELOAD = ctypes.util.find_library('c') or 'libc.so.6'


def executable(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('#!/bin/sh\nset -eu\n' + body + '\n')
    path.chmod(0o755)


def vector(*records):
    return b''.join(struct.pack('<QQ', *record) for record in records)


@unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
class PageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        home = self.base/'termux home'
        self.root = home/'candidate with spaces'
        self.profile = home/'isolated state'
        self.out = home/'receipt dir'
        self.system = self.base/'system/bin'
        self.termux = self.base/'platform/bin'
        self.system.mkdir(parents=True)
        self.termux.mkdir(parents=True)
        self.auxv = self.base/'auxv'
        self.called = self.base/'called'
        self.env = dict(HOME=str(home), PREFIX=m1_node.PREFIX, PATH=f'{self.root}/bin:/usr/bin',
                        PAGE_SIZE='4096', PAGESIZE='4096', HFT_PAGE_SIZE='4096',
                        LD_LIBRARY_PATH='/old/lib', LD_PRELOAD=PRELOAD, CALLED=str(self.called))
        self.root.mkdir(parents=True)
        m1_node.entrypoints(self.root)
        (self.root/'hermes-ft').write_bytes((HERE/'hermes-ft').read_bytes())
        (self.base/'run.sh').write_bytes((HERE/'acceptance/run.sh').read_bytes())
        # Remap only platform paths in disposable copies. Never create /system,
        # write into PREFIX, or introduce an environment override in the product.
        for path in (self.root/'hermes-ft', self.base/'run.sh', *(self.root/'bin').iterdir()):
            script = path.read_text().replace('/system/bin', './system/bin')
            script = script.replace(m1_node.PREFIX+'/bin', './platform/bin')
            script = script.replace('/proc/self/auxv', './auxv')
            script = script.replace('/data/data/com.termux/files/home', shlex.quote(str(home)))
            path.write_text(script)
        for path in (self.root/'venv/bin/python', self.root/'tools/node'/m1_node.PREFIX[1:]/'bin/node'):
            executable(path, 'printf "%s\\n" "$0" >>"$CALLED"; printf "%s\\n" "$@"')
        executable(self.root/'bin/getconf', 'echo untrusted >>"$CALLED"; echo 4096')
        executable(self.root/'bin/od', 'echo untrusted >>"$CALLED"; exit 1')
        executable(self.root/'bin/dirname', 'echo untrusted >>"$CALLED"; exec /usr/bin/dirname "$@"')

    def launches(self):
        for arg in ('--version', '--verify-runtime', '--verify-children'):
            yield self.root/'hermes-ft', arg
        for phase in ('offline', 'online'):
            yield self.base/'run.sh', phase, self.root, self.profile, self.out
        for name in ('node', 'npm', 'npx'):
            yield self.root/'bin'/name, 'two words'

    def launch(self, command):
        env = self.env.copy()
        if command[0].name != 'run.sh':
            env['HFT_HOME'] = str(self.profile)
        return subprocess.run(['/bin/sh', *command], cwd=self.base, env=env, text=True,
                              capture_output=True, timeout=5)

    def blocked(self):
        for command in self.launches():
            with self.subTest(entry=command[0].name, arg=command[1]):
                self.called.unlink(missing_ok=True)
                result = self.launch(command)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertFalse(self.called.exists(), 'used candidate or inherited PATH')
                self.assertFalse(self.profile.exists() or self.out.exists())
                self.assertEqual(result.stdout, '')
                self.assertRegex(result.stderr, r'^.*4096.*page.*\n$')
                self.assertNotIn(str(self.base), result.stderr)

    def allowed(self):
        for command in self.launches():
            with self.subTest(entry=command[0].name, arg=command[1]):
                self.called.unlink(missing_ok=True)
                result = self.launch(command)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, '')
                args = result.stdout.splitlines()
                if command[0].name == 'run.sh':
                    self.assertEqual(args, ['-I', '-S', '-B', './m1_accept.py', *map(str, command[1:])])
                if command[0].parent == self.root/'bin':
                    self.assertEqual(args[-1], 'two words')
                    exe = self.root/'tools/node'/m1_node.PREFIX[1:]/'bin/node'
                else:
                    exe = self.root/'venv/bin/python'
                self.assertEqual(self.called.read_text().splitlines(), [str(exe)])

    def test_16k_blocks_every_entry_even_with_other_4k_answers(self):
        executable(self.system/'getconf', 'echo 16384')
        executable(self.termux/'getconf', 'echo 4096')
        self.blocked()

    def test_bad_getconf_never_falls_through(self):
        self.auxv.write_bytes(vector((6, 4096), (0, 0)))
        (self.termux/'od').symlink_to('/usr/bin/od')
        executable(self.termux/'getconf', 'echo 4096')
        for body in ('echo 4096; echo', 'echo 4096; exit 1', 'echo 4096; echo 16384',
                     'echo 04096', 'echo 4096B', 'echo unknown', ':'):
            with self.subTest(probe=body):
                executable(self.system/'getconf', 'echo "$HOME" >&2\n' + body)
                self.blocked()
        (self.system/'getconf').unlink()
        executable(self.termux/'getconf', 'echo 16384')
        self.blocked()

    def test_explicit_4k_from_system_or_fixed_termux(self):
        for directory in (self.system, self.termux):
            with self.subTest(tool=directory.parent.name):
                tool = directory/'getconf'
                executable(tool, '''[ "$#" = 1 ] && [ "$1" = PAGE_SIZE ] || exit 2
[ -z "${LD_LIBRARY_PATH+set}${LD_PRELOAD+set}" ] || exit 3
case $PATH in *candidate*) exit 4 ;; esac
echo 4096''')
                self.env['PAGE_SIZE'] = self.env['HFT_PAGE_SIZE'] = '16384'
                self.allowed()
                tool.unlink()

    def test_no_getconf_reads_kernel_records_with_platform_od(self):
        self.auxv.write_bytes(vector((3, 6), (4, 4096), (6, 4096), (25, 16384), (0, 0)))
        for directory in (self.termux, self.system):
            with self.subTest(tool=directory.parent.name):
                tool = directory/'od'
                tool.symlink_to('/usr/bin/od')
                self.allowed()
                tool.unlink()

    def test_no_platform_probe_ignores_forged_prefix_path_and_env(self):
        private = self.root/'tools/node'/m1_node.PREFIX[1:]
        executable(private/'bin/getconf', 'echo untrusted >>"$CALLED"; echo 4096')
        self.env.update(PREFIX=str(private), PATH=f'{private}/bin:{self.env["PATH"]}')
        self.auxv.write_bytes(vector((6, 4096), (0, 0)))
        self.blocked()

    def test_unreadable_invalid_or_unsupported_auxv(self):
        (self.termux/'od').symlink_to('/usr/bin/od')
        self.blocked()  # Missing auxv, not a 4 KiB default.
        ok, end = (6, 4096), (0, 0)
        for label, data in {
            '16k': vector((6, 16384), end),
            'upper bits': vector((6, 2**32 + 4096), end),
            'misaligned tag': vector((3, 6), (4096, 7), end),
            'no tag': vector((3, 4096), end),
            'duplicate': vector(ok, ok, end),
            'conflict': vector(ok, (6, 16384), end),
            'no terminator': vector(ok),
            'partial record': vector(ok, end)[:-1],
            'after end': vector(ok, end, (6, 16384)),
        }.items():
            with self.subTest(vector=label):
                self.auxv.write_bytes(data)
                self.blocked()
        (self.termux/'od').unlink()
        self.auxv.write_bytes(vector(ok, end))
        executable(self.termux/'od', '/usr/bin/od "$@"; exit 1')
        self.blocked()
