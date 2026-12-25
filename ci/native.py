"""Finish the Bionic build, without installing into the preparation tree."""
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

if __name__ == '__main__':
    # Invoked with the staged interpreter's -I, not its buildtools PYTHONPATH.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from recipe import P, require, sha
from verify_inputs import check_native, native_names, strict_json, wheel_files


def record(work, head, inputs, target, python, packages, headers):
    origin = strict_json((work/'origin.json').read_bytes())
    require(re.fullmatch('[a-f0-9]{40}', head) and re.fullmatch('[a-f0-9]{64}', inputs)
            and origin == {'head': head, 'inputs': inputs}, 'wrong preparation')
    require(target == 'aarch64-linux-android' and python == '3.14.6' and packages and headers,
            'wrong toolchain')
    native = work/'native'
    require(not native.is_symlink() and {p.name for p in native.iterdir()} == native_names(),
            'unexpected build outputs')
    wheels = {}
    for name in sorted(native_names()):
        path = native/name
        require(not path.is_symlink() and path.is_file() and path.stat().st_nlink == 1, 'wheel link')
        raw = path.read_bytes()
        wheel_files(name, raw)
        wheels[name] = sha(raw)
    data = {**origin, 'upstream': P['upstream'], 'psutil': P['psutil'], 'builder': P['builder'],
            'target': target, 'python': python, 'packages': packages, 'headers': headers, 'wheels': wheels}
    with (native/'build.json').open('x', encoding='utf-8') as stream:
        json.dump(data, stream, sort_keys=True)
        stream.write('\n')
    check_native(native, head, inputs)


def main(head, inputs):
    require(sys.platform == 'android' and platform.machine() == 'aarch64' and os.getuid() == 1000,
            'expected ARM64 Termux builder')
    host, = [line.removeprefix('host: ') for line in subprocess.check_output(
        ['rustc', '-vV'], text=True).splitlines() if line.startswith('host: ')]
    rows = subprocess.check_output(['dpkg-query', '-W', '-f=${Package}\t${Version}\n'], text=True)
    packages = dict(row.split('\t') for row in rows.splitlines())
    prefix = Path('/data/data/com.termux/files/usr')
    includes = {'Python.h': Path(sys.base_prefix)/'include/python3.14/Python.h',
                'heif.h': prefix/'include/libheif/heif.h'}
    headers = {name: sha(path.read_bytes()) for name, path in includes.items()}
    record(Path('/work'), head, inputs, host, platform.python_version(), packages, headers)


if __name__ == '__main__':
    main(*sys.argv[1:])
