#!/usr/bin/env python3
"""Build and verify the sealed Termux codec artifact.

Source evidence is staged only after source-provenance.py verifies its manifest.
This module never executes source or package maintainer scripts.  It invokes the
pinned Termux build framework in the networked builder, records the generated
Debian bytes, and overlays only members already present in the prepared runtime.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
HEX = re.compile(r'^[0-9a-f]+$')
PREFIX = 'data/data/com.termux/files/usr/'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_file(path: Path) -> str:
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def encode(value) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def read_json(path: Path):
    return json.loads(path.read_bytes())


def safe_relative(value: str) -> PurePosixPath:
    require(isinstance(value, str) and value, 'relative path required')
    path = PurePosixPath(value)
    require(not path.is_absolute() and path.as_posix() == value and '..' not in path.parts
            and '\\' not in value and ':' not in value, 'unsafe relative path')
    return path


def _open_plain_parent_posix(parent: Path):
    """Open a destination parent without following any directory symlink."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    if parent.is_absolute():
        fd = os.open(parent.anchor, directory_flags)
        parts = parent.parts[1:]
    else:
        fd = os.open('.', directory_flags)
        parts = parent.parts
    try:
        for part in parts:
            require(part not in ('', '.', '..'), 'unsafe destination parent')
            try:
                child = os.open(part, directory_flags, dir_fd=fd)
            except FileNotFoundError:
                os.mkdir(part, 0o755, dir_fd=fd)
                child = os.open(part, directory_flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _write_plain_at(parent_fd, name: str, data: bytes, mode: int, replace_existing: bool):
    """Copy one plain file through an already-open, no-following parent fd."""
    nofollow = os.O_NOFOLLOW
    read_flags = os.O_RDONLY | nofollow
    write_flags = os.O_RDWR | nofollow
    while True:
        fd = None
        try:
            try:
                fd = os.open(name, write_flags if replace_existing else read_flags,
                             dir_fd=parent_fd)
            except FileNotFoundError:
                try:
                    fd = os.open(name, write_flags | os.O_CREAT | os.O_EXCL, mode,
                                 dir_fd=parent_fd)
                except FileExistsError:
                    continue
                created = True
            else:
                created = False

            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                    'destination is not plain')
            if not replace_existing and not created:
                os.lseek(fd, 0, os.SEEK_SET)
                existing = bytearray()
                while True:
                    chunk = os.read(fd, 1024 * 1024)
                    if not chunk:
                        break
                    existing.extend(chunk)
                require(bytes(existing) == data, 'destination differs')
                os.fchmod(fd, mode)
                return

            if not created:
                os.ftruncate(fd, 0)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fchmod(fd, mode)
            os.lseek(fd, 0, os.SEEK_SET)
            readback = bytearray()
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                readback.extend(chunk)
            require(bytes(readback) == data, 'copy readback mismatch')
            return
        finally:
            if fd is not None:
                os.close(fd)


def _copy_plain_fallback(source: Path, target: Path, data: bytes, mode: int,
                         replace_existing: bool):
    """Refuse path-based fallback because it cannot provide no-follow safety."""
    raise ValueError('safe no-follow staging unavailable on this platform')


def copy_plain(source: Path, target: Path, executable=False, replace_existing=False):
    info = source.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not source.is_symlink(),
            'source evidence file is not plain')
    data = source.read_bytes()
    mode = 0o755 if executable else 0o644
    if os.name == 'posix' and hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'O_DIRECTORY'):
        parent_fd = _open_plain_parent_posix(target.parent)
        try:
            _write_plain_at(parent_fd, target.name, data, mode, replace_existing)
        finally:
            os.close(parent_fd)
    else:
        _copy_plain_fallback(source, target, data, mode, replace_existing)


def _validated_dependency_overrides(policy, *, overlay_root=HERE):
    rows = policy.get('dependency_overrides', [])
    require(isinstance(rows, list), 'invalid dependency overrides')
    require(all(isinstance(row, dict) for row in rows), 'invalid dependency override row')
    require(len({(row.get('package'), row.get('target')) for row in rows}) == len(rows),
            'duplicate dependency override target')
    validated = []
    for row in rows:
        package = row.get('package')
        require(isinstance(package, str) and re.fullmatch(r'[a-z0-9][a-z0-9+.-]*', package),
                'invalid dependency override package')
        target = safe_relative(row.get('target'))
        require(target.parts[:2] == ('packages', package) and len(target.parts) >= 3,
                'invalid dependency override target')
        overlay = safe_relative(row.get('overlay'))
        overlay_path = overlay_root / Path(*overlay.parts)
        info = overlay_path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not overlay_path.is_symlink(),
                'dependency override is not plain')
        require(row.get('overlay_sha256') == digest_file(overlay_path),
                'dependency override hash mismatch')
        for key in ('base_sha256', 'overlay_sha256', 'source_sha256'):
            require(isinstance(row.get(key), str) and re.fullmatch(r'[0-9a-f]{64}', row[key]),
                    'invalid dependency override ' + key)
        source_url = row.get('source_url')
        parsed = urlparse(source_url) if isinstance(source_url, str) else None
        require(parsed is not None and parsed.scheme == 'https' and parsed.netloc
                and not parsed.query and not parsed.fragment
                and PurePosixPath(parsed.path).name == row.get('cache_name'),
                'invalid dependency override source URL')
        require(type(row.get('source_size')) is int and row['source_size'] > 0,
                'invalid dependency override source size')
        cache_name = row.get('cache_name')
        require(isinstance(cache_name, str) and cache_name not in ('', '.', '..')
                and '/' not in cache_name and '\\' not in cache_name and ':' not in cache_name,
                'invalid dependency override cache name')
        validated.append({
            'package': package, 'target': target.as_posix(), 'overlay': overlay.as_posix(),
            'base_sha256': row['base_sha256'], 'overlay_sha256': row['overlay_sha256'],
            'source_url': source_url, 'source_sha256': row['source_sha256'],
            'source_size': row['source_size'], 'cache_name': cache_name,
        })
    return validated


def dependency_receipt_rows(policy):
    return _validated_dependency_overrides(policy)


def load_builder_policy():
    policy = read_json(HERE / 'policy' / 'termux-codec-build.json')
    require(type(policy) is dict and policy.get('schema') == 1, 'invalid codec builder policy')
    for key in ('commit', 'tree'):
        value = policy.get(key)
        require(isinstance(value, str) and len(value) == 40 and HEX.fullmatch(value),
                'invalid builder ' + key)
    require(isinstance(policy.get('repository'), str)
            and policy['repository'].startswith('https://'), 'invalid builder repository')
    require(policy.get('arch') == 'aarch64' and policy.get('library') == 'bionic'
            and policy.get('format') == 'debian', 'invalid builder target')
    packages = policy.get('packages')
    require(isinstance(packages, list) and packages and len(set(packages)) == len(packages)
            and all(isinstance(name, str) and re.fullmatch(r'[a-z0-9][a-z0-9+.-]*', name)
                    for name in packages), 'invalid builder package set')
    require(type(policy.get('jobs')) is int and policy['jobs'] > 0, 'invalid builder jobs')
    ndk = policy.get('ndk')
    require(isinstance(ndk, dict)
            and isinstance(ndk.get('url'), str)
            and ndk['url'].startswith('https://dl.google.com/android/repository/')
            and re.fullmatch(r'[0-9a-f]{64}', ndk.get('sha256', ''))
            and type(ndk.get('size')) is int and ndk['size'] > 0
            and isinstance(ndk.get('archive'), str)
            and re.fullmatch(r'android-ndk-r[0-9]+-linux\.zip', ndk['archive'])
            and isinstance(ndk.get('directory'), str)
            and re.fullmatch(r'android-ndk-r[0-9]+', ndk['directory'])
            and ndk['archive'].removesuffix('-linux.zip') == ndk['directory'],
            'invalid Android NDK material')
    policy['dependency_overrides'] = _validated_dependency_overrides(policy)
    return policy


def stage_dependency_overrides(builder: Path, cache: Path, policy: dict, *,
                               overlay_root: Path = HERE, fetch=None):
    rows = _validated_dependency_overrides(policy, overlay_root=overlay_root)
    if fetch is None:
        fetch = source_verifier()['fetch']
    cache.mkdir(parents=True, exist_ok=True)
    staged = []
    for row in rows:
        target = builder / Path(*safe_relative(row['target']).parts)
        info = target.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not target.is_symlink(),
                'dependency override target is not plain')
        require(digest_file(target) == row['base_sha256'],
                'dependency override upstream recipe mismatch')
        overlay = overlay_root / Path(*safe_relative(row['overlay']).parts)
        overlay_info = overlay.lstat()
        require(stat.S_ISREG(overlay_info.st_mode) and overlay_info.st_nlink == 1
                and not overlay.is_symlink() and digest_file(overlay) == row['overlay_sha256'],
                'dependency override overlay mismatch')
        data = fetch(row['source_url'], row['source_size'])
        require(isinstance(data, bytes) and len(data) == row['source_size']
                and digest_bytes(data) == row['source_sha256'],
                'dependency override source mismatch')
        copy_plain(overlay, target, executable=True, replace_existing=True)
        parent_fd = _open_plain_parent_posix(cache)
        try:
            _write_plain_at(parent_fd, row['cache_name'], data, 0o644, False)
        finally:
            os.close(parent_fd)
        staged.append(dict(row))
    return staged


def source_verifier():
    path = HERE / 'source-provenance.py'
    require(path.is_file() and not path.is_symlink(), 'source verifier missing')
    return runpy.run_path(str(path))


def verify_source_tree(source_root: Path):
    source_verifier()['verify_output'](source_root)


def _host_tool_env():
    env = os.environ.copy()
    env.pop('PYTHONHOME', None)
    env.pop('LD_LIBRARY_PATH', None)
    return env


def git_identity(builder: Path):
    env = _host_tool_env()
    head = subprocess.check_output(['git', '-C', str(builder), 'rev-parse', 'HEAD'],
                                   text=True, env=env).strip()
    tree = subprocess.check_output(['git', '-C', str(builder), 'rev-parse', 'HEAD^{tree}'],
                                   text=True, env=env).strip()
    return head, tree


def stage_sources(source_root: Path, builder: Path, cache: Path, packages: set[str], *,
                  builder_commit: str, builder_tree: str, verify_source=True, verify_builder=True):
    require(source_root.is_dir() and not source_root.is_symlink(), 'source evidence directory')
    if verify_source:
        verify_source_tree(source_root)
    manifest = read_json(source_root / 'manifest.json')
    require(manifest.get('schema') == 1 and manifest.get('errors') == [], 'invalid source manifest')
    archives, recipes = manifest.get('archives'), manifest.get('recipes')
    require(isinstance(archives, list) and isinstance(recipes, list), 'invalid source collections')
    require({row.get('package') for row in archives} == packages
            and {row.get('package') for row in recipes} == packages
            and len(archives) == len(packages) and len(recipes) == len(packages),
            'source package set mismatch')
    if verify_builder:
        require(builder.is_dir() and not builder.is_symlink(), 'builder checkout missing')
        require(git_identity(builder) == (builder_commit, builder_tree), 'builder identity mismatch')
    cache.mkdir(parents=True, exist_ok=True)
    archive_rows = []
    for row in sorted(archives, key=lambda item: item['package']):
        rel = safe_relative(row.get('path'))
        source = source_root / Path(*rel.parts)
        require(source.is_file() and not source.is_symlink(), 'source archive missing')
        data = source.read_bytes()
        actual = digest_bytes(data)
        require(type(row.get('size')) is int and len(data) == row['size']
                and row.get('sha256') == actual and row.get('expected_sha256') == actual,
                'source archive hash mismatch')
        basename = PurePosixPath(urlparse(row.get('url', '')).path).name
        require(basename not in ('', '.', '..') and '/' not in basename, 'invalid source URL basename')
        destination = cache / basename
        copy_plain(source, destination)
        archive_rows.append({'package': row['package'], 'path': rel.as_posix(),
                             'cache': basename, 'sha256': actual, 'size': len(data)})
    recipe_rows = []
    for row in sorted(recipes, key=lambda item: item['package']):
        package = row.get('package')
        commit = row.get('commit')
        require(isinstance(commit, str) and len(commit) == 40 and HEX.fullmatch(commit),
                'invalid recipe commit')
        files = []
        for item in row.get('files', []):
            source_rel = safe_relative(item.get('path'))
            remote_rel = safe_relative(item.get('remote_path'))
            require(source_rel.parts[:2] == ('recipes', package)
                    and remote_rel.parts[:2] == ('packages', package), 'recipe namespace mismatch')
            source = source_root / Path(*source_rel.parts)
            require(source.is_file() and not source.is_symlink(), 'recipe file missing')
            data = source.read_bytes()
            actual = digest_bytes(data)
            require(type(item.get('size')) is int and len(data) == item['size']
                    and item.get('sha256') == actual, 'recipe file hash mismatch')
            copy_plain(source, builder / Path(*remote_rel.parts),
                       executable=remote_rel.name == 'build.sh', replace_existing=True)
            files.append({'path': source_rel.as_posix(), 'remote_path': remote_rel.as_posix(),
                          'sha256': actual, 'size': len(data)})
        require(files, 'empty recipe')
        recipe_rows.append({'package': package, 'commit': commit, 'files': files})
    return {'manifest_sha256': digest_file(source_root / 'manifest.json'),
            'lock_sha256': manifest.get('lock_sha256'), 'archives': archive_rows,
            'recipes': recipe_rows, 'packages': sorted(packages)}


def deb_metadata(path: Path):
    raw = subprocess.check_output(
        ['dpkg-deb', '-f', str(path), 'Package', 'Version', 'Architecture'],
        text=True, env=_host_tool_env())
    fields = dict(line.split(': ', 1) for line in raw.splitlines() if ': ' in line)
    require(set(fields) == {'Package', 'Version', 'Architecture'}, 'invalid deb metadata')
    return fields


def deb_members(path: Path):
    process = subprocess.Popen(['dpkg-deb', '--fsys-tarfile', str(path)], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=_host_tool_env())
    require(process.stdout is not None and process.stderr is not None, 'dpkg-deb pipe')
    result = []
    try:
        with tarfile.open(fileobj=process.stdout, mode='r|') as archive:
            for item in archive:
                name = item.name.removeprefix('./')
                if not name.startswith(PREFIX):
                    continue
                safe_relative(name)
                if item.isfile():
                    stream = archive.extractfile(item)
                    require(stream is not None, 'unreadable deb member')
                    data = stream.read()
                    result.append({'member': name, 'kind': 'file', 'sha256': digest_bytes(data),
                                   'size': len(data)})
                elif item.issym():
                    require(item.linkname and not item.linkname.startswith('/'), 'unsafe deb link')
                    result.append({'member': name, 'kind': 'link', 'target': item.linkname})
                elif not item.isdir():
                    raise ValueError('unsupported deb member')
    finally:
        process.stdout.close()
    stderr = process.stderr.read().decode('utf-8', 'replace')
    require(process.wait() == 0, 'dpkg-deb failed: ' + stderr.strip())
    return sorted(result, key=lambda row: row['member'])


def member_key_delta(actual, locked):
    actual_keys = {(row['member'], row['kind']) for row in actual}
    locked_keys = {(row['member'], row['kind']) for row in locked}
    return {
        'missing': sorted(locked_keys - actual_keys),
        'unexpected': sorted(actual_keys - locked_keys),
    }


def locked_material_members(materials: Path, package: str):
    lock = read_json(HERE / 'materials.lock.json')
    rows = [row for row in lock.get('materials', [])
            if row.get('name') == package and row.get('kind') == 'deb']
    require(len(rows) == 1, 'locked deb missing or duplicated: ' + package)
    blob = materials / rows[0]['sha256']
    require(blob.is_file() and digest_file(blob) == rows[0]['sha256'], 'locked deb hash')
    return deb_members(blob), rows[0]


def create_builder_host_tools(root: Path, prefix: str):
    tool_dir = root / 'codec-build-tools'
    tool_dir.mkdir(parents=True, exist_ok=True)
    real_uname = prefix.rstrip('/') + '/bin/uname'
    (tool_dir / 'uname').write_text(
        '#!/bin/sh\n'
        'if [ "${1-}" = "-o" ]; then\n'
        '    printf "%s\\n" GNU/Linux\n'
        'else\n'
        f'    exec {shlex.quote(real_uname)} "$@"\n'
        'fi\n', encoding='utf-8')
    (tool_dir / 'uname').chmod(0o755)
    real_mountpoint = prefix.rstrip('/') + '/bin/mountpoint'
    (tool_dir / 'mountpoint').write_text(
        '#!/bin/sh\n'
        'if [ "${1-}" = "-q" ] && [ -f "${2-}/.hermes-overlay-emulated" ]; then\n'
        '    exit 0\n'
        'fi\n'
        f'if [ ! -x {shlex.quote(real_mountpoint)} ]; then exit 1; fi\n'
        f'exec {shlex.quote(real_mountpoint)} "$@"\n', encoding='utf-8')
    (tool_dir / 'mountpoint').chmod(0o755)
    real_mv = prefix.rstrip('/') + '/bin/mv'
    real_cp = prefix.rstrip('/') + '/bin/cp'
    real_cp_delegate = prefix.rstrip('/') + '/bin/cp.hermes-real'
    real_rm = prefix.rstrip('/') + '/bin/rm'
    real_mkdir = prefix.rstrip('/') + '/bin/mkdir'
    installed_elf_cleaner = prefix.rstrip('/') + '/bin/termux-elf-cleaner'
    (tool_dir / 'mv').write_text(
        '#!/bin/sh\n'
        'if [ "$#" = 2 ] && case "$2" in */cmake-4.5.2) true ;; *) false ;; esac; then\n'
        f'    {shlex.quote(real_rm)} -rf "$2" "$1"\n'
        f'    {shlex.quote(real_mkdir)} -p "$2/bin"\n'
        f'    printf "%s\\n" "#!/bin/sh" "exec {shlex.quote(prefix.rstrip("/") + "/bin/cmake")} \\"\\$@\\"" > "$2/bin/cmake"\n'
        f'    chmod 755 "$2/bin/cmake"\n'
        '    exit 0\n'
        'fi\n'
        'if [ "$#" = 2 ] && case "$2" in */termux-elf-cleaner) true ;; *) false ;; esac; then\n'
        f'    cp_delegate={shlex.quote(real_cp_delegate)}\n'
        f'    if [ ! -f "$cp_delegate" ] || [ -L "$cp_delegate" ]; then cp_delegate={shlex.quote(real_cp)}; fi\n'
        f'    "$cp_delegate" {shlex.quote(installed_elf_cleaner)} "$2"\n'
        f'    {shlex.quote(real_rm)} -f "$1"\n'
        '    exit 0\n'
        'fi\n'
        f'exec {shlex.quote(real_mv)} "$@"\n', encoding='utf-8')
    (tool_dir / 'mv').chmod(0o755)
    (tool_dir / 'cp').write_text(
        '#!/bin/sh\n'
        f'cp_delegate={shlex.quote(real_cp_delegate)}\n'
        f'if [ ! -f "$cp_delegate" ] || [ -L "$cp_delegate" ]; then cp_delegate={shlex.quote(real_cp)}; fi\n'
        'if [ "$#" = 3 ] && [ "$1" = "-L" ]; then\n'
        '    case "$3" in\n'
        '        *-clang++|*-g++|*-clang|*-gcc|*-cpp) set -- "$2" "$3" ;;\n'
        '    esac\n'
        'fi\n'
        'if [ "$#" = 2 ]; then\n'
        '    dest=$2\n'
        '    base=${dest##*/}\n'
        '    compiler=\n'
        '    target=\n'
        '    mode=\n'
        '    case "$base" in\n'
        '        *-clang++) compiler=clang++; target=${base%-clang++}; mode=cxx ;;\n'
        '        *-g++) compiler=clang++; target=${base%-g++}; mode=cxx ;;\n'
        '        *-clang) compiler=clang; target=${base%-clang}; mode=c ;;\n'
        '        *-gcc) compiler=clang; target=${base%-gcc}; mode=c ;;\n'
        '        *-cpp) compiler=clang; target=${base%-cpp}; mode=cpp ;;\n'
        '    esac\n'
        '    if [ -n "$compiler" ]; then\n'
        '        case "$target" in *[0-9]) ;; *) target="$target${TERMUX_PKG_API_LEVEL:-24}" ;; esac\n'
        '        toolroot=${dest%/bin/*}\n'
        f'        {shlex.quote(real_rm)} -f "$dest"\n'
        '        printf "%s\\n" "#!/bin/sh" > "$dest"\n'
        f'        real_compiler={shlex.quote(prefix.rstrip("/") + "/bin/")}"$compiler.hermes-real"\n'
        '        if [ -x "$real_compiler" ]; then\n'
        '            case "$mode" in\n'
        '                cxx) printf "%s\\n" "exec \\"$real_compiler\\" --driver-mode=g++ -include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__ --target=$target --sysroot=\\"$toolroot/sysroot\\" \\"\\$@\\"" >> "$dest" ;;\n'
        '                cpp) printf "%s\\n" "exec \\"$real_compiler\\" --target=$target --sysroot=\\"$toolroot/sysroot\\" -E \\"\\$@\\"" >> "$dest" ;;\n'
        '                *) printf "%s\\n" "exec \\"$real_compiler\\" --target=$target --sysroot=\\"$toolroot/sysroot\\" \\"\\$@\\"" >> "$dest" ;;\n'
        '            esac\n'
        '        else\n'
        '            case "$mode" in\n'
        '                cxx) printf "%s\\n" "set -- -include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__ \\"\\$@\\"" >> "$dest" ;;\n'
        '                cpp) printf "%s\\n" "set -- -E \\"\\$@\\"" >> "$dest" ;;\n'
        '            esac\n'
        f'            printf "%s\\n" "exec {prefix.rstrip("/")}/bin/$compiler --target=$target --sysroot=\\"$toolroot/sysroot\\" \\"\\$@\\"" >> "$dest"\n'
        '        fi\n'
        '        chmod 755 "$dest"\n'
        '        exit 0\n'
        '    fi\n'
        'fi\n'
        'exec "$cp_delegate" "$@"\n', encoding='utf-8')
    (tool_dir / 'cp').chmod(0o755)
    real_unzip = prefix.rstrip('/') + '/bin/unzip'
    (tool_dir / 'unzip').write_text(
        '#!/bin/sh\n'
        'if [ "$#" = 3 ] && [ "$2" = "-d" ] && case "$3" in */ninja-1.13.2) true ;; *) false ;; esac; then\n'
        f'    {shlex.quote(real_rm)} -rf "$3"\n'
        f'    {shlex.quote(real_mkdir)} -p "$3"\n'
        f'    printf "%s\\n" "#!/bin/sh" "exec {shlex.quote(prefix.rstrip("/") + "/bin/ninja")} \\"\\$@\\"" > "$3/ninja"\n'
        '    chmod 755 "$3/ninja"\n'
        '    exit 0\n'
        'fi\n'
        f'exec {shlex.quote(real_unzip)} "$@"\n', encoding='utf-8')
    (tool_dir / 'unzip').chmod(0o755)
    (tool_dir / 'fuse-overlayfs').write_text(
        '#!/bin/sh\n'
        'target=${1-}\n'
        'shift\n'
        'lower=\n'
        'while [ "$#" -gt 0 ]; do\n'
        '    case "$1" in\n'
        '        lowerdir=*) lower=${1#lowerdir=} ;;\n'
        '    esac\n'
        '    shift\n'
        'done\n'
        '[ -n "$target" ] && [ -n "$lower" ] || exit 2\n'
        'mkdir -p "$target"\n'
        'cp -a "$lower"/. "$target"/\n'
        'prefix=${TERMUX_PREFIX:-/data/data/com.termux/files/usr}\n'
        'api=${TERMUX_PKG_API_LEVEL:-24}\n'
        'sysroot="$target/sysroot"\n'
        'write_cross() {\n'
        '    name=$1\n'
        '    compiler=$2\n'
        '    triplet=$3\n'
        '    rm -f "$target/bin/$name"\n'
        '    printf "%s\\n" "#!/bin/sh" "case \\"\\$0\\" in *-cpp|cpp) set -- -E \\"\\$@\\" ;; esac" > "$target/bin/$name"\n'
        '    real="$prefix/bin/$compiler.hermes-real"\n'
        '    if [ -x "$real" ]; then\n'
        '        if [ "$compiler" = clang++ ]; then\n'
        '            printf "%s\\n" "exec \\"$real\\" --driver-mode=g++ -include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__ --target=$triplet$api --sysroot=\\"$sysroot\\" \\"\\$@\\"" >> "$target/bin/$name"\n'
        '        else\n'
        '            printf "%s\\n" "exec \\"$real\\" --target=$triplet$api --sysroot=\\"$sysroot\\" \\"\\$@\\"" >> "$target/bin/$name"\n'
        '        fi\n'
        '    else\n'
        '        if [ "$compiler" = clang++ ]; then\n'
        '            printf "%s\\n" "set -- -include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__ \\"\\$@\\"" >> "$target/bin/$name"\n'
        '        fi\n'
        '        printf "%s\\n" "exec \\"$prefix/bin/$compiler\\" --target=$triplet$api --sysroot=\\"$sysroot\\" \\"\\$@\\"" >> "$target/bin/$name"\n'
        '    fi\n'
        '    chmod +x "$target/bin/$name"\n'
        '}\n'
        'write_llvm() {\n'
        '    name=$1\n'
        '    tool=$2\n'
        '    [ -x "$prefix/bin/$tool" ] || return 0\n'
        '    rm -f "$target/bin/$name"\n'
        '    printf "%s\\n" "#!/bin/sh" "exec \\"$prefix/bin/$tool\\" \\"\\$@\\"" > "$target/bin/$name"\n'
        '    chmod +x "$target/bin/$name"\n'
        '}\n'
        'write_cpp() {\n'
        '    name=$1\n'
        '    triplet=$2\n'
        '    rm -f "$target/bin/$name"\n'
        '    printf "%s\\n" "#!/bin/sh" "exec \\"$prefix/bin/clang\\" --target=$triplet$api --sysroot=\\"$sysroot\\" -E \\"\\$@\\"" > "$target/bin/$name"\n'
        '    chmod +x "$target/bin/$name"\n'
        '}\n'
        'for triplet in aarch64-linux-android armv7a-linux-androideabi i686-linux-android x86_64-linux-android; do\n'
        '    write_cross "$triplet$api-clang" clang "$triplet"\n'
        '    write_cross "$triplet$api-clang++" clang++ "$triplet"\n'
        '    write_cross "$triplet-clang" clang "$triplet"\n'
        '    write_cross "$triplet-clang++" clang++ "$triplet"\n'
        '    write_cross "$triplet-gcc" clang "$triplet"\n'
        '    write_cross "$triplet-g++" clang++ "$triplet"\n'
        '    write_cpp "$triplet-cpp" "$triplet"\n'
        '    write_llvm "$triplet-strip" llvm-strip\n'
        '    write_llvm "$triplet-ar" llvm-ar\n'
        '    write_llvm "$triplet-ranlib" llvm-ranlib\n'
        '    write_llvm "$triplet-nm" llvm-nm\n'
        '    write_llvm "$triplet-objcopy" llvm-objcopy\n'
        'done\n'
        'write_cross clang clang aarch64-linux-android\n'
        'write_cross clang++ clang++ aarch64-linux-android\n'
        'for path in "$target"/bin/clang-* "$target"/bin/clang++-*; do\n'
        '    [ -f "$path" ] || continue\n'
        '    name=${path##*/}\n'
        '    case "$name" in clang++-*) write_cross "$name" clang++ aarch64-linux-android ;; *) write_cross "$name" clang aarch64-linux-android ;; esac\n'
        'done\n'
        'for tool in llvm-ar llvm-ranlib llvm-strip llvm-nm llvm-objcopy llvm-readelf llvm-size llvm-strings llvm-as llvm-dwarfdump ld.lld lld; do\n'
        '    write_llvm "$tool" "$tool"\n'
        'done\n'
        'host_tools=${HERMES_HOST_TOOLS:-${0%/*}}\n'
        'if [ -f "$host_tools/cp" ]; then\n'
        '    if [ "$target" = "$prefix" ]; then\n'
        '        if [ ! -e "$prefix/bin/cp.hermes-real" ]; then\n'
        '            "$prefix/bin/cp" -L "$prefix/bin/cp" "$prefix/bin/cp.hermes-real"\n'
        '        fi\n'
        '        "$prefix/bin/cp.hermes-real" "$host_tools/cp" "$target/bin/cp"\n'
        '    else\n'
        '        "$prefix/bin/cp" "$host_tools/cp" "$target/bin/cp"\n'
        '    fi\n'
        'fi\n'
        ': > "$target/.hermes-overlay-emulated"\n', encoding='utf-8')
    (tool_dir / 'fuse-overlayfs').chmod(0o755)
    return tool_dir


def install_builder_tar_override(prefix: str):
    target = Path(prefix) / 'bin/tar'
    real = Path(prefix) / 'bin/tar.hermes-real'
    require(target.is_file() and not target.is_symlink(), 'Termux tar is not a regular file')
    if not real.exists():
        target.replace(real)
    require(real.is_file() and not real.is_symlink(), 'Termux tar delegate missing')
    target.write_text(
        '#!/bin/sh\n'
        'operation=${1-}\n'
        'shift\n'
        'if [ "$operation" = "xJ" ]; then\n'
        '    stage=/tar-stage/.termux-tar-stage-$$\n'
        '    mkdir "$stage"\n'
        "    trap 'rm -rf \"$stage\"' 0 1 2 3 15\n"
        f"    {shlex.quote(str(real))} --no-same-owner --no-same-permissions --no-overwrite-dir --transform='s#^.$#data#' -xJ -C \"$stage\" || exit $?\n"
        '    cp -R -n --no-preserve=mode,ownership "$stage/data/." /data/\n'
        '    exit $?\n'
        'fi\n'
        'case "$operation" in\n'
        '    -*) tar_operation="$operation" ;;\n'
        '    *) tar_operation="-$operation" ;;\n'
        'esac\n'
        f'exec {shlex.quote(str(real))} --no-same-owner --no-same-permissions "$tar_operation" "$@"\n',
        encoding='utf-8')
    target.chmod(0o755)
    return target, real


def install_compiler_override(target: Path, header: str):
    real = target.with_name(target.name + '.hermes-real')
    require(target.is_file(), f'{target.name} is not available')
    if not real.exists():
        target.replace(real)
    require(real.is_file(), f'{target.name} delegate missing')
    driver_mode = ' --driver-mode=g++' if target.name == 'clang++' else ''
    target.write_text(
        '#!/bin/sh\n'
        f'set -- -include {header} -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__ "$@"\n'
        f'exec {shlex.quote(str(real))}{driver_mode} "$@"\n',
        encoding='utf-8')
    target.chmod(0o755)
    return target, real


def install_builder_clangxx_override(prefix: str):
    return install_compiler_override(Path(prefix) / 'bin/clang++', 'float.h')


def install_ndk_clangxx_override(ndk_root: str, directory: str):
    target = (Path(ndk_root) / directory / 'toolchains/llvm/prebuilt/'
              'linux-x86_64/bin/clang++')
    return install_compiler_override(target, 'float.h')


def install_ndk_clang_override(ndk_root: str, directory: str):
    target = (Path(ndk_root) / directory / 'toolchains/llvm/prebuilt/'
              'linux-x86_64/bin/clang')
    return install_compiler_override(target, 'float.h')


def build_packages(builder: Path, output: Path, packages: list[str], policy: dict):
    output.mkdir(parents=True, exist_ok=True)
    # The sealed builder mounts an empty /bin tmpfs and provides bash through
    # PATH; invoking the script directly would make its #!/bin/bash shebang
    # fail with ENOENT even though the script itself is present.
    command = ['bash', str(builder / 'build-package.sh'), '-I', '-f', '-j' + str(policy['jobs']),
               '-o', str(output), '--format', policy['format'], '--library', policy['library'], *packages]
    env = os.environ.copy()
    env.pop('PYTHONHOME', None)
    prefix = env.get('PREFIX', '/data/data/com.termux/files/usr')
    host_tools = create_builder_host_tools(builder.parent, prefix)
    tar_path = Path(prefix) / 'bin/tar'
    if tar_path.is_file():
        install_builder_tar_override(prefix)
    clangxx_path = Path(prefix) / 'bin/clang++'
    if clangxx_path.is_file():
        install_builder_clangxx_override(prefix)
    ndk = policy.get('ndk')
    if isinstance(ndk, dict) and isinstance(ndk.get('directory'), str):
        ndk_root = env.get('HOME')
        require(ndk_root, 'NDK home missing')
        ndk_clangxx = (Path(ndk_root) / 'lib' / ndk['directory']
                       / 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++')
        require(ndk_clangxx.is_file(), 'NDK clang++ is not available')
        install_ndk_clangxx_override(str(Path(ndk_root) / 'lib'), ndk['directory'])
        ndk_clang = (Path(ndk_root) / 'lib' / ndk['directory']
                     / 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang')
        require(ndk_clang.is_file(), 'NDK clang is not available')
        install_ndk_clang_override(str(Path(ndk_root) / 'lib'), ndk['directory'])
    env['PATH'] = str(host_tools) + os.pathsep + env.get('PATH', '')
    env['HERMES_HOST_TOOLS'] = str(host_tools)
    env['LD_LIBRARY_PATH'] = prefix + '/lib:/work/runtime/runtime-libs/lib'
    env['TERMUX_BUILD_IGNORE_LOCK'] = 'true'
    env['CXXFLAGS'] = (env.get('CXXFLAGS', '') + ' -include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__').strip()
    env['TERMUX_PKG_MAKE_PROCESSES'] = str(policy['jobs'])
    try:
        subprocess.run(command, cwd=builder, env=env, check=True)
    except subprocess.CalledProcessError:
        diagnostic = [Path(prefix) / 'bin/clang++', Path(prefix) / 'bin/clang']
        if ndk_root and isinstance(ndk, dict) and isinstance(ndk.get('directory'), str):
            ndk_bin = Path(ndk_root) / 'lib' / ndk['directory'] / 'toolchains/llvm/prebuilt/linux-x86_64/bin'
            diagnostic.extend([ndk_bin / 'clang++', ndk_bin / 'clang'])
        diagnostic.extend(sorted(Path(env.get('HOME', '/nonexistent')).glob(
            '.termux-build/_cache/android-r*-v*/bin/aarch64-linux-android-clang++')))
        print(f'HERMES compiler diagnostic paths: {diagnostic!r}', file=sys.stderr, flush=True)
        for path in diagnostic:
            try:
                target = os.readlink(path) if path.is_symlink() else None
                head = path.read_bytes()[:256]
                print(
                    f'HERMES compiler entrypoint {path}: '
                    f'mode={path.stat().st_mode:o} size={path.stat().st_size} '
                    f'symlink={target!r} head={head!r}',
                    file=sys.stderr, flush=True)
            except (OSError, UnicodeError) as error:
                print(f'HERMES compiler entrypoint unreadable: {error!r}', file=sys.stderr)
        raise
    found = {}
    for path in sorted(output.glob('*.deb')):
        meta = deb_metadata(path)
        if meta['Package'] in packages:
            require(meta['Package'] not in found, 'duplicate generated package')
            found[meta['Package']] = (path, meta)
    missing = sorted(set(packages) - set(found))
    output_files = sorted(path.name for path in output.iterdir() if path.is_file())
    require(not missing,
            f'missing generated package: missing={missing!r} output={output_files!r}')
    return found


def canonical_receipt(value):
    result = dict(value)
    result['schema'] = 1
    result['packages'] = sorted(result.get('packages', []), key=lambda row: row['name'])
    result['payload_members'] = sorted(result.get('payload_members', []),
                                       key=lambda row: (row['package'], row['target']))
    return result


def check_receipt_identity(receipt, head, inputs, builder_commit, builder_tree):
    require(receipt.get('schema') == 1 and receipt.get('candidate') == {'head': head, 'inputs': inputs},
            'codec candidate identity')
    builder = receipt.get('builder')
    require(isinstance(builder, dict) and builder.get('commit') == builder_commit
            and builder.get('tree') == builder_tree
            and builder.get('arch') == 'aarch64' and builder.get('library') == 'bionic'
            and builder.get('format') == 'debian', 'codec builder identity')
    build_host = receipt.get('build_host')
    if 'build_host' in receipt:
        expected_build_host = {
            'uname_o': 'GNU/Linux',
            'uname_override': 'codec-build-tools/uname',
            'delegates_to': '/data/data/com.termux/files/usr/bin/uname',
        }
        if 'toolchain' in receipt:
            expected_build_host.update({
                'tar_override': 'termux-prefix/bin/tar',
                'tar_delegates_to': '/data/data/com.termux/files/usr/bin/tar.hermes-real',
                'clangxx_override': 'termux-prefix/bin/clang++',
                'clangxx_delegates_to': '/data/data/com.termux/files/usr/bin/clang++.hermes-real',
                'clangxx_driver_mode': 'g++',
                'clangxx_injects': '-include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__',
                'ndk_clangxx_override': 'ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang++',
                'ndk_clangxx_delegates_to': 'ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang++.hermes-real',
                'ndk_clangxx_driver_mode': 'g++',
                'ndk_clangxx_injects': '-include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__',
                'ndk_clang_override': 'ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang',
                'ndk_clang_delegates_to': 'ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang.hermes-real',
                'ndk_clang_injects': '-include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__',
            })
        require(build_host == expected_build_host, 'codec build host')
    packages = receipt.get('packages')
    policy = load_builder_policy()
    toolchain = receipt.get('toolchain')
    if 'toolchain' in receipt:
        require(toolchain == {'ndk': policy['ndk']}, 'codec toolchain identity')
    require(isinstance(packages, list) and {row.get('name') for row in packages} == set(policy['packages'])
            and len(packages) == len(policy['packages']), 'codec package receipt')
    for row in packages:
        require(isinstance(row, dict)
                and isinstance(row.get('version'), str) and row['version']
                and row.get('architecture') == 'aarch64'
                and isinstance(row.get('filename'), str)
                and row['filename'] == row['name'] + '_' + row['version'] + '_aarch64.deb'
                and re.fullmatch(r'[0-9a-f]{64}', row.get('sha256', ''))
                and type(row.get('size')) is int and row['size'] > 0
                and isinstance(row.get('members'), list) and row['members'],
                'codec package metadata')
    require(isinstance(receipt.get('source'), dict)
            and receipt['source'].get('dependency_overrides') == dependency_receipt_rows(policy),
            'codec dependency provenance')
    require(isinstance(receipt.get('payload_members'), list), 'codec payload mapping')


def build(source_root: Path, builder: Path, cache: Path, materials: Path, output: Path,
          bundle: Path, receipt_path: Path, environment: Path, head: str, inputs: str):
    policy = load_builder_policy()
    require(re.fullmatch(r'[0-9a-f]{40}', head) and re.fullmatch(r'[0-9a-f]{64}', inputs),
            'candidate identity')
    staged = stage_sources(source_root, builder, cache, set(policy['packages']),
                           builder_commit=policy['commit'], builder_tree=policy['tree'])
    staged['dependency_overrides'] = stage_dependency_overrides(builder, cache, policy)
    generated = build_packages(builder, output, policy['packages'], policy)
    package_rows = []
    for package in policy['packages']:
        path, meta = generated[package]
        members = deb_members(path)
        locked, locked_meta = locked_material_members(materials, package)
        delta = member_key_delta(members, locked)
        require(not delta['missing'] and not delta['unexpected'],
                'generated package member set differs: ' + package
                + '; missing=' + repr(delta['missing'])
                + '; unexpected=' + repr(delta['unexpected']))
        package_rows.append({'name': package, 'version': meta['Version'],
                             'architecture': meta['Architecture'], 'filename': path.name,
                             'sha256': digest_file(path), 'size': path.stat().st_size,
                             'members': members,
                             'locked_deb': {'version': locked_meta['version'],
                                           'sha256': locked_meta['sha256'], 'size': locked_meta['size']}})
    bundle.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(bundle, 'w') as archive:
        for row in package_rows:
            path = output / row['filename']
            info = tarfile.TarInfo('debs/' + path.name)
            info.size, info.mode, info.mtime = path.stat().st_size, 0o644, 0
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            with path.open('rb') as stream:
                archive.addfile(info, stream)
    receipt = canonical_receipt({
        'candidate': {'head': head, 'inputs': inputs},
        'builder': {'repository': policy['repository'], 'commit': policy['commit'],
                    'tree': policy['tree'], 'arch': policy['arch'], 'library': policy['library'],
                    'format': policy['format']},
        'build_host': {'uname_o': 'GNU/Linux',
                       'uname_override': 'codec-build-tools/uname',
                       'delegates_to': '/data/data/com.termux/files/usr/bin/uname',
                       'tar_override': 'termux-prefix/bin/tar',
                       'tar_delegates_to': '/data/data/com.termux/files/usr/bin/tar.hermes-real',
                       'clangxx_override': 'termux-prefix/bin/clang++',
                       'clangxx_delegates_to': '/data/data/com.termux/files/usr/bin/clang++.hermes-real',
                       'clangxx_driver_mode': 'g++',
                       'clangxx_injects': '-include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__',
                       'ndk_clangxx_override': 'ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang++',
                       'ndk_clangxx_delegates_to': 'ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang++.hermes-real',
                       'ndk_clangxx_driver_mode': 'g++',
                       'ndk_clangxx_injects': '-include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__',
                       'ndk_clang_override': 'ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang',
                       'ndk_clang_delegates_to': 'ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang.hermes-real',
                       'ndk_clang_injects': '-include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__'},
        'toolchain': {'ndk': policy['ndk']},
        'source': {'manifest_sha256': staged['manifest_sha256'], 'lock_sha256': staged['lock_sha256'],
                   'archives': staged['archives'], 'recipes': staged['recipes'],
                   'dependency_overrides': staged['dependency_overrides']},
        'environment': read_json(environment),
        'packages': package_rows, 'payload_members': [], 'bundle_sha256': digest_file(bundle),
        'command': ['build-package.sh', '-I', '-f', '-j' + str(policy['jobs']),
                    '--format', policy['format'], '--library', policy['library'], *policy['packages']],
    })
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_bytes(encode(receipt))
    return receipt


def replace_file(source: Path, target: Path):
    info = source.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'extracted special file')
    temporary = target.with_name(target.name + '.codec-tmp')
    if temporary.exists() or temporary.is_symlink():
        temporary.unlink()
    shutil.copyfile(source, temporary)
    temporary.chmod(stat.S_IMODE(info.st_mode))
    os.replace(temporary, target)


def replace_link(source: Path, target: Path, extracted_root: Path):
    link = os.readlink(source)
    require(link and not os.path.isabs(link)
            and (source.parent / link).resolve().is_relative_to(extracted_root), 'unsafe extracted link')
    temporary = target.with_name(target.name + '.codec-tmp')
    if temporary.exists() or temporary.is_symlink():
        temporary.unlink()
    temporary.symlink_to(link)
    os.replace(temporary, target)
    return link


def overlay_existing(root: Path, extracted_root: Path, package: str):
    usr = extracted_root / 'data/data/com.termux/files/usr'
    require(usr.is_dir() and not usr.is_symlink(), 'Termux package prefix missing')
    mapped = []
    for source in sorted(usr.rglob('*')):
        if source.is_dir():
            continue
        relative = source.relative_to(usr).as_posix()
        safe_relative(relative)
        if package == 'ffmpeg':
            target = root / 'tools/ffmpeg/data/data/com.termux/files/usr' / relative
        else:
            target = root / 'runtime-libs' / relative
        if not (target.exists() or target.is_symlink()):
            continue
        info = target.lstat()
        require(stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode), 'overlay target type')
        row = {'package': package, 'source': 'usr/' + relative,
               'target': target.relative_to(root).as_posix()}
        if source.is_symlink():
            row['kind'] = 'link'
            row['link'] = replace_link(source, target, extracted_root)
        else:
            replace_file(source, target)
            row['kind'] = 'file'
            row['sha256'], row['size'] = digest_file(source), source.stat().st_size
        mapped.append(row)
    require(mapped, 'built package has no existing payload member: ' + package)
    return mapped


def safe_tar_members(archive, expected):
    found = {}
    for item in archive:
        require(item.name.startswith('debs/') and item.name not in found and item.isfile()
                and safe_relative(item.name), 'unsafe codec bundle member')
        found[item.name] = item
    require(set(found) == {'debs/' + name for name in expected}, 'codec bundle package set')
    return found


def overlay_bundle(root: Path, codec: Path, *, expected_head=None, expected_inputs=None):
    policy = load_builder_policy()
    receipt = read_json(codec / 'codec-build.json')
    candidate = receipt.get('candidate', {})
    check_receipt_identity(receipt, expected_head or candidate.get('head'),
                           expected_inputs or candidate.get('inputs'), policy['commit'], policy['tree'])
    bundle = codec / 'codec-bundle.tar'
    require(receipt.get('bundle_sha256') == digest_file(bundle), 'codec bundle hash')
    packages = {row['filename']: row for row in receipt['packages']}
    mappings = []
    with tempfile.TemporaryDirectory(dir=root.parent) as directory:
        temp = Path(directory)
        with tarfile.open(bundle, 'r:*') as archive:
            members = safe_tar_members(archive, packages)
            for filename, row in sorted(packages.items()):
                stream = archive.extractfile(members['debs/' + filename])
                require(stream is not None, 'codec bundle stream')
                data = stream.read()
                require(len(data) == row['size'] and digest_bytes(data) == row['sha256'],
                        'codec package hash')
                deb = temp / filename
                deb.write_bytes(data)
                extracted = temp / (filename + '.root')
                subprocess.run(['dpkg-deb', '-x', str(deb), str(extracted)],
                               check=True, env=_host_tool_env())
                metadata = deb_metadata(deb)
                require(metadata == {'Package': row['name'], 'Version': row['version'],
                                     'Architecture': row['architecture']}, 'codec package identity')
                require(deb_members(deb) == row['members'], 'codec member digest changed')
                mappings.extend(overlay_existing(root, extracted, row['name']))
    mappings.sort(key=lambda row: (row['package'], row['target']))
    if receipt.get('payload_members'):
        require(receipt['payload_members'] == mappings, 'codec payload mapping changed')
    return mappings


def overlay_command(root: Path, codec: Path):
    receipt = read_json(codec / 'codec-build.json')
    mappings = overlay_bundle(root, codec)
    codec_receipt = canonical_receipt({**receipt, 'payload_members': mappings})
    (codec / 'codec-build.json').write_bytes(encode(codec_receipt))
    return codec_receipt


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(required=True)
    build_parser = commands.add_parser('build')
    for name in ('source', 'builder', 'cache', 'materials', 'output', 'bundle', 'receipt', 'environment'):
        build_parser.add_argument('--' + name, required=True, type=Path)
    build_parser.add_argument('--head', required=True)
    build_parser.add_argument('--inputs', required=True)
    build_parser.set_defaults(action=lambda args: build(
        args.source, args.builder, args.cache, args.materials, args.output,
        args.bundle, args.receipt, args.environment, args.head, args.inputs))
    overlay_parser = commands.add_parser('overlay')
    overlay_parser.add_argument('--root', required=True, type=Path)
    overlay_parser.add_argument('--codec', required=True, type=Path)
    overlay_parser.set_defaults(action=lambda args: overlay_command(args.root, args.codec))
    args = parser.parse_args()
    result = args.action(args)
    if result is not None:
        print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
