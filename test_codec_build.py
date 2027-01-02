from __future__ import annotations

import hashlib
import json
import os
import re
import runpy
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
from pathlib import Path

MODULE = runpy.run_path(str(Path(__file__).with_name('codec_build.py')))


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class CodecBuildTests(unittest.TestCase):
    def test_candidate_receipt_is_bound_and_rejects_replay(self):
        policy = MODULE['load_builder_policy']()
        receipt = {
            'schema': 1,
            'candidate': {'head': 'a' * 40, 'inputs': 'b' * 64},
            'builder': {'commit': 'c' * 40, 'tree': 'd' * 40, 'arch': 'aarch64',
                        'library': 'bionic', 'format': 'debian'},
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
            'packages': [{'name': name, 'version': '1', 'filename': f'{name}_1_aarch64.deb',
                          'sha256': 'e' * 64, 'size': 1,
                          'architecture': 'aarch64',
                          'members': [{'member': 'data/data/com.termux/files/usr/lib/' + name,
                                       'kind': 'file', 'sha256': 'f' * 64, 'size': 1}]}
                         for name in policy['packages']],
            'source': {'dependency_overrides': MODULE['dependency_receipt_rows'](policy)},
            'payload_members': [{'package': policy['packages'][0],
                                 'target': 'runtime-libs/lib/' + policy['packages'][0],
                                 'kind': 'file', 'sha256': 'f' * 64, 'size': 1}],
            'bundle_sha256': '1' * 64,
        }
        MODULE['check_receipt_identity'](receipt, 'a' * 40, 'b' * 64, 'c' * 40, 'd' * 40)
        legacy = dict(receipt)
        legacy.pop('build_host')
        MODULE['check_receipt_identity'](legacy, 'a' * 40, 'b' * 64, 'c' * 40, 'd' * 40)
        null_host = dict(receipt)
        null_host['build_host'] = None
        with self.assertRaises(ValueError):
            MODULE['check_receipt_identity'](null_host, 'a' * 40, 'b' * 64, 'c' * 40, 'd' * 40)
        null_toolchain = dict(receipt)
        null_toolchain['toolchain'] = None
        with self.assertRaises(ValueError):
            MODULE['check_receipt_identity'](null_toolchain, 'a' * 40, 'b' * 64, 'c' * 40, 'd' * 40)
        with self.assertRaises(ValueError):
            MODULE['check_receipt_identity'](receipt, 'e' * 40, 'b' * 64, 'c' * 40, 'd' * 40)
        with self.assertRaises(ValueError):
            MODULE['check_receipt_identity'](receipt, 'a' * 40, 'f' * 64, 'c' * 40, 'd' * 40)

    def test_deb_member_key_delta_reports_missing_and_unexpected(self):
        actual = [
            {'member': 'data/data/com.termux/files/usr/bin/ffmpeg', 'kind': 'file'},
            {'member': 'data/data/com.termux/files/usr/lib/libavcodec.so', 'kind': 'link'},
        ]
        locked = [
            {'member': 'data/data/com.termux/files/usr/bin/ffprobe', 'kind': 'file'},
            {'member': 'data/data/com.termux/files/usr/lib/libavcodec.so', 'kind': 'file'},
        ]
        self.assertEqual(
            MODULE['member_key_delta'](actual, locked),
            {
                'missing': [
                    ('data/data/com.termux/files/usr/bin/ffprobe', 'file'),
                    ('data/data/com.termux/files/usr/lib/libavcodec.so', 'file'),
                ],
                'unexpected': [
                    ('data/data/com.termux/files/usr/bin/ffmpeg', 'file'),
                    ('data/data/com.termux/files/usr/lib/libavcodec.so', 'link'),
                ],
            },
        )

        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'ffmpeg'
                and row['target'] == 'packages/ffmpeg/libavcodec-libjxlenc.c.patch']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['target'],
                         'packages/ffmpeg/libavcodec-libjxlenc.c.patch')
        self.assertEqual(rows[0]['overlay'],
                         'policy/termux-codec-dependency-overrides/ffmpeg-libavcodec-libjxlenc.c.patch')
        self.assertEqual(rows[0]['base_sha256'],
                         'b0ea14a51b7efdce60b0b9b89224a01f0753e407104f2bde30dca5165320024d')
        self.assertEqual(rows[0]['overlay_sha256'],
                         'd9c2e63005fc68330248c52bfde4125dfedbedb0cb6e66f9469570565134fb7d')

    def test_locked_policy_pins_ffmpeg_texinfo_docs_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'ffmpeg' and row['target'] == 'packages/ffmpeg/build.sh']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['base_sha256'],
                         '789dbc0c392c6e6b55589e0a5b7a17d1f0f454f856fd9fbff5cf35632957341a')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        self.assertIn('TERMUX_PKG_BUILD_DEPENDS="opencl-headers, vulkan-headers, texinfo"', overlay)

        self.assertIn('termux_step_pre_configure()', overlay)
        self.assertIn('hermes_termux_perl="$TERMUX_PREFIX/bin/perl"', overlay)
        self.assertIn('"$hermes_termux_perl" -e \'exit 0\'', overlay)
        self.assertIn('exec "$hermes_termux_perl" "$TERMUX_PREFIX/bin/texi2any" "\\$@"', overlay)
        self.assertIn('PATH="$TERMUX_PKG_TMPDIR:$PATH"', overlay)

    def test_locked_policy_pins_libaom_flat_shared_library_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'libaom' and row['target'] == 'packages/libaom/build.sh']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['base_sha256'],
                         'b8ed52cdfc797db01ba95307e21d528323ea2898af3f0269e3bc7a0dad7766ef')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        self.assertIn('termux_step_post_make_install()', overlay)
        self.assertIn('"$TERMUX_PREFIX"/lib/libaom.so.*', overlay)
        self.assertIn('termux_error_exit', overlay)
        self.assertIn('rm -f "$TERMUX_PREFIX/lib/libaom.so" "$TERMUX_PREFIX/lib/libaom.so.3"', overlay)
        self.assertIn('mv "$hermes_libaom_real" "$TERMUX_PREFIX/lib/libaom.so"', overlay)
        self.assertIn('TERMUX_PREFIX/lib/cmake/AOM', overlay)
        self.assertIn('local hermes_libaom_basename="${hermes_libaom_real##*/}"', overlay)
        self.assertIn('grep -rl -e "$hermes_libaom_real" -e "$hermes_libaom_basename"', overlay)
        self.assertIn('sed -i \\', overlay)
        self.assertIn('-e "s|$hermes_libaom_real|$TERMUX_PREFIX/lib/libaom.so|g"', overlay)
        self.assertIn('-e "s|$hermes_libaom_basename|libaom.so|g"', overlay)
        self.assertIn('grep -R -q -e "$hermes_libaom_real" -e "$hermes_libaom_basename"', overlay)
        self.assertIn('stale libaom CMake reference', overlay)
        self.assertNotIn('find ', overlay)

    def test_locked_policy_pins_libde265_flat_shared_library_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'libde265' and row['target'] == 'packages/libde265/build.sh']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['base_sha256'],
                         '5e1f44733ecadc54293bdfe4611b00c61d9dd1e1cefc24aa74948ad0b4157f19')
        self.assertEqual(rows[0]['overlay'],
                         'policy/termux-codec-dependency-overrides/libde265.build.sh')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        self.assertIn('termux_step_post_make_install()', overlay)
        self.assertIn('"$TERMUX_PREFIX"/lib/libde265.so.*', overlay)
        self.assertIn('termux_error_exit', overlay)
        self.assertIn('rm -f "$TERMUX_PREFIX/lib/libde265.so" "$TERMUX_PREFIX/lib/libde265.so.0"', overlay)
        self.assertIn('mv "$hermes_libde265_real" "$TERMUX_PREFIX/lib/libde265.so"', overlay)
        self.assertNotIn('find ', overlay)

    def test_locked_policy_pins_libvidstab_flat_shared_library_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'libvidstab'
                and row['target'] == 'packages/libvidstab/build.sh']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['base_sha256'],
                         'aab068b22e5733cabbd5c49985f2a8370e69030c2fa349398b0796a31e3d4c09')
        self.assertEqual(rows[0]['overlay'],
                         'policy/termux-codec-dependency-overrides/libvidstab.build.sh')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        self.assertIn('termux_step_post_make_install()', overlay)
        self.assertIn('"$TERMUX_PREFIX"/lib/libvidstab.so.*', overlay)
        self.assertIn('termux_error_exit', overlay)
        self.assertIn('rm -f "$TERMUX_PREFIX/lib/libvidstab.so"', overlay)
        self.assertIn('mv "$hermes_libvidstab_real" "$TERMUX_PREFIX/lib/libvidstab.so"', overlay)
        self.assertNotIn('find ', overlay)

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'),
                         'requires a POSIX shell')
    def test_libvidstab_override_flattens_versioned_shared_library(self):
        policy = MODULE['load_builder_policy']()
        row = next(row for row in policy['dependency_overrides']
                   if row['package'] == 'libvidstab')
        overlay = Path(__file__).parent / row['overlay']
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / 'prefix'
            lib = prefix / 'lib'
            lib.mkdir(parents=True)
            versioned = lib / 'libvidstab.so.1.2'
            payload = b'vidstab shared library fixture'
            versioned.write_bytes(payload)
            (lib / 'libvidstab.so').symlink_to(versioned.name)
            environment = os.environ.copy()
            environment['TERMUX_PREFIX'] = prefix.as_posix()
            script = f'set -euo pipefail; source {shlex.quote(overlay.as_posix())}; termux_step_post_make_install'
            result = subprocess.run(['bash', '-c', script], env=environment,
                                    capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            flattened = lib / 'libvidstab.so'
            self.assertTrue(flattened.is_file())
            self.assertFalse(flattened.is_symlink())
            self.assertEqual(flattened.read_bytes(), payload)
            self.assertFalse(versioned.exists())

    def test_locked_policy_pins_rubberband_jni_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'rubberband'
                and row['target'] == 'packages/rubberband/build.sh']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['base_sha256'],
                         '2b0b8fd70fd1ee5dcc1a3adb4108ad3d86d2125833c022c03f61d29f2c4b98cd')
        self.assertEqual(rows[0]['source_url'],
                         'https://breakfastquay.com/files/releases/rubberband-4.0.0.tar.bz2')
        self.assertEqual(rows[0]['source_sha256'],
                         'af050313ee63bc18b35b2e064e5dce05b276aaf6d1aa2b8a82ced1fe2f8028e9')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        for recipe_line in (
                'TERMUX_PKG_HOMEPAGE=https://breakfastquay.com/rubberband/',
                'TERMUX_PKG_DESCRIPTION="An audio time-stretching and pitch-shifting library and utility program"',
                'TERMUX_PKG_LICENSE="GPL-2.0"',
                'TERMUX_PKG_MAINTAINER="@termux"',
                'TERMUX_PKG_VERSION="4.0.0"',
                'TERMUX_PKG_REVISION=1',
                'TERMUX_PKG_SRCURL="https://breakfastquay.com/files/releases/rubberband-${TERMUX_PKG_VERSION}.tar.bz2"',
                'TERMUX_PKG_SHA256=af050313ee63bc18b35b2e064e5dce05b276aaf6d1aa2b8a82ced1fe2f8028e9',
                'TERMUX_PKG_AUTO_UPDATE=true',
                'TERMUX_PKG_DEPENDS="fftw, libc++, libsamplerate, libsndfile"',
        ):
            self.assertIn(recipe_line, overlay)
        self.assertIn('TERMUX_PKG_EXTRA_CONFIGURE_ARGS', overlay)
        self.assertIn('-Dfft=fftw', overlay)
        self.assertIn('-Dresampler=libsamplerate', overlay)
        self.assertIn('-Djni=enabled', overlay)

    def test_locked_policy_pins_libjxl_flat_shared_library_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'libjxl' and row['target'] == 'packages/libjxl/build.sh']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['base_sha256'],
                         '2e00f6f08df9bfe948743b29de9d1f7f4472d27a1adc3b1be1b1cb6af5daec9b')
        self.assertEqual(rows[0]['overlay'],
                         'policy/termux-codec-dependency-overrides/libjxl.build.sh')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        self.assertIn('termux_step_post_make_install()', overlay)
        self.assertIn('for hermes_libjxl_name in libjxl libjxl_cms libjxl_threads', overlay)
        self.assertIn('"$TERMUX_PREFIX"/lib/"$hermes_libjxl_name".so.*', overlay)
        self.assertIn('termux_error_exit', overlay)
        self.assertIn('rm -f "$TERMUX_PREFIX/lib/$hermes_libjxl_name.so"', overlay)
        self.assertIn('mv "$hermes_libjxl_real" "$TERMUX_PREFIX/lib/$hermes_libjxl_name.so"', overlay)
        self.assertNotIn('find ', overlay)

    def test_locked_policy_pins_libwebp_flat_shared_library_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'libwebp'
                and row['target'] == 'packages/libwebp/build.sh']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['base_sha256'],
                         '861d2cf5d1c5b07e2d135e7842662cf8aa87a8ea5ae49b17c81d9eb5b087de79')
        self.assertEqual(rows[0]['overlay'],
                         'policy/termux-codec-dependency-overrides/libwebp.build.sh')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        self.assertIn('termux_step_post_make_install()', overlay)
        self.assertIn('for hermes_libwebp_name in libsharpyuv libwebp libwebpdecoder libwebpdemux libwebpmux', overlay)
        self.assertIn('"$TERMUX_PREFIX"/lib/"$hermes_libwebp_name".so.*', overlay)
        self.assertIn('if [ -L "$hermes_libwebp_candidate" ]', overlay)
        self.assertIn('termux_error_exit', overlay)
        self.assertIn('rm -f "$TERMUX_PREFIX/lib/$hermes_libwebp_name.so"', overlay)
        self.assertIn('mv "$hermes_libwebp_real" "$TERMUX_PREFIX/lib/$hermes_libwebp_name.so"', overlay)
        self.assertIn('WebPTargets-release.cmake', overlay)
        self.assertIn('WebPTargets.cmake', overlay)
        self.assertIn('sed -E -i', overlay)
        self.assertIn('libsharpyuv\\.so\\.[0-9.]+', overlay)
        self.assertNotIn('find ', overlay)

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'),
                         'requires a POSIX shell')
    def test_libwebp_override_flattens_all_versioned_shared_libraries(self):
        policy = MODULE['load_builder_policy']()
        row = next(row for row in policy['dependency_overrides']
                   if row['package'] == 'libwebp')
        overlay = Path(__file__).parent / row['overlay']
        names = {
            'libsharpyuv': '0.1.2',
            'libwebp': '7.2.0',
            'libwebpdecoder': '3.2.0',
            'libwebpdemux': '2.0.17',
            'libwebpmux': '3.1.2',
        }
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / 'prefix'
            lib = prefix / 'lib'
            cmake = prefix / 'share' / 'WebP' / 'cmake'
            lib.mkdir(parents=True)
            cmake.mkdir(parents=True)
            payloads = {}
            for name, version in names.items():
                versioned = lib / f'{name}.so.{version}'
                payload = f'{name} shared library fixture'.encode()
                payloads[name] = payload
                versioned.write_bytes(payload)
                (lib / f'{name}.so').symlink_to(versioned.name)
                (lib / f'{name}.so.0').symlink_to(versioned.name)
            cmake_text = '\n'.join(
                f'IMPORTED_LOCATION_RELEASE "{lib.as_posix()}/{name}.so.{version}"'
                for name, version in names.items()) + '\n'
            for config in ('WebPTargets.cmake', 'WebPTargets-release.cmake'):
                (cmake / config).write_text(cmake_text, encoding='utf-8')
            environment = os.environ.copy()
            environment['TERMUX_PREFIX'] = prefix.as_posix()
            script = f'set -euo pipefail; source {shlex.quote(overlay.as_posix())}; termux_step_post_make_install'
            result = subprocess.run(['bash', '-c', script], env=environment,
                                    capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            for name, payload in payloads.items():
                flattened = lib / f'{name}.so'
                self.assertTrue(flattened.is_file())
                self.assertFalse(flattened.is_symlink())
                self.assertEqual(flattened.read_bytes(), payload)
                self.assertFalse((lib / f'{name}.so.0').exists())
                self.assertFalse(any(lib.glob(f'{name}.so.*')))
            for config in ('WebPTargets.cmake', 'WebPTargets-release.cmake'):
                content = (cmake / config).read_text(encoding='utf-8')
                self.assertNotRegex(content, r'lib(?:sharpyuv|webp(?:decoder|demux|mux)?)\.so\.[0-9.]+')
                for name in names:
                    self.assertIn(f'{name}.so"', content)

    def test_locked_policy_pins_libx265_flat_shared_library_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'libx265'
                and row['target'] == 'packages/libx265/build.sh']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['base_sha256'],
                         'f3756d9bd27ae5157eed59eb6e11e674543ac06259e14dc134b2883f6376c362')
        self.assertEqual(rows[0]['overlay'],
                         'policy/termux-codec-dependency-overrides/libx265.build.sh')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        self.assertIn('termux_step_post_make_install()', overlay)
        self.assertIn('for hermes_libx265_candidate in "$TERMUX_PREFIX"/lib/libx265.so.*', overlay)
        self.assertIn('termux_error_exit', overlay)
        self.assertIn('patchelf --set-soname libx265.so "$hermes_libx265_real"', overlay)
        self.assertIn('patchelf --print-soname "$hermes_libx265_real"', overlay)
        self.assertIn('rm -f "$TERMUX_PREFIX/lib/libx265.so"', overlay)
        self.assertIn('mv "$hermes_libx265_real" "$TERMUX_PREFIX/lib/libx265.so"', overlay)
        self.assertNotIn('find ', overlay)

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'),
                         'requires a POSIX shell')
    def test_libx265_override_flattens_versioned_shared_library(self):
        policy = MODULE['load_builder_policy']()
        row = next(row for row in policy['dependency_overrides']
                   if row['package'] == 'libx265'
                   and row['target'] == 'packages/libx265/build.sh')
        overlay = Path(__file__).parent / row['overlay']
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / 'prefix'
            lib = prefix / 'lib'
            tools = prefix / 'tools'
            lib.mkdir(parents=True)
            tools.mkdir(parents=True)
            patchelf = tools / 'patchelf'
            patchelf.write_text(
                '#!/usr/bin/env bash\n'
                'set -euo pipefail\n'
                'state="${PATCHELF_STATE:?}"\n'
                'case "$1" in\n'
                '  --set-soname) printf "%s" "$2" > "$state" ;;\n'
                '  --print-soname) cat "$state" ;;\n'
                '  *) exit 2 ;;\n'
                'esac\n', encoding='utf-8')
            patchelf.chmod(0o755)
            versioned = lib / 'libx265.so.217'
            payload = b'libx265 shared library fixture'
            versioned.write_bytes(payload)
            (lib / 'libx265.so').symlink_to(versioned.name)
            (lib / 'libx265.so.0').symlink_to(versioned.name)
            environment = os.environ.copy()
            environment['TERMUX_PREFIX'] = prefix.as_posix()
            environment['PATCHELF_STATE'] = (prefix / 'patchelf.soname').as_posix()
            environment['PATH'] = tools.as_posix() + os.pathsep + environment['PATH']
            script = f'set -euo pipefail; source {shlex.quote(overlay.as_posix())}; termux_step_post_make_install'
            result = subprocess.run(['bash', '-c', script], env=environment,
                                    capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            self.assertEqual((prefix / 'patchelf.soname').read_text(encoding='utf-8'), 'libx265.so')
            flattened = lib / 'libx265.so'
            self.assertTrue(flattened.is_file())
            self.assertFalse(flattened.is_symlink())
            self.assertEqual(flattened.read_bytes(), payload)
            self.assertFalse((lib / 'libx265.so.0').exists())
            self.assertFalse(any(lib.glob('libx265.so.*')))

    def test_locked_policy_pins_libopencore_amr_license_file_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'libopencore-amr'
                and row['target'] == 'packages/libopencore-amr/build.sh']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['base_sha256'],
                         '47bfa248f6b0bc3e4f01d1c40751e0a9cf93642ae78fe380db9d523544aa6b7b')
        self.assertEqual(rows[0]['overlay'],
                         'policy/termux-codec-dependency-overrides/libopencore-amr.build.sh')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        self.assertIn('TERMUX_PKG_LICENSE_FILE="LICENSE"', overlay)
        self.assertNotIn('termux_step_post_make_install()', overlay)

    def test_locked_policy_pins_libopus_disable_docs_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'libopus'
                and row['target'] == 'packages/libopus/build.sh']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['base_sha256'],
                         '506864953b68ca89134497aac5b62e761e80ef8a15492bc57292b2ee288a74ab')
        self.assertEqual(rows[0]['overlay'],
                         'policy/termux-codec-dependency-overrides/libopus.build.sh')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        self.assertIn('TERMUX_PKG_EXTRA_CONFIGURE_ARGS="--disable-extra-programs --disable-doc"', overlay)
        self.assertNotIn('termux_step_post_make_install()', overlay)

    def test_locked_policy_pins_libtheora_disable_docs_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'libtheora'
                and row['target'] == 'packages/libtheora/build.sh']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['base_sha256'],
                         'c6f283d9aacfd22e7de3b45cfe54e0c9b28753b6c9993f2ca87868da05894e77')
        self.assertEqual(rows[0]['overlay'],
                         'policy/termux-codec-dependency-overrides/libtheora.build.sh')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        self.assertIn('TERMUX_PKG_EXTRA_CONFIGURE_ARGS="--disable-examples --disable-doc"', overlay)
        self.assertIn('termux_step_pre_configure()', overlay)
        self.assertIn('rm -rf -- "$TERMUX_PKG_SRCDIR/doc/libtheora/html"', overlay)
        self.assertIn('rm -rf -- "$TERMUX_PKG_SRCDIR/doc/libtheora/latex"', overlay)
        self.assertNotIn('termux_step_post_make_install()', overlay)

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'),
                         'requires a POSIX shell')
    def test_libtheora_override_removes_prebuilt_api_docs(self):
        policy = MODULE['load_builder_policy']()
        row = next(row for row in policy['dependency_overrides']
                   if row['package'] == 'libtheora')
        overlay = Path(__file__).parent / row['overlay']
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            html = source / 'doc' / 'libtheora' / 'html'
            latex = source / 'doc' / 'libtheora' / 'latex'
            html.mkdir(parents=True)
            latex.mkdir(parents=True)
            (html / 'index.html').write_text('generated', encoding='utf-8')
            (latex / 'refman.tex').write_text('generated', encoding='utf-8')
            (source / 'doc' / 'color.html').write_text('static', encoding='utf-8')
            environment = os.environ.copy()
            environment['TERMUX_PKG_SRCDIR'] = source.as_posix()
            script = f'set -euo pipefail; source {shlex.quote(overlay.as_posix())}; termux_step_pre_configure'
            result = subprocess.run(['bash', '-c', script], env=environment,
                                    capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            self.assertFalse(html.exists())
            self.assertFalse(latex.exists())
            self.assertTrue((source / 'doc' / 'color.html').is_file())

    def test_locked_policy_pins_librav1e_android_rust_override(self):
        policy = MODULE['load_builder_policy']()
        rows = [row for row in policy['dependency_overrides']
                if row['package'] == 'librav1e']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['target'], 'packages/librav1e/build.sh')
        self.assertEqual(rows[0]['overlay'],
                         'policy/termux-codec-dependency-overrides/librav1e.build.sh')
        overlay = (Path(__file__).parent / rows[0]['overlay']).read_text(encoding='utf-8')
        self.assertIn('local hermes_original_on_device="$TERMUX_ON_DEVICE_BUILD"', overlay)
        self.assertIn('local hermes_original_package_manager="${TERMUX_APP_PACKAGE_MANAGER-}"', overlay)
        self.assertIn('export TERMUX_ON_DEVICE_BUILD=true', overlay)
        self.assertIn('export TERMUX_APP_PACKAGE_MANAGER=apt', overlay)
        self.assertIn('termux_setup_rust', overlay)
        self.assertIn('termux_setup_cargo_c', overlay)
        self.assertIn('hermes_unwind_archive="$($CC -print-file-name=libunwind.a)"', overlay)
        self.assertIn('CARGO_TARGET_${env_host}_RUSTFLAGS', overlay)
        self.assertIn('export RUSTFLAGS=', overlay)
        self.assertIn('hermes_linker=', overlay)
        self.assertIn('CARGO_TARGET_${env_host}_LINKER', overlay)
        self.assertIn('-Wl,"$hermes_unwind_archive"', overlay)
        self.assertIn('-C link-arg=$hermes_unwind_archive', overlay)
        self.assertIn('export TERMUX_ON_DEVICE_BUILD="$hermes_original_on_device"', overlay)
        self.assertIn('unset TERMUX_APP_PACKAGE_MANAGER', overlay)

    def test_stage_sources_rejects_package_set_or_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            builder = root / 'builder'
            (source / 'archives').mkdir(parents=True)
            (source / 'recipes' / 'fixture').mkdir(parents=True)
            (builder / 'packages' / 'fixture').mkdir(parents=True)
            archive = b'archive'
            recipe = b'TERMUX_PKG_NAME=fixture\n'
            (source / 'archives' / 'fixture.tar.xz').write_bytes(archive)
            (source / 'recipes' / 'fixture' / 'build.sh').write_bytes(recipe)
            (source / 'manifest.json').write_text(json.dumps({
                'schema': 1, 'lock_sha256': '1' * 64, 'errors': [],
                'archives': [{'package': 'fixture', 'version': '1',
                              'path': 'archives/fixture.tar.xz',
                              'url': 'https://example.invalid/fixture.tar.xz',
                              'size': len(archive), 'sha256': digest(archive),
                              'expected_sha256': digest(archive)}],
                'recipes': [{'package': 'fixture', 'commit': '2' * 40, 'files': [{
                    'path': 'recipes/fixture/build.sh',
                    'remote_path': 'packages/fixture/build.sh',
                    'size': len(recipe), 'sha256': digest(recipe)}]}],
            }), encoding='utf-8')
            with self.assertRaises(ValueError):
                MODULE['stage_sources'](source, builder, root / 'cache', {'other'},
                                        builder_commit='3' * 40, builder_tree='4' * 40,
                                        verify_source=False, verify_builder=False)
            (source / 'archives' / 'fixture.tar.xz').write_bytes(b'tampered')
            with self.assertRaises(ValueError):
                MODULE['stage_sources'](source, builder, root / 'cache2', {'fixture'},
                                        builder_commit='3' * 40, builder_tree='4' * 40,
                                        verify_source=False, verify_builder=False)

    @unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_NOFOLLOW'),
                         'requires POSIX no-follow directory opens')
    def test_stage_sources_overlays_differing_builder_recipe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            builder = root / 'builder'
            (source / 'archives').mkdir(parents=True)
            (source / 'recipes' / 'fixture').mkdir(parents=True)
            (builder / 'packages' / 'fixture').mkdir(parents=True)
            archive = b'archive'
            recipe = b'TERMUX_PKG_NAME=fixture\n'
            (source / 'archives' / 'fixture.tar.xz').write_bytes(archive)
            (source / 'recipes' / 'fixture' / 'build.sh').write_bytes(recipe)
            (builder / 'packages' / 'fixture' / 'build.sh').write_bytes(b'old recipe\n')
            (source / 'manifest.json').write_text(json.dumps({
                'schema': 1, 'lock_sha256': '1' * 64, 'errors': [],
                'archives': [{'package': 'fixture', 'version': '1',
                              'path': 'archives/fixture.tar.xz',
                              'url': 'https://example.invalid/fixture.tar.xz',
                              'size': len(archive), 'sha256': digest(archive),
                              'expected_sha256': digest(archive)}],
                'recipes': [{'package': 'fixture', 'commit': '2' * 40, 'files': [{
                    'path': 'recipes/fixture/build.sh',
                    'remote_path': 'packages/fixture/build.sh',
                    'size': len(recipe), 'sha256': digest(recipe)}]}],
            }), encoding='utf-8')
            MODULE['stage_sources'](source, builder, root / 'cache', {'fixture'},
                                    builder_commit='3' * 40, builder_tree='4' * 40,
                                    verify_source=False, verify_builder=False)
            self.assertEqual((builder / 'packages' / 'fixture' / 'build.sh').read_bytes(), recipe)

    @unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_NOFOLLOW'),
                         'requires POSIX no-follow directory opens')
    def test_stage_sources_rejects_symlinked_recipe_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            builder = root / 'builder'
            (source / 'archives').mkdir(parents=True)
            (source / 'recipes' / 'fixture').mkdir(parents=True)
            builder.mkdir()
            outside = root / 'outside'
            outside.mkdir()
            (builder / 'packages').symlink_to(outside, target_is_directory=True)
            archive = b'archive'
            recipe = b'TERMUX_PKG_NAME=fixture\n'
            (source / 'archives' / 'fixture.tar.xz').write_bytes(archive)
            (source / 'recipes' / 'fixture' / 'build.sh').write_bytes(recipe)
            (source / 'manifest.json').write_text(json.dumps({
                'schema': 1, 'lock_sha256': '1' * 64, 'errors': [],
                'archives': [{'package': 'fixture', 'version': '1',
                              'path': 'archives/fixture.tar.xz',
                              'url': 'https://example.invalid/fixture.tar.xz',
                              'size': len(archive), 'sha256': digest(archive),
                              'expected_sha256': digest(archive)}],
                'recipes': [{'package': 'fixture', 'commit': '2' * 40, 'files': [{
                    'path': 'recipes/fixture/build.sh',
                    'remote_path': 'packages/fixture/build.sh',
                    'size': len(recipe), 'sha256': digest(recipe)}]}],
            }), encoding='utf-8')
            with self.assertRaises((ValueError, OSError)):
                MODULE['stage_sources'](source, builder, root / 'cache', {'fixture'},
                                        builder_commit='3' * 40, builder_tree='4' * 40,
                                        verify_source=False, verify_builder=False)
            self.assertFalse((outside / 'fixture' / 'build.sh').exists())

    def test_build_packages_invokes_termux_script_with_bash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            builder = root / 'builder'
            output = root / 'output'
            builder.mkdir()
            output.mkdir()
            package = output / 'fixture_1_aarch64.deb'
            package.write_bytes(b'placeholder')
            policy = {'jobs': 2, 'arch': 'aarch64', 'format': 'debian', 'library': 'bionic'}
            with mock.patch.object(MODULE['subprocess'], 'run') as run, \
                    mock.patch.dict(MODULE['build_packages'].__globals__, {'deb_metadata': lambda path: {
                        'Package': 'fixture', 'Version': '1', 'Architecture': 'aarch64'}}):
                MODULE['build_packages'](builder, output, ['fixture'], policy)
            command = run.call_args.args[0]
            self.assertEqual(command[:2], ['bash', str(builder / 'build-package.sh')])
            self.assertNotIn('-a', command)
            self.assertIn('-I', command)
            self.assertIn('-f', command)
            self.assertNotIn('-F', command)
            self.assertIn('-include float.h', run.call_args.kwargs['env']['CXXFLAGS'])

    @unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_NOFOLLOW'),
                         'requires POSIX no-follow directory opens')
    def test_dependency_override_stages_recipe_and_verified_source_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            builder = root / 'builder'
            (builder / 'packages' / 'doxygen').mkdir(parents=True)
            recipe_root = root / 'recipe'
            (recipe_root / 'overrides').mkdir(parents=True)
            cache = root / 'cache'
            base = b'upstream recipe\n'
            overlay = b'official release recipe\n'
            archive = b'official doxygen source\n'
            (builder / 'packages' / 'doxygen' / 'build.sh').write_bytes(base)
            (recipe_root / 'overrides' / 'doxygen.build.sh').write_bytes(overlay)
            policy = {'dependency_overrides': [{
                'package': 'doxygen',
                'target': 'packages/doxygen/build.sh',
                'overlay': 'overrides/doxygen.build.sh',
                'base_sha256': digest(base),
                'overlay_sha256': digest(overlay),
                'source_url': 'https://example.invalid/doxygen.src.tar.gz',
                'source_sha256': digest(archive),
                'source_size': len(archive),
                'cache_name': 'doxygen.src.tar.gz',
            }]}
            rows = MODULE['stage_dependency_overrides'](
                builder, cache, policy, overlay_root=recipe_root,
                fetch=lambda url, size: archive)
            self.assertEqual((builder / 'packages/doxygen/build.sh').read_bytes(), overlay)
            self.assertEqual((cache / 'doxygen.src.tar.gz').read_bytes(), archive)
            self.assertEqual(rows, policy['dependency_overrides'])

    @unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_NOFOLLOW'),
                         'requires POSIX no-follow directory opens')
    def test_dependency_override_stages_non_recipe_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            builder = root / 'builder'
            (builder / 'packages' / 'libx265').mkdir(parents=True)
            recipe_root = root / 'recipe'
            (recipe_root / 'overrides').mkdir(parents=True)
            cache = root / 'cache'
            base = b'upstream patch\n'
            overlay = b'valid replacement patch\n'
            archive = b'official x265 source\n'
            (builder / 'packages/libx265/backport-aac5f91.patch').write_bytes(base)
            (recipe_root / 'overrides/libx265.patch').write_bytes(overlay)
            policy = {'dependency_overrides': [{
                'package': 'libx265',
                'target': 'packages/libx265/backport-aac5f91.patch',
                'overlay': 'overrides/libx265.patch',
                'base_sha256': digest(base),
                'overlay_sha256': digest(overlay),
                'source_url': 'https://example.invalid/x265.tar.gz',
                'source_sha256': digest(archive),
                'source_size': len(archive),
                'cache_name': 'x265.tar.gz',
            }]}
            rows = MODULE['stage_dependency_overrides'](
                builder, cache, policy, overlay_root=recipe_root,
                fetch=lambda url, size: archive)
            self.assertEqual((builder / 'packages/libx265/backport-aac5f91.patch').read_bytes(), overlay)
            self.assertEqual((cache / 'x265.tar.gz').read_bytes(), archive)
            self.assertEqual(rows, policy['dependency_overrides'])

    def test_dependency_override_rejects_changed_upstream_recipe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            builder = root / 'builder'
            (builder / 'packages' / 'doxygen').mkdir(parents=True)
            recipe_root = root / 'recipe'
            (recipe_root / 'overrides').mkdir(parents=True)
            (builder / 'packages/doxygen/build.sh').write_bytes(b'changed upstream\n')
            (recipe_root / 'overrides/doxygen.build.sh').write_bytes(b'overlay\n')
            policy = {'dependency_overrides': [{
                'package': 'doxygen', 'target': 'packages/doxygen/build.sh',
                'overlay': 'overrides/doxygen.build.sh',
                'base_sha256': digest(b'expected upstream\n'),
                'overlay_sha256': digest(b'overlay\n'),
                'source_url': 'https://example.invalid/doxygen.src.tar.gz',
                'source_sha256': digest(b'source'), 'source_size': 6,
                'cache_name': 'doxygen.src.tar.gz',
            }]}
            with self.assertRaises(ValueError):
                MODULE['stage_dependency_overrides'](
                    builder, root / 'cache', policy, overlay_root=recipe_root,
                    fetch=lambda url, size: b'source')

    def test_receipt_identity_rejects_missing_dependency_provenance(self):
        policy = MODULE['load_builder_policy']()
        receipt = {
            'schema': 1,
            'candidate': {'head': 'a' * 40, 'inputs': 'b' * 64},
            'builder': {'commit': 'c' * 40, 'tree': 'd' * 40, 'arch': 'aarch64',
                        'library': 'bionic', 'format': 'debian'},
            'build_host': {'uname_o': 'GNU/Linux',
                           'uname_override': 'codec-build-tools/uname',
                           'delegates_to': '/data/data/com.termux/files/usr/bin/uname'},
            'packages': [{'name': name, 'version': '1', 'filename': f'{name}_1_aarch64.deb',
                          'sha256': 'e' * 64, 'size': 1, 'architecture': 'aarch64',
                          'members': [{'member': 'data/data/com.termux/files/usr/lib/' + name,
                                       'kind': 'file', 'sha256': 'f' * 64, 'size': 1}]}
                         for name in policy['packages']],
            'payload_members': [],
        }
        with self.assertRaises(ValueError):
            MODULE['check_receipt_identity'](receipt, 'a' * 40, 'b' * 64, 'c' * 40, 'd' * 40)

    @unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_NOFOLLOW'),
                         'requires POSIX no-follow directory opens')
    def test_write_plain_closes_destination_fd_when_validation_raises(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'target'
            target.write_bytes(b'old')
            parent_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            real_open = MODULE['os'].open
            real_close = MODULE['os'].close
            opened = []

            def tracked_open(*args, **kwargs):
                fd = real_open(*args, **kwargs)
                if args and args[0] == 'target':
                    opened.append(fd)
                return fd

            with mock.patch.object(MODULE['os'], 'open', side_effect=tracked_open), \
                    mock.patch.object(MODULE['os'], 'fstat', side_effect=OSError('probe')) as fstat, \
                    mock.patch.object(MODULE['os'], 'close', wraps=real_close) as close:
                with self.assertRaises(OSError):
                    MODULE['_write_plain_at'](parent_fd, 'target', b'new', 0o644, True)
            real_close(parent_fd)
            closed = {call.args[0] for call in close.call_args_list}
            self.assertTrue(opened)
            self.assertIn(opened[0], closed)

    def test_windows_fallback_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            target = root / 'target'
            source.write_bytes(b'source')
            with self.assertRaises(ValueError):
                MODULE['_copy_plain_fallback'](source, target, b'source', 0o644, False)
            self.assertFalse(target.exists())

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            extracted = root / 'extracted'
            usr = extracted / 'data/data/com.termux/files/usr/lib'
            usr.mkdir(parents=True)
            target = root / 'runtime-libs/lib'
            target.mkdir(parents=True)
            (usr / 'libfixture.so').write_bytes(b'new')
            (usr / 'not-in-payload.so').write_bytes(b'ignored')
            (target / 'libfixture.so').write_bytes(b'old')
            mapped = MODULE['overlay_existing'](root, extracted, 'fixture')
            self.assertEqual((target / 'libfixture.so').read_bytes(), b'new')
            self.assertEqual([row['target'] for row in mapped], ['runtime-libs/lib/libfixture.so'])
            with self.assertRaises(ValueError):
                MODULE['overlay_existing'](root, root / 'missing', 'fixture')

    def test_bundle_rejects_unsafe_or_unlisted_members(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'unsafe.tar'
            with tarfile.open(path, 'w') as archive:
                item = tarfile.TarInfo('../escape.deb')
                item.size = 1
                archive.addfile(item, __import__('io').BytesIO(b'x'))
            with tarfile.open(path, 'r') as archive:
                with self.assertRaises(ValueError):
                    MODULE['safe_tar_members'](archive, {'fixture.deb': {}})

    def test_codec_policy_locks_android_ndk_material(self):
        ndk = MODULE['load_builder_policy']()['ndk']
        self.assertEqual(ndk, {
            'url': 'https://dl.google.com/android/repository/android-ndk-r30-linux.zip',
            'sha256': '753611f410d002cfcd3f3dc2ef49aad532089d3180b436c060a90bf0fcb64df2',
            'size': 738633529,
            'archive': 'android-ndk-r30-linux.zip',
            'directory': 'android-ndk-r30',
        })

    def test_codec_environment_stages_locked_android_ndk(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        self.assertIn("NDK_SPEC=$(jq -er -r", script)
        self.assertIn(".ndk", script)
        self.assertIn(".size | floor", script)
        self.assertIn('sha256sum -c -', script)
        self.assertIn('unzip -q "$NDK_ARCHIVE"', script)

    def test_sealed_codec_container_hides_android_system_marker(self):
        script = (Path(__file__).parent / '.github/workflows/sealed.yml').read_text(encoding='utf-8')
        self.assertIn('mkdir -p .work/build/system-bin .work/build/built-packages', script)
        self.assertIn('built-packages:/data/data/.built-packages', script)
        self.assertIn('cp -a /system/bin/. /work/system-bin/', script)
        self.assertIn('rm -f /work/system-bin/app_process', script)
        self.assertIn('system-bin:/system/bin:ro', script)
        self.assertIn("cp -L /data/data/com.termux/files/usr/bin/bash /work/bin/sh", script)
        self.assertNotIn('bin/sh:/bin/sh:ro', script)
        self.assertIn("cp /work/bin/sh /bin/sh && exec bash /recipe/codec.sh", script)
        codec_step = script.split('Build the locked codec closure on Bionic', 1)[1].split('Compile raw wheels on Bionic', 1)[0]
        self.assertIn('--tmpfs /bin', codec_step)
        self.assertIn('--tmpfs /tar-stage:uid=1000,gid=1000,mode=1777,exec', codec_step)
        self.assertIn('--tmpfs /tmp:uid=1000,gid=1000,mode=1777,exec', codec_step)

        self.assertIn("printf 'aarch64\\n' > .work/build/TERMUX_ARCH", script)
        self.assertIn('$PWD/.work/build/TERMUX_ARCH:/data/TERMUX_ARCH', script)
        codec = (Path(__file__).parent / 'codec.sh').read_text(encoding='utf-8')
        self.assertNotIn('ln -sf "$PREFIX/bin/sh" /bin/sh', codec)

    def test_codec_environment_inventory_does_not_require_bootstrapped_meson(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        self.assertNotIn(' meson ', inventory)

    def test_codec_environment_installs_overlay_tools(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        install = script.split('apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \\\n', 1)[1].split('# The sealed container', 1)[0]
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        self.assertIn('util-linux', install)
        self.assertIn('util-linux', inventory)
        self.assertIn('termux-elf-cleaner', install)
        self.assertIn('termux-elf-cleaner', inventory)
        self.assertIn('openjdk-21', install)
        self.assertIn('openjdk-21', inventory)
        self.assertNotIn('fuse-overlayfs', install)
        self.assertNotIn('fuse-overlayfs', inventory)

    def test_codec_environment_does_not_preinstall_closure_target(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        install = script.split('apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \\\n', 1)[1].split('ln -sf', 1)[0]
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        self.assertNotRegex(install, r'(?m)\blibheif\b')
        self.assertNotRegex(inventory, r'(?m)\blibheif\b')

    def test_codec_environment_installs_jq_for_termux_builder(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        install = script.split('apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \\\n', 1)[1].split('ln -sf', 1)[0]
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        self.assertRegex(install, r'(?m)\bjq\b')
        self.assertRegex(inventory, r'(?m)\bjq\b')

    def test_codec_environment_installs_gnupg_for_termux_builder(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        install = script.split('apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \\\n', 1)[1].split('ln -sf', 1)[0]
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        self.assertRegex(install, r'(?m)\bgnupg\b')
        self.assertRegex(inventory, r'(?m)\bgnupg\b')

    def test_host_tool_env_scrubs_staged_loader_variables(self):
        with mock.patch.dict(os.environ, {
                'PYTHONHOME': '/work/runtime/tools/python/data/data/com.termux/files/usr',
                'LD_LIBRARY_PATH': '/work/runtime/tools/python/lib:/data/data/com.termux/files/usr/lib',
        }, clear=False):
            env = MODULE['_host_tool_env']()
        self.assertNotIn('PYTHONHOME', env)
        self.assertNotIn('LD_LIBRARY_PATH', env)

    def test_build_packages_scrubs_staged_python_loader_from_children(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.dict(os.environ, {
                    'PREFIX': '/data/data/com.termux/files/usr',
                    'PYTHONHOME': '/work/runtime/tools/python/data/data/com.termux/files/usr',
                    'LD_LIBRARY_PATH': '/work/runtime/tools/python/lib:/data/data/com.termux/files/usr/lib',
            }, clear=False):
                with mock.patch.object(MODULE['subprocess'], 'run') as run:
                    MODULE['build_packages'](
                        root / 'builder', root / 'output', [],
                        {'jobs': 2, 'format': 'debian', 'library': 'bionic'})
            child_env = run.call_args.kwargs['env']
            self.assertNotIn('PYTHONHOME', child_env)
            self.assertEqual(child_env['LD_LIBRARY_PATH'],
                             '/data/data/com.termux/files/usr/lib:/work/runtime/runtime-libs/lib')

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_clangxx_override_injects_float_header_at_final_compiler_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / 'prefix'
            prefix_bin = prefix / 'bin'
            prefix_bin.mkdir(parents=True)
            log = root / 'clangxx-args'
            original = prefix_bin / 'clang++'
            original.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$@" > {shlex.quote(str(log))}\n',
                encoding='utf-8')
            original.chmod(0o755)
            MODULE['install_builder_clangxx_override'](str(prefix))
            result = subprocess.run(
                [str(prefix_bin / 'clang++'), '-c', 'source.cc'],
                capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            self.assertTrue((prefix_bin / 'clang++.hermes-real').is_file())
            self.assertIn('--driver-mode=g++\n-include\nfloat.h\n-DFLT_MAX=__FLT_MAX__\n-DFLT_MIN=__FLT_MIN__\n-DDBL_MAX=__DBL_MAX__\n-DDBL_MIN=__DBL_MIN__\n-c\nsource.cc\n',
                          log.read_text(encoding='utf-8'))

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_ndk_clang_override_injects_float_header_at_final_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ndk_bin = (root / 'lib/android-ndk-r30/toolchains/llvm/prebuilt/'
                       'linux-x86_64/bin')
            ndk_bin.mkdir(parents=True)
            log = root / 'ndk-clang-args'
            original = ndk_bin / 'clang'
            original.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$@" > {shlex.quote(str(log))}\n',
                encoding='utf-8')
            original.chmod(0o755)
            MODULE['install_ndk_clang_override'](str(root / 'lib'), 'android-ndk-r30')
            result = subprocess.run(
                [str(ndk_bin / 'clang'), '-c', 'source.c'],
                capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            self.assertTrue((ndk_bin / 'clang.hermes-real').is_file())
            self.assertIn('-include\nfloat.h\n-DFLT_MAX=__FLT_MAX__\n-DFLT_MIN=__FLT_MIN__\n-DDBL_MAX=__DBL_MAX__\n-DDBL_MIN=__DBL_MIN__\n-c\nsource.c\n',
                          log.read_text(encoding='utf-8'))

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_ndk_clangxx_override_injects_float_header_at_final_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ndk_bin = (root / 'lib/android-ndk-r30/toolchains/llvm/prebuilt/'
                       'linux-x86_64/bin')
            ndk_bin.mkdir(parents=True)
            log = root / 'ndk-clangxx-args'
            original = ndk_bin / 'clang++'
            original.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$@" > {shlex.quote(str(log))}\n',
                encoding='utf-8')
            original.chmod(0o755)
            MODULE['install_ndk_clangxx_override'](str(root / 'lib'), 'android-ndk-r30')
            result = subprocess.run(
                [str(ndk_bin / 'clang++'), '-c', 'source.cc'],
                capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            self.assertTrue((ndk_bin / 'clang++.hermes-real').is_file())
            self.assertIn('--driver-mode=g++\n-include\nfloat.h\n-DFLT_MAX=__FLT_MAX__\n-DFLT_MIN=__FLT_MIN__\n-DDBL_MAX=__DBL_MAX__\n-DDBL_MIN=__DBL_MIN__\n-c\nsource.cc\n',
                          log.read_text(encoding='utf-8'))

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_build_packages_installs_ndk_clangxx_override(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix_bin = root / 'prefix/bin'
            prefix_bin.mkdir(parents=True)
            prefix_clangxx = prefix_bin / 'clang++'
            prefix_clangxx.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
            prefix_clangxx.chmod(0o755)
            ndk_bin = (root / 'home/lib/android-ndk-r30/toolchains/llvm/prebuilt/'
                       'linux-x86_64/bin')
            ndk_bin.mkdir(parents=True)
            ndk_clangxx = ndk_bin / 'clang++'
            ndk_clangxx.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
            ndk_clangxx.chmod(0o755)
            ndk_clang = ndk_bin / 'clang'
            ndk_clang.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
            ndk_clang.chmod(0o755)
            with mock.patch.dict(os.environ, {
                    'PREFIX': str(root / 'prefix'), 'HOME': str(root / 'home')},
                    clear=False):
                with mock.patch.object(MODULE['subprocess'], 'run'):
                    MODULE['build_packages'](
                        root / 'builder', root / 'output', [],
                        {'jobs': 2, 'format': 'debian', 'library': 'bionic',
                         'ndk': {'directory': 'android-ndk-r30'}})
            self.assertTrue((ndk_bin / 'clang++.hermes-real').is_file())
            self.assertIn('set -- -include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__ "$@"',
                          ndk_clangxx.read_text(encoding='utf-8'))
            self.assertTrue((ndk_bin / 'clang.hermes-real').is_file())
            self.assertIn('set -- -include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__ "$@"',
                          ndk_clang.read_text(encoding='utf-8'))

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_build_packages_installs_final_clangxx_override(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / 'prefix'
            prefix_bin = prefix / 'bin'
            prefix_bin.mkdir(parents=True)
            original = prefix_bin / 'clang++'
            original.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
            original.chmod(0o755)
            with mock.patch.dict(os.environ, {'PREFIX': str(prefix)}, clear=False):
                with mock.patch.object(MODULE['subprocess'], 'run'):
                    MODULE['build_packages'](
                        root / 'builder', root / 'output', [],
                        {'jobs': 2, 'format': 'debian', 'library': 'bionic'})
            self.assertTrue((prefix_bin / 'clang++.hermes-real').is_file())
            self.assertIn('set -- -include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__ "$@"',
                          (prefix_bin / 'clang++').read_text(encoding='utf-8'))

    def test_codec_receipt_records_force_rebuild_flag(self):
        source = Path(__file__).with_name('codec_build.py').read_text(encoding='utf-8')
        receipt_command = source.split("'command':", 1)[1].split('}),', 1)[0]
        self.assertIn("'-f'", receipt_command)
        self.assertNotIn("'-F'", receipt_command)

    def test_builder_host_tools_emulate_overlay_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            tool_dir = MODULE['create_builder_host_tools'](Path(directory), '/data/data/com.termux/files/usr')
            mountpoint = (tool_dir / 'mountpoint').read_text(encoding='utf-8')
            overlay = (tool_dir / 'fuse-overlayfs').read_text(encoding='utf-8')
            mover = (tool_dir / 'mv').read_text(encoding='utf-8')
            copier = (tool_dir / 'cp').read_text(encoding='utf-8')
            unzipper = (tool_dir / 'unzip').read_text(encoding='utf-8')
        self.assertIn('.hermes-overlay-emulated', mountpoint)
        self.assertIn('/data/data/com.termux/files/usr/bin/mountpoint', mountpoint)
        self.assertIn('cp -a "$lower"/. "$target"/', overlay)
        self.assertIn(': > "$target/.hermes-overlay-emulated"', overlay)
        self.assertIn('--target=$triplet$api', overlay)
        self.assertIn('target/bin/cp', overlay)
        self.assertIn('HERMES_HOST_TOOLS', overlay)
        self.assertIn('write_cross "$triplet$api-clang"', overlay)
        self.assertIn('case \\"\\$0\\" in *-cpp|cpp)', overlay)
        self.assertIn('if [ "$compiler" = clang++ ]; then', overlay)
        self.assertIn('-include float.h', overlay)
        self.assertIn('write_cpp "$triplet-cpp"', overlay)
        self.assertIn('/data/data/com.termux/files/usr/bin/termux-elf-cleaner', mover)
        self.assertIn('*/termux-elf-cleaner', mover)
        self.assertIn('*/cmake-4.5.2', mover)
        self.assertIn('/data/data/com.termux/files/usr/bin/cmake', mover)
        self.assertIn('target=${base%-clang++}', copier)
        self.assertIn('target=${base%-cpp}', copier)
        self.assertIn('set -- -include float.h', copier)
        self.assertIn('set -- -E', copier)
        self.assertIn('cp_delegate=', mover)
        self.assertIn('cp.hermes-real', mover)
        self.assertIn('cp_delegate=', copier)
        self.assertIn('cp.hermes-real', copier)
        self.assertIn('/data/data/com.termux/files/usr/bin/cp', copier)
        self.assertIn('/data/data/com.termux/files/usr/bin/ninja', unzipper)

    def test_build_packages_masks_android_kernel_for_host_build(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(MODULE['subprocess'], 'run') as run:
                MODULE['build_packages'](
                    root / 'builder', root / 'output', [],
                    {'jobs': 2, 'format': 'debian', 'library': 'bionic'})
            env = run.call_args.kwargs['env']
            tool_dir = Path(env['PATH'].split(os.pathsep, 1)[0])
            uname = tool_dir / 'uname'
            self.assertTrue(uname.is_file())
            script = uname.read_text(encoding='utf-8')
            self.assertIn('GNU/Linux', script)
            self.assertIn('/data/data/com.termux/files/usr/bin/uname', script)
            if os.name == 'posix':
                result = subprocess.run([str(uname), '-o'], capture_output=True, text=True, check=False)
                self.assertEqual((result.returncode, result.stdout), (0, 'GNU/Linux\n'), result.stderr)

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_host_cp_delegates_to_preserved_cp_after_overlay_install(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / 'prefix'
            prefix_bin = prefix / 'bin'
            prefix_bin.mkdir(parents=True)
            original = prefix_bin / 'cp'
            original.write_text('#!/bin/sh\nexec /bin/cp "$@"\n', encoding='utf-8')
            original.chmod(0o755)
            tool_dir = MODULE['create_builder_host_tools'](root, str(prefix))
            lower = root / 'lower'
            lower.mkdir()
            environment = dict(os.environ)
            environment['PATH'] = str(tool_dir) + os.pathsep + environment.get('PATH', '')
            environment['TERMUX_PREFIX'] = str(prefix)
            environment['HERMES_HOST_TOOLS'] = str(tool_dir)
            overlay = subprocess.run(
                [str(tool_dir / 'fuse-overlayfs'), str(prefix), f'lowerdir={lower}'],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((overlay.returncode, overlay.stderr), (0, ''), overlay.stdout)
            self.assertTrue((prefix_bin / 'cp.hermes-real').is_file())
            self.assertNotEqual((prefix_bin / 'cp').read_bytes(),
                                (prefix_bin / 'cp.hermes-real').read_bytes())
            source = root / 'source'
            destination = root / 'destination'
            source.write_bytes(b'preserve this byte stream\n')
            result = subprocess.run(
                [str(tool_dir / 'cp'), str(source), str(destination)],
                capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual((result.returncode, destination.read_bytes()),
                             (0, source.read_bytes()), result.stderr)

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_overlay_copies_cp_into_distinct_toolchain_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / 'prefix'
            prefix_bin = prefix / 'bin'
            prefix_bin.mkdir(parents=True)
            original = prefix_bin / 'cp'
            original.write_text('#!/bin/sh\nexec /bin/cp "$@"\n', encoding='utf-8')
            original.chmod(0o755)
            tool_dir = MODULE['create_builder_host_tools'](root, str(prefix))
            lower = root / 'lower'
            (lower / 'bin').mkdir(parents=True)
            target = root / 'toolchain'
            environment = dict(os.environ)
            environment['PATH'] = str(tool_dir) + os.pathsep + environment.get('PATH', '')
            environment['TERMUX_PREFIX'] = str(prefix)
            environment['HERMES_HOST_TOOLS'] = str(tool_dir)
            overlay = subprocess.run(
                [str(tool_dir / 'fuse-overlayfs'), str(target), f'lowerdir={lower}'],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((overlay.returncode, overlay.stderr), (0, ''), overlay.stdout)
            self.assertTrue((target / 'bin/cp').is_file())
            self.assertFalse((target / 'bin/cp.hermes-real').exists())
            source = root / 'source'
            destination = root / 'destination'
            source.write_bytes(b'distinct target delegate\n')
            result = subprocess.run(
                [str(target / 'bin/cp'), str(source), str(destination)],
                capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual((result.returncode, destination.read_bytes()),
                             (0, source.read_bytes()), result.stderr)

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_overlay_replaces_cached_prefix_cp_for_distinct_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / 'prefix'
            prefix_bin = prefix / 'bin'
            prefix_bin.mkdir(parents=True)
            original = prefix_bin / 'cp'
            original.write_text('#!/bin/sh\nexec /bin/cp "$@"\n', encoding='utf-8')
            original.chmod(0o755)
            original_rm = prefix_bin / 'rm'
            original_rm.write_text('#!/bin/sh\nexec /bin/rm "$@"\n', encoding='utf-8')
            original_rm.chmod(0o755)
            tool_dir = MODULE['create_builder_host_tools'](root, str(prefix))
            lower = root / 'lower'
            (lower / 'bin').mkdir(parents=True)
            target = root / 'toolchain'
            source = root / 'compiler-source'
            destination = target / 'bin/aarch64-linux-android-clang++'
            source.write_text('original compiler bytes\n', encoding='utf-8')
            script = '\n'.join([
                'set -eu',
                f'export PATH={shlex.quote(str(prefix_bin))}:$PATH',
                f'cp {shlex.quote(str(source))} {shlex.quote(str(root / "cached-copy"))}',
                f'{shlex.quote(str(tool_dir / "fuse-overlayfs"))} '
                f'{shlex.quote(str(target))} lowerdir={shlex.quote(str(lower))}',
                f'export PATH={shlex.quote(str(target / "bin"))}:$PATH',
                f'cp {shlex.quote(str(source))} {shlex.quote(str(destination))}',
            ])
            environment = dict(os.environ)
            environment['TERMUX_PREFIX'] = str(prefix)
            environment['HERMES_HOST_TOOLS'] = str(tool_dir)
            result = subprocess.run(
                ['bash', '-c', script], capture_output=True, text=True,
                timeout=3, check=False, env=environment)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            self.assertIn('set -- -include float.h -DFLT_MAX=__FLT_MAX__ -DFLT_MIN=__FLT_MIN__ -DDBL_MAX=__DBL_MAX__ -DDBL_MIN=__DBL_MIN__ "$@"',
                          destination.read_text(encoding='utf-8'))

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_generated_clangxx_wrapper_injects_float_header(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / 'prefix'
            prefix_bin = prefix / 'bin'
            prefix_bin.mkdir(parents=True)
            original_cp = prefix_bin / 'cp'
            original_cp.write_text('#!/bin/sh\nexec /bin/cp "$@"\n', encoding='utf-8')
            original_cp.chmod(0o755)
            log = root / 'clangxx-args'
            fake_clangxx = prefix_bin / 'clang++'
            fake_clangxx.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$@" > {shlex.quote(str(log))}\n',
                encoding='utf-8')
            fake_clangxx.chmod(0o755)
            fake_clang = prefix_bin / 'clang'
            fake_clang.write_bytes(fake_clangxx.read_bytes())
            fake_clang.chmod(0o755)
            tool_dir = MODULE['create_builder_host_tools'](root, str(prefix))
            lower = root / 'lower'
            (lower / 'bin').mkdir(parents=True)
            target = root / 'toolchain'
            environment = dict(os.environ)
            environment['PATH'] = str(tool_dir) + os.pathsep + environment.get('PATH', '')
            environment['TERMUX_PREFIX'] = str(prefix)
            environment['HERMES_HOST_TOOLS'] = str(tool_dir)
            overlay = subprocess.run(
                [str(tool_dir / 'fuse-overlayfs'), str(target), f'lowerdir={lower}'],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((overlay.returncode, overlay.stderr), (0, ''), overlay.stdout)
            wrapper = target / 'bin/aarch64-linux-android24-clang++'
            result = subprocess.run(
                [str(wrapper), '-c', 'source.cc'],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            self.assertIn('-include\nfloat.h\n', log.read_text(encoding='utf-8'))
            self.assertIn('-DFLT_MAX=__FLT_MAX__\n-DFLT_MIN=__FLT_MIN__\n-DDBL_MAX=__DBL_MAX__\n-DDBL_MIN=__DBL_MIN__\n', log.read_text(encoding='utf-8'))

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_generated_clangxx_wrapper_prefers_saved_real_compiler(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / 'prefix'
            prefix_bin = prefix / 'bin'
            prefix_bin.mkdir(parents=True)
            original_cp = prefix_bin / 'cp'
            original_cp.write_text('#!/bin/sh\nexec /bin/cp "$@"\n', encoding='utf-8')
            original_cp.chmod(0o755)
            prefix_log = root / 'prefix-args'
            real_log = root / 'real-args'
            fake_clangxx = prefix_bin / 'clang++'
            fake_clangxx.write_text(
                f'#!/bin/sh\nprintf "prefix\\n" > {shlex.quote(str(prefix_log))}\n',
                encoding='utf-8')
            fake_clangxx.chmod(0o755)
            real_clangxx = prefix_bin / 'clang++.hermes-real'
            real_clangxx.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$@" > {shlex.quote(str(real_log))}\n',
                encoding='utf-8')
            real_clangxx.chmod(0o755)
            tool_dir = MODULE['create_builder_host_tools'](root, str(prefix))
            lower = root / 'lower'
            (lower / 'bin').mkdir(parents=True)
            target = root / 'toolchain'
            environment = dict(os.environ)
            environment['TERMUX_PREFIX'] = str(prefix)
            environment['HERMES_HOST_TOOLS'] = str(tool_dir)
            overlay = subprocess.run(
                [str(tool_dir / 'fuse-overlayfs'), str(target), f'lowerdir={lower}'],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((overlay.returncode, overlay.stderr), (0, ''), overlay.stdout)
            result = subprocess.run(
                [str(target / 'bin/aarch64-linux-android24-clang++'), '-c', 'source.cc'],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            self.assertIn('-include\nfloat.h\n', real_log.read_text(encoding='utf-8'))
            self.assertIn('-DFLT_MAX=__FLT_MAX__\n-DFLT_MIN=__FLT_MIN__\n-DDBL_MAX=__DBL_MAX__\n-DDBL_MIN=__DBL_MIN__\n', real_log.read_text(encoding='utf-8'))
            self.assertFalse(prefix_log.exists())

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_cp_interceptor_generates_clangxx_wrapper_with_float_header(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / 'prefix'
            prefix_bin = prefix / 'bin'
            prefix_bin.mkdir(parents=True)
            original_cp = prefix_bin / 'cp'
            original_cp.write_text('#!/bin/sh\nexec /bin/cp "$@"\n', encoding='utf-8')
            original_cp.chmod(0o755)
            original_rm = prefix_bin / 'rm'
            original_rm.write_text('#!/bin/sh\nexec /bin/rm "$@"\n', encoding='utf-8')
            original_rm.chmod(0o755)
            log = root / 'clangxx-args'
            fake_clangxx = prefix_bin / 'clang++'
            fake_clangxx.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$@" > {shlex.quote(str(log))}\n',
                encoding='utf-8')
            fake_clangxx.chmod(0o755)
            tool_dir = MODULE['create_builder_host_tools'](root, str(prefix))
            lower = root / 'lower'
            (lower / 'bin').mkdir(parents=True)
            target = root / 'toolchain'
            environment = dict(os.environ)
            environment['PATH'] = str(tool_dir) + os.pathsep + environment.get('PATH', '')
            environment['TERMUX_PREFIX'] = str(prefix)
            environment['HERMES_HOST_TOOLS'] = str(tool_dir)
            overlay = subprocess.run(
                [str(tool_dir / 'fuse-overlayfs'), str(target), f'lowerdir={lower}'],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((overlay.returncode, overlay.stderr), (0, ''), overlay.stdout)
            source = root / 'compiler-source'
            source.write_text('original compiler bytes\n', encoding='utf-8')
            destination = target / 'bin/aarch64-linux-android-clang++'
            copied = subprocess.run(
                [str(target / 'bin/cp'), '-L', str(source), str(destination)],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((copied.returncode, copied.stderr), (0, ''), copied.stdout)
            result = subprocess.run(
                [str(destination), '-c', 'source.cc'],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            self.assertIn('-include\nfloat.h\n', log.read_text(encoding='utf-8'))
            self.assertIn('-DFLT_MAX=__FLT_MAX__\n-DFLT_MIN=__FLT_MIN__\n-DDBL_MAX=__DBL_MAX__\n-DDBL_MIN=__DBL_MIN__\n', log.read_text(encoding='utf-8'))

    @unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
    def test_cp_interceptor_prefers_saved_real_compiler(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / 'prefix'
            prefix_bin = prefix / 'bin'
            prefix_bin.mkdir(parents=True)
            original_cp = prefix_bin / 'cp'
            original_cp.write_text('#!/bin/sh\nexec /bin/cp "$@"\n', encoding='utf-8')
            original_cp.chmod(0o755)
            original_rm = prefix_bin / 'rm'
            original_rm.write_text('#!/bin/sh\nexec /bin/rm "$@"\n', encoding='utf-8')
            original_rm.chmod(0o755)
            prefix_log = root / 'prefix-args'
            real_log = root / 'real-args'
            fake_clangxx = prefix_bin / 'clang++'
            fake_clangxx.write_text(
                f'#!/bin/sh\nprintf "prefix\\n" > {shlex.quote(str(prefix_log))}\n',
                encoding='utf-8')
            fake_clangxx.chmod(0o755)
            real_clangxx = prefix_bin / 'clang++.hermes-real'
            real_clangxx.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$@" > {shlex.quote(str(real_log))}\n',
                encoding='utf-8')
            real_clangxx.chmod(0o755)
            tool_dir = MODULE['create_builder_host_tools'](root, str(prefix))
            lower = root / 'lower'
            (lower / 'bin').mkdir(parents=True)
            target = root / 'toolchain'
            environment = dict(os.environ)
            environment['PATH'] = str(tool_dir) + os.pathsep + environment.get('PATH', '')
            environment['TERMUX_PREFIX'] = str(prefix)
            environment['HERMES_HOST_TOOLS'] = str(tool_dir)
            overlay = subprocess.run(
                [str(tool_dir / 'fuse-overlayfs'), str(target), f'lowerdir={lower}'],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((overlay.returncode, overlay.stderr), (0, ''), overlay.stdout)
            source = root / 'compiler-source'
            source.write_text('original compiler bytes\n', encoding='utf-8')
            destination = target / 'bin/aarch64-linux-android-clang++'
            copied = subprocess.run(
                [str(target / 'bin/cp'), '-L', str(source), str(destination)],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((copied.returncode, copied.stderr), (0, ''), copied.stdout)
            result = subprocess.run(
                [str(destination), '-c', 'source.cc'],
                capture_output=True, text=True, timeout=3, check=False, env=environment)
            self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)
            self.assertIn('-include\nfloat.h\n', real_log.read_text(encoding='utf-8'))
            self.assertIn('-DFLT_MAX=__FLT_MAX__\n-DFLT_MIN=__FLT_MIN__\n-DDBL_MAX=__DBL_MAX__\n-DDBL_MIN=__DBL_MIN__\n', real_log.read_text(encoding='utf-8'))
            self.assertFalse(prefix_log.exists())

    def test_build_packages_wraps_dependency_tar_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / 'prefix'
            (prefix / 'bin').mkdir(parents=True)
            (prefix / 'bin/tar').write_text('#!/bin/sh\n', encoding='utf-8')
            with mock.patch.dict(os.environ, {'PREFIX': str(prefix)}, clear=False):
                with mock.patch.object(MODULE['subprocess'], 'run') as run:
                    MODULE['build_packages'](
                        root / 'builder', root / 'output', [],
                        {'jobs': 2, 'format': 'debian', 'library': 'bionic'})
            tar = prefix / 'bin/tar'
            script = tar.read_text(encoding='utf-8')
            self.assertIn('''--no-same-owner --no-same-permissions --no-overwrite-dir --transform='s#^.$#data#' -xJ -C "$stage"''', script)
            self.assertIn('case "$operation" in', script)
            self.assertIn('tar_operation="-$operation"', script)
            self.assertIn('--no-same-owner --no-same-permissions "$tar_operation" "$@"', script)
            self.assertIn('/tar-stage/.termux-tar-stage-$$', script)
            self.assertIn('cp -R -n --no-preserve=mode,ownership', script)
            self.assertTrue((prefix / 'bin/tar.hermes-real').is_file())

    def test_build_packages_forces_requested_packages_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(MODULE['subprocess'], 'run') as run:
                MODULE['build_packages'](
                    root / 'builder', root / 'output', [],
                    {'jobs': 2, 'format': 'debian', 'library': 'bionic'})
            self.assertIn('-f', run.call_args.args[0])
            self.assertNotIn('-F', run.call_args.args[0])

    def test_codec_environment_installs_bison_and_flex_for_doxygen(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        install = script.split('apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \\\n', 1)[1].split('ln -sf', 1)[0]
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        for tool in ('bison', 'flex'):
            self.assertRegex(install, rf'(?m)\b{tool}\b')
            self.assertRegex(inventory, rf'(?m)\b{tool}\b')

    def test_codec_environment_installs_cargo_c_and_file(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        install = script.split('apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \\\n', 1)[1].split('ln -sf', 1)[0]
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        for package in ('cargo-c', 'file'):
            self.assertRegex(install, rf'(?m)\b{package}\b')
            self.assertRegex(inventory, rf'(?m)\b{package}\b')

    def test_codec_builder_pins_pythonhome_to_staged_runtime(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        self.assertIn('export PATH="$PYROOT/bin:$PATH"', script)
        self.assertIn('run_pinned_python() {', script)
        self.assertIn('env PYTHONHOME="$PYROOT"', script)
        self.assertNotIn('export PYTHONHOME=', script)
        self.assertNotIn('export LD_LIBRARY_PATH=', script)
        self.assertNotIn('export PYTHONPATH=/work/buildtools', script)
        self.assertIn('export PYTHONNOUSERSITE=1', script)

    def test_codec_environment_installs_python_pip_for_termux_postinst(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        install = script.split('apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \\\n', 1)[1].split('ln -sf', 1)[0]
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        self.assertIn('python-pip', install)
        self.assertIn('python-pip', inventory)

    def test_codec_environment_enables_termux_exec_for_on_device_builder(self):
        script = Path(__file__).with_name('codec.sh').read_text(encoding='utf-8')
        install = script.split('apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \\\n', 1)[1].split('ln -sf', 1)[0]
        inventory = script.split("dpkg-query -W -f=", 1)[1].split("| sort", 1)[0]
        self.assertRegex(install, r'(?m)\btermux-exec\b')
        self.assertRegex(inventory, r'(?m)\btermux-exec\b')
        self.assertIn('export LD_PRELOAD="$PREFIX/lib/libtermux-exec.so', script)


if __name__ == '__main__':
    unittest.main()
