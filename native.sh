#!/usr/bin/env bash
# Runs as Termux uid 1000, not as the runner's glibc Python.
set -euo pipefail
cd /work
[[ $# == 2 && $(id -u) == 1000 && -f origin.json ]]
mkdir native build-home
export PREFIX=/data/data/com.termux/files/usr
export DEBIAN_FRONTEND=noninteractive
printf 'deb https://packages.termux.dev/apt/termux-main stable main\n' > "$PREFIX/etc/apt/sources.list"
rm -f "$PREFIX/etc/apt/sources.list.d/"*.list
apt-get -o Acquire::Retries=4 update
apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \
    libc++ clang rust make git binutils pkg-config libheif maturin openssl patchelf
ln -sf "$PREFIX/bin/sh" /bin/sh
mkdir -p "$PREFIX/tmp"
export HOME=/work/build-home HERMES_HOME=/work/build-home/hermes
export CARGO_BUILD_JOBS=1 MAKEFLAGS=-j1 ANDROID_API_LEVEL=24 CARGO_NET_RETRY=5
export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_OPT_LEVEL=1
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export CARGO_TARGET_DIR=/work/target
PYROOT=/work/runtime/tools/python$PREFIX
PY=$PYROOT/bin/python3.14
export PYO3_PYTHON=$PY
export LDFLAGS="-L$PYROOT/lib -L/work/runtime/runtime-libs/lib" CFLAGS="-I$PYROOT/include/python3.14 -I$PREFIX/include"
export RUSTFLAGS="-L$PYROOT/lib" CC=clang CXX=clang++
export PYTHONPATH=/work/buildtools
export PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
rustc -vV
clang --version
maturin --version
rustc -vV | grep -Fx 'host: aarch64-linux-android'
export LD_LIBRARY_PATH="$PYROOT/lib:$PREFIX/lib:/work/runtime/runtime-libs/lib"
"$PY" -I -B -c 'import sys,os; sys.exit(not (sys.platform=="android" and os.uname().machine=="aarch64" and sys.version_info[:3]==(3,14,6)))'
for src in sources/pydantic_core-* sources/firecrawl_anydoc-*; do
    echo "== build $src on Bionic =="
    (cd "$src" && maturin build --release --locked --interpreter "$PY" --out /work/native)
done
for src in sources/pillow_heif-* sources/psutil; do
    echo "== build $src on Bionic =="
    (cd "$src" && "$PY" -c 'from setuptools.build_meta import build_wheel; print(build_wheel("/work/native"))')
done
shopt -s nullglob
for file in native/*-linux_aarch64.whl; do
    [[ ! -e ${file%-linux_aarch64.whl}-android_24_arm64_v8a.whl ]]
    "$PY" retag_wheel.py "$file"
done
# The second phase installs only the frozen wheels; never hand off runtime/.
"$PY" -I -B /recipe/ci/native.py "$1" "$2"
