#!/usr/bin/env bash
# Build the locked Termux codec closure in a separate sealed phase.
set -euo pipefail
cd /work
[[ $# == 2 && $(id -u) == 1000 && -f origin.json ]]
mkdir -p codec codec-cache codec-home codec-output termux-packages
export PREFIX=/data/data/com.termux/files/usr
export DEBIAN_FRONTEND=noninteractive
export PATH="$PREFIX/bin:$PATH"
printf 'deb https://packages.termux.dev/apt/termux-main stable main\n' > "$PREFIX/etc/apt/sources.list"
rm -f "$PREFIX/etc/apt/sources.list.d/"*.list
apt-get -o Acquire::Retries=4 update
apt-get -o Acquire::Retries=4 -o Dpkg::Options::=--force-confnew install -y --no-install-recommends \
    libc++ clang rust make git binutils pkg-config openssl patchelf jq termux-exec gnupg python-pip cargo-c file \
    cmake ninja autoconf automake bison flex libtool
ln -sf "$PREFIX/bin/sh" /bin/sh
export LD_PRELOAD="$PREFIX/lib/libtermux-exec.so${LD_PRELOAD:+:$LD_PRELOAD}"
mkdir -p "$PREFIX/tmp"
export HOME=/work/codec-home HERMES_HOME=/work/codec-home/hermes
export CARGO_BUILD_JOBS=1 MAKEFLAGS=-j1 ANDROID_API_LEVEL=24 CARGO_NET_RETRY=5
export TERMUX_PKG_MAKE_PROCESSES=2
export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_OPT_LEVEL=1
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
PYROOT=/work/runtime/tools/python$PREFIX
PY=$PYROOT/bin/python3.14
export PATH="$PYROOT/bin:$PATH"
run_pinned_python() {
    env PYTHONHOME="$PYROOT" \
        LD_LIBRARY_PATH="$PYROOT/lib:$PREFIX/lib:/work/runtime/runtime-libs/lib" \
        "$PY" "$@"
}
export LDFLAGS="-L$PYROOT/lib -L/work/runtime/runtime-libs/lib" CFLAGS="-I$PYROOT/include/python3.14 -I$PREFIX/include"
export RUSTFLAGS="-L$PYROOT/lib" CC=clang CXX=clang++
export PYTHONDONTWRITEBYTECODE=1
export PYTHONNOUSERSITE=1
run_pinned_python -I -B -c 'import sys,os; sys.exit(not (sys.platform=="android" and os.uname().machine=="aarch64" and sys.version_info[:3]==(3,14,6)))'
read -r BUILDER_REPO BUILDER_COMMIT BUILDER_TREE < <(run_pinned_python -I -B -c \
    'import json; p=json.load(open("/recipe/policy/termux-codec-build.json")); print(p["repository"], p["commit"], p["tree"])')
git clone --depth=1 "$BUILDER_REPO" /work/termux-packages
git -C /work/termux-packages fetch --depth=1 origin "$BUILDER_COMMIT"
git -C /work/termux-packages checkout --detach "$BUILDER_COMMIT"
test "$(git -C /work/termux-packages rev-parse HEAD^{tree})" = "$BUILDER_TREE"
{
  printf '{"schema":1,"packages":['
  dpkg-query -W -f='{"name":"${binary:Package}","version":"${Version}"}\n' \
    libc++ clang rust make git binutils pkg-config openssl patchelf jq termux-exec gnupg python-pip cargo-c file cmake ninja autoconf automake bison flex libtool \
    | sort | paste -sd, -
  printf '],"rust":"'
  rustc -vV | tr '\n' ';' | sed 's/"/\\"/g'
  printf '","clang":"'
  clang --version | head -n 1 | sed 's/"/\\"/g'
  printf '"}\n'
} > /work/codec-environment.json
run_pinned_python -I -B /recipe/codec_build.py build \
    --source /work/source-provenance \
    --builder /work/termux-packages \
    --cache /work/termux-packages/_cache \
    --materials /work/materials \
    --output /work/codec-output \
    --bundle /work/codec/codec-bundle.tar \
    --receipt /work/codec/codec-build.json \
    --environment /work/codec-environment.json \
    --head "$1" --inputs "$2"
run_pinned_python -I -B /recipe/codec_build.py overlay --root /work/runtime --codec /work/codec
