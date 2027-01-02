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
    libc++ clang rust make git binutils pkg-config openssl patchelf jq termux-exec gnupg python-pip cargo-c file openjdk-21 \
    cmake ninja autoconf automake bison flex libtool unzip curl util-linux termux-elf-cleaner
# The sealed container pre-populates a real writable /bin/sh before this script.
# Do not symlink it back to the Termux prefix: the image prefix may point back
# to /bin, which would create a shell loop.
export LD_PRELOAD="$PREFIX/lib/libtermux-exec.so${LD_PRELOAD:+:$LD_PRELOAD}"
mkdir -p "$PREFIX/tmp"
export HOME=/work/codec-home HERMES_HOME=/work/codec-home/hermes
export CARGO_BUILD_JOBS=1 MAKEFLAGS=-j1 ANDROID_API_LEVEL=24 CARGO_NET_RETRY=5
export TERMUX_PKG_MAKE_PROCESSES=2
export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_OPT_LEVEL=1
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
NDK_SPEC=$(jq -er -r '
    .ndk
    | select(type == "object")
    | select((.url | type) == "string" and
             (.url | startswith("https://dl.google.com/android/repository/")))
    | select((.sha256 | type) == "string" and
             (.sha256 | test("^[0-9a-f]{64}$")))
    | select((.size | type) == "number")
    | select(.size > 0 and (.size | floor) == .size)
    | select((.archive | type) == "string" and
             (.archive | test("^android-ndk-r[0-9]+-linux[.]zip$")))
    | select((.directory | type) == "string" and
             (.directory | test("^android-ndk-r[0-9]+$")))
    | select((.archive | sub("-linux[.]zip$"; "")) == .directory)
    | [.url, .sha256, (.size | tostring), .archive, .directory] | @tsv
' /recipe/policy/termux-codec-build.json)
IFS=$'\t' read -r NDK_URL NDK_SHA256 NDK_SIZE NDK_ARCHIVE NDK_DIR <<< "$NDK_SPEC"
NDK_ARCHIVE=/work/codec-cache/$NDK_ARCHIVE
NDK_CACHE_OK=false
if [[ -f "$NDK_ARCHIVE" && ! -L "$NDK_ARCHIVE" \
        && "$(wc -c < "$NDK_ARCHIVE" | tr -d '[:space:]')" = "$NDK_SIZE" ]] \
        && printf '%s  %s\n' "$NDK_SHA256" "$NDK_ARCHIVE" | sha256sum -c - >/dev/null 2>&1; then
    NDK_CACHE_OK=true
fi
if [[ "$NDK_CACHE_OK" != true ]]; then
    rm -f "$NDK_ARCHIVE"
    curl --fail --location --proto '=https' --tlsv1.2 --retry 4 \
        --output "$NDK_ARCHIVE" "$NDK_URL"
fi
test "$(wc -c < "$NDK_ARCHIVE" | tr -d '[:space:]')" = "$NDK_SIZE"
printf '%s  %s\n' "$NDK_SHA256" "$NDK_ARCHIVE" | sha256sum -c -
mkdir -p "$HOME/lib"
if [[ -L "$HOME/lib/$NDK_DIR" ]]; then
    rm -f "$HOME/lib/$NDK_DIR"
fi
rm -rf "$HOME/lib/$NDK_DIR"
unzip -q "$NDK_ARCHIVE" -d "$HOME/lib"
test -d "$HOME/lib/$NDK_DIR"
test -f "$HOME/lib/$NDK_DIR/source.properties"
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
    libc++ clang rust make git binutils pkg-config openssl patchelf jq termux-exec gnupg python-pip cargo-c file openjdk-21 cmake ninja autoconf automake bison flex libtool unzip curl util-linux termux-elf-cleaner \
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
