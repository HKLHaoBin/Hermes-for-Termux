#!/usr/bin/env bash
set -euo pipefail

# Build a Termux .deb from an assembled hermes-for-termux tree.
#
# Usage: build-deb.sh <assembled-tree-dir> <output-deb-path> [revision]
#   assembled-tree-dir : tree containing hermes-ft, app/, venv/, bin/node,
#                        dist-webapp/, build.json
#   output-deb-path    : destination .deb path
#   revision           : package Version (default 1.0.8-1)

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  echo "usage: $0 <assembled-tree-dir> <output-deb-path> [revision]" >&2
  exit 2
fi

SRC_TREE=$1
OUT_DEB=$2
REVISION=${3:-1.0.8-1}

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
CONTROL_TEMPLATE="$SCRIPT_DIR/control.template"
NOTICE=THIRD-PARTY-NOTICES.txt
NOTICE_SHA256=c13bae2c2d2ed912d98f1ce9a68d5bb7fead0f582d3533dc04deaadc3eac9020
PREFIX_REL="data/data/com.termux/files/usr"
LIB_REL="$PREFIX_REL/lib/hermes-for-termux"

fail() {
  echo "build-deb: error: $*" >&2
  exit 1
}

[ -d "$SRC_TREE" ] || fail "assembled tree not found: $SRC_TREE"
[ -f "$CONTROL_TEMPLATE" ] || fail "control template not found: $CONTROL_TEMPLATE"
command -v dpkg-deb >/dev/null 2>&1 || fail "dpkg-deb not found in PATH"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum not found in PATH"

# --- Verify assembled tree contents (fail hard) ---
for required in hermes-ft app venv bin/node dist-webapp build.json; do
  [ -e "$SRC_TREE/$required" ] || fail "assembled tree missing required entry: $required"
done
[ -d "$SRC_TREE/app" ] || fail "assembled tree entry is not a directory: app"
[ -d "$SRC_TREE/venv" ] || fail "assembled tree entry is not a directory: venv"
[ -d "$SRC_TREE/dist-webapp" ] || fail "assembled tree entry is not a directory: dist-webapp"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

PKG_ROOT="$STAGE/pkg"
DATA_ROOT="$PKG_ROOT/$PREFIX_REL"
LIB_ROOT="$PKG_ROOT/$LIB_REL"

mkdir -p "$PKG_ROOT/DEBIAN" "$DATA_ROOT/bin" "$LIB_ROOT"

# --- Stage the whole assembled tree, flattened into lib/hermes-for-termux/ ---
cp -a "$SRC_TREE/." "$LIB_ROOT/"

# --- Wrapper $PREFIX/bin/hermes-ft (exactly two lines, mode 0755) ---
cat > "$DATA_ROOT/bin/hermes-ft" <<'WRAPPER'
#!/data/data/com.termux/files/usr/bin/sh
exec /data/data/com.termux/files/usr/lib/hermes-for-termux/hermes-ft "$@"
WRAPPER
chmod 0755 "$DATA_ROOT/bin/hermes-ft"

# Keep the notice outside the round-tripped runtime. Pin the staged bytes.
STAGED_NOTICE="$DATA_ROOT/share/doc/hermes-for-termux/$NOTICE"
[[ -f "$SCRIPT_DIR/$NOTICE" && ! -L "$SCRIPT_DIR/$NOTICE" ]] || fail "invalid notice input"
install -Dm0644 -- "$SCRIPT_DIR/$NOTICE" "$STAGED_NOTICE" 2>/dev/null || fail "notice installation failed"
digest=$(sha256sum 2>/dev/null < "$STAGED_NOTICE") || fail "notice checksum failed"
[[ ${digest%% *} == "$NOTICE_SHA256" ]] || fail "notice checksum mismatch"

# --- Assertions on staging ---
# No absolute symlinks anywhere in staging.
while IFS= read -r -d '' link; do
  target=$(readlink "$link")
  case "$target" in
    /*) fail "absolute symlink in staging: $link -> $target" ;;
  esac
done < <(find "$PKG_ROOT" -type l -print0)

# No forbidden residuals anywhere in staging.
while IFS= read -r -d '' hit; do
  fail "forbidden residual in staging: $hit"
done < <(find "$PKG_ROOT" \( -name '.work' -o -name 'state.db' -o -name '.env' -o -name 'auth.json' \) -print0)

# --- control file: Installed-Size from du -sk of the staged data tree ---
INSTALLED_SIZE=$(du -sk "$PKG_ROOT/$PREFIX_REL" | awk '{print $1}')
case "$INSTALLED_SIZE" in
  ''|*[!0-9]*) fail "could not compute Installed-Size" ;;
esac
[ "$INSTALLED_SIZE" -gt 0 ] || fail "Installed-Size must be positive, got $INSTALLED_SIZE"

sed -e "s/VERSION_PLACEHOLDER/$REVISION/g" \
    -e "s/INSTALLED_SIZE/$INSTALLED_SIZE/g" \
    "$CONTROL_TEMPLATE" > "$PKG_ROOT/DEBIAN/control"

# Guard: rendered control must not declare any hermes dependency/conflict.
if grep -Eiq '^(Depends|Conflicts|Provides|Breaks|Replaces):.*hermes' "$PKG_ROOT/DEBIAN/control"; then
  fail "rendered control declares a forbidden hermes dependency/conflict field"
fi

# --- Normalize timestamps to the epoch for reproducible builds ---
touch -d @0 "$PKG_ROOT/DEBIAN/control"
find "$PKG_ROOT/$PREFIX_REL" -exec touch -h -d @0 {} +

# --- Build ---
mkdir -p "$(dirname -- "$OUT_DEB")"
OUT_ABS=$(cd -- "$(dirname -- "$OUT_DEB")" && pwd)/$(basename -- "$OUT_DEB")
dpkg-deb --build --root-owner-group "$PKG_ROOT" "$OUT_ABS"

echo "deb: $OUT_ABS"
echo "sha256: $(sha256sum "$OUT_ABS" | awk '{print $1}')"
