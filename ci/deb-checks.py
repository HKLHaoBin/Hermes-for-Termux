#!/usr/bin/env python3
"""Independent re-open checks for a hermes-for-termux .deb.

Pure functions (parse_control, check_control, parse_contents,
check_contents, check_symlinks, scan_residuals, check_wrapper,
check_tree_inputs) are testable without dpkg-deb. main() additionally
uses `dpkg-deb --info` / `dpkg-deb --contents` when available and
extracts the data tarball to verify symlinks, the wrapper content and
residual references.

On failure, prints machine-readable JSON {"ok": false, "errors": [...]}
to stdout and exits nonzero. On success prints {"ok": true, ...}.
"""

import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile

STANDARD_PREFIX = "/data/data/com.termux/files/usr"
DATA_PREFIX = "./data/data/com.termux/files/usr"
LIB_PREFIX = DATA_PREFIX + "/lib/hermes-for-termux"
WRAPPER_PATH = DATA_PREFIX + "/bin/hermes-ft"
LIB_LAUNCHER = LIB_PREFIX + "/hermes-ft"
NOTICE_PATH = DATA_PREFIX + "/share/doc/hermes-for-termux/THIRD-PARTY-NOTICES.txt"
NOTICE_SIZE = 48888
NOTICE_SHA256 = "c13bae2c2d2ed912d98f1ce9a68d5bb7fead0f582d3533dc04deaadc3eac9020"
NOTICE_ENTRY_ERROR = "expected exactly one regular 0644 Webapp notice"

EXPECTED_WRAPPER = (
    "#!/data/data/com.termux/files/usr/bin/sh\n"
    'exec /data/data/com.termux/files/usr/lib/hermes-for-termux/hermes-ft "$@"\n'
)

FORBIDDEN_RESIDUALS = ("/isolated/work", "hft test")
# A leaked build-checkout path is absolute: a delimiter (start, whitespace,
# quote, '=:', NUL from ELF data, ...) directly followed by path components
# and a ".work/" component, e.g. "/home/runner/.../.work/first/runtime".
# The lookbehind excludes relative or variable-prefixed ".work" references
# ("payload/.work/...", "$PAYLOAD_ROOT/.work/..."), which are the shipped
# upstream app/ build scripts' own scratch-dir convention, resolved at
# their runtime -- not baked-in build-host paths. The upstream container
# template "/out/.work/..." (termux_build.sh C_RESOLVED/C_BUILD_SET) is
# likewise that script's own mount, not this build's checkout.
FORBIDDEN_WORK_RE = re.compile(
    r"(?<![\w$./-])/(?!out/\.work/)(?:[^\s\"':/\x00]+/)*\.work/"
)
FORBIDDEN_FIELD_RE = re.compile(r"\bhermes\b", re.IGNORECASE)
FORBIDDEN_CONTROL_FIELDS = ("Provides", "Conflicts", "Breaks")
FORBIDDEN_BASENAMES = ("state.db", ".env", "auth.json")


def parse_control(text):
    """Parse Debian control text into a dict (continuations joined).

    Tolerates `dpkg-deb --info` preamble lines (paragraph header,
    size lines) before the first field, and the `Description:` /
    `Conffiles:` style block headers printed by --info.
    """
    fields = {}
    current = None
    field_re = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$")
    for raw in text.splitlines():
        if not raw.strip():
            continue
        # `dpkg-deb --info` indents field lines by one space and
        # continuation lines by two; a raw control file indents only
        # continuations (one space). Field iff: no indent, or exactly
        # one-space indent followed by a field pattern.
        candidate = raw
        if raw.startswith(" ") and not raw.startswith("  "):
            m = field_re.match(raw[1:])
            if m:
                candidate = raw[1:]
                raw = candidate
        if raw.startswith((" ", "\t")):
            if current is not None and current in fields and fields[current]:
                fields[current] = fields[current] + "\n" + raw.strip()
            continue
        m = field_re.match(candidate)
        if not m:
            # Preamble or other --info noise; reset continuation target.
            current = None
            continue
        current = m.group(1)
        fields[current] = m.group(2).strip()
    return fields


def check_control(fields):
    """Return a list of errors for parsed control fields."""
    errors = []
    if fields.get("Package") != "hermes-for-termux":
        errors.append("Package must be hermes-for-termux, got %r" % fields.get("Package"))
    version = fields.get("Version", "")
    if not version:
        errors.append("Version is missing or empty")
    if fields.get("Architecture") != "aarch64":
        errors.append("Architecture must be aarch64, got %r" % fields.get("Architecture"))
    size_raw = fields.get("Installed-Size", "")
    try:
        size = int(size_raw)
        if size <= 0:
            errors.append("Installed-Size must be positive, got %r" % size_raw)
    except (TypeError, ValueError):
        errors.append("Installed-Size must be a positive integer, got %r" % size_raw)
    for field in FORBIDDEN_CONTROL_FIELDS:
        value = fields.get(field, "")
        if value and FORBIDDEN_FIELD_RE.search(value):
            errors.append("%s must not mention hermes, got %r" % (field, value))
    return errors


def parse_contents(text):
    """Parse `dpkg-deb --contents` output into (mode, path) pairs."""
    entries = []
    for line in text.splitlines():
        parts = line.split(None, 1)
        # Format: "<mode><type> <owner>/<group> <size> <path>"
        # e.g. "-rwxr-xr-x root/root 123 ./data/..."
        # The first token is the mode string; the path is the tail.
        if len(parts) < 2:
            continue
        mode = parts[0]
        rest = parts[1]
        # Optional date/time fields precede the path. Preserve spaces in
        # regular filenames, including any trailing space or literal arrow.
        start = re.search(r"(?<!\S)\.?/", rest)
        path = rest[start.start():] if start else rest.rsplit(None, 1)[-1]
        if mode.startswith("l"):
            path = path.partition(" -> ")[0]
        elif mode.startswith("h"):
            path = path.partition(" link to ")[0]
        entries.append((mode, path))
    return entries


def check_contents(entries):
    """Return a list of errors for parsed contents entries.

    entries: iterable of (mode, path) pairs from parse_contents().
    Every data path must live under ./data/data/com.termux/files/usr/,
    bin/hermes-ft must be a regular file (not a symlink), and
    lib/hermes-for-termux/hermes-ft must be present. Forbidden
    basenames (state.db/.env/auth.json) anywhere are rejected.
    """
    errors = []
    seen = set()
    notices = []
    for mode, path in entries:
        seen.add(path)
        # Count before extraction can overwrite a duplicate or an alias.
        if posixpath.normpath(path) == NOTICE_PATH[2:]:
            notices.append((mode, path))
        base = posixpath.basename(path.rstrip("/"))
        if base in FORBIDDEN_BASENAMES:
            errors.append("forbidden entry in package: %s" % path)
        if path in (".", "./") or path.startswith("./DEBIAN"):
            continue
        if path in (
            "./data/",
            "./data/data/",
            "./data/data/com.termux/",
            "./data/data/com.termux/files/",
        ):
            continue
        if not path.startswith(DATA_PREFIX + "/"):
            errors.append("path outside package prefix: %s" % path)
    for mode, path in entries:
        if path == WRAPPER_PATH:
            if mode.startswith("l"):
                errors.append("bin/hermes-ft must be a regular file, not a symlink")
            elif not mode.startswith("-"):
                errors.append("bin/hermes-ft must be a regular file, mode %r" % mode)
    if WRAPPER_PATH not in seen:
        errors.append("missing required entry: %s" % WRAPPER_PATH)
    if LIB_LAUNCHER not in seen:
        errors.append("missing required entry: %s" % LIB_LAUNCHER)
    if notices != [("-rw-r--r--", NOTICE_PATH)]:
        errors.append(NOTICE_ENTRY_ERROR)
    return errors


def check_symlinks(entries):
    """Return errors for symlink entries.

    entries: dicts with keys 'name' and 'linkname' (tar members), or
    (path, target) pairs. Every symlink must be relative and resolve
    (lexically) inside lib/hermes-for-termux.
    """
    errors = []
    for entry in entries:
        if isinstance(entry, dict):
            name = entry["name"]
            target = entry["linkname"]
        else:
            name, target = entry
        if not target:
            continue
        if target.startswith("/"):
            errors.append("absolute symlink: %s -> %s" % (name, target))
            continue
        base_dir = posixpath.dirname(name)
        resolved = posixpath.normpath(posixpath.join(base_dir, target))
        lib = "data/data/com.termux/files/usr/lib/hermes-for-termux"
        resolved_rel = resolved.lstrip("./")
        full = resolved_rel
        if full.startswith("./"):
            full = full[2:]
        if not (full == lib or full.startswith(lib + "/")):
            errors.append(
                "symlink escapes lib/hermes-for-termux: %s -> %s (resolves to %s)"
                % (name, target, resolved)
            )
    return errors


def scan_residuals(payloads):
    """Scan mapping name->bytes (or name->str) for forbidden strings.

    Whitelists the literal standard Termux prefix
    /data/data/com.termux/files/usr wherever it legitimately appears
    (wrapper shebang/exec line, RUNPATHs). Returns a list of errors.
    """
    errors = []
    for name, data in payloads.items():
        if isinstance(data, bytes):
            text = data.decode("utf-8", "replace")
        else:
            text = data
        text = text.replace(STANDARD_PREFIX, "")
        for needle in FORBIDDEN_RESIDUALS:
            if needle in text:
                errors.append("residual %r found in %s" % (needle, name))
        work_hit = FORBIDDEN_WORK_RE.search(text)
        if work_hit:
            errors.append(
                "residual %r found in %s" % ("/.work/", name)
            )
    return errors


def check_wrapper(content):
    """Return errors unless content equals the expected wrapper exactly."""
    if isinstance(content, bytes):
        text = content.decode("utf-8", "replace")
    else:
        text = content
    if text != EXPECTED_WRAPPER:
        return ["wrapper content mismatch: got %r" % text]
    return []


def check_tree_inputs(root):
    """Pre-build guard used by tests: refuse an assembled tree that
    contains state.db/.env/auth.json anywhere (the build script
    stages the whole tree, so these must never enter it)."""
    errors = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            if name in FORBIDDEN_BASENAMES:
                errors.append(
                    "forbidden file in assembled tree: %s"
                    % os.path.join(dirpath, name)
                )
        for name in dirnames:
            if name == ".work":
                errors.append(
                    "forbidden directory in assembled tree: %s"
                    % os.path.join(dirpath, name)
                )
    return errors


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    errors = []
    if len(argv) != 1:
        print(json.dumps({"ok": False, "errors": ["usage: deb-checks.py <path-to.deb>"]}))
        return 2
    deb = argv[0]
    if not os.path.isfile(deb):
        print(json.dumps({"ok": False, "errors": ["deb not found: %s" % deb]}))
        return 1

    if shutil.which("dpkg-deb") is None:
        print(json.dumps({"ok": False, "errors": ["dpkg-deb not available in PATH"]}))
        return 1

    info = _run(["dpkg-deb", "--info", deb])
    if info.returncode != 0:
        errors.append("dpkg-deb --info failed: %s" % info.stderr.strip())
    else:
        fields = parse_control(info.stdout)
        errors.extend(check_control(fields))

    contents = _run(["dpkg-deb", "--contents", deb])
    if contents.returncode != 0:
        errors.append("dpkg-deb --contents failed: %s" % contents.stderr.strip())
    else:
        entries = parse_contents(contents.stdout)
        errors.extend(check_contents(entries))
        if NOTICE_ENTRY_ERROR in errors:
            # Do not extract duplicate members or disclose a link target.
            print(json.dumps({"ok": False, "errors": errors}))
            return 1

    # Extract the data tarball via `dpkg-deb -x` (portable; the
    # --fsys-tarball option is not available on all dpkg-deb versions)
    # for symlink, wrapper and residual checks.
    tmpdir = tempfile.mkdtemp(prefix="deb-checks-")
    try:
        ex = _run(["dpkg-deb", "-x", deb, tmpdir])
        if ex.returncode != 0:
            errors.append("dpkg-deb -x failed: %s" % ex.stderr.strip())
        else:
            link_entries = []
            payloads = {}
            wrapper_path_fs = None
            for dirpath, dirnames, filenames in os.walk(tmpdir):
                for name in dirnames + filenames:
                    full = os.path.join(dirpath, name)
                    rel = os.path.relpath(full, tmpdir).replace(os.sep, "/")
                    if os.path.islink(full):
                        target = os.readlink(full)
                        link_entries.append(
                            {"name": "./" + rel, "linkname": target}
                        )
                    elif os.path.isfile(full) and not os.path.islink(full):
                        with open(full, "rb") as fh:
                            payloads["./" + rel] = fh.read()
                        if rel.endswith("/bin/hermes-ft") and "/lib/" not in rel:
                            wrapper_path_fs = full
            notice = payloads.get(NOTICE_PATH, b"")
            if len(notice) != NOTICE_SIZE or hashlib.sha256(notice).hexdigest() != NOTICE_SHA256:
                errors.append("Webapp notice size or checksum mismatch")
            errors.extend(check_symlinks(link_entries))
            if wrapper_path_fs is None:
                errors.append("wrapper file not found in extracted tree")
            else:
                with open(wrapper_path_fs, "rb") as fh:
                    errors.extend(check_wrapper(fh.read()))
            errors.extend(scan_residuals(payloads))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    result = {"ok": not errors, "errors": errors}
    print(json.dumps(result))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
