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
import stat
import subprocess
import sys
import tarfile
import tempfile

STANDARD_PREFIX = "/data/data/com.termux/files/usr"
DATA_PREFIX = "./data/data/com.termux/files/usr"
LIB_PREFIX = DATA_PREFIX + "/lib/hermes-for-termux"
WRAPPER_PATH = DATA_PREFIX + "/bin/hermes-ft"
LIB_LAUNCHER = LIB_PREFIX + "/hermes-ft"
NOTICE_PATH = DATA_PREFIX + "/share/doc/hermes-for-termux/THIRD-PARTY-NOTICES.txt"
RUNTIME_NOTICE_PATH = LIB_PREFIX + "/THIRD-PARTY-NOTICES.txt"
NOTICE_BASENAME = posixpath.basename(NOTICE_PATH)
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


class _Link(tuple):
    """Keep the public (mode, path) pair while retaining the link relationship."""

    target: str

    def __new__(cls, mode, path, target):
        entry = super().__new__(cls, (mode, path))
        entry.target = target
        return entry


def parse_contents(text):
    """Parse `dpkg-deb --contents` output into (mode, path) pairs."""
    entries = []
    # Consume only the listing header. A target may be the first token
    # beginning with ./ or /, and a regular name may itself contain arrows.
    header = re.compile(r"^(\S+)\s+\S+\s+\d+(?:,\d+)?\s(?:\d{4}-\d\d-\d\d \d\d:\d\d )?")
    for line in text.splitlines():
        match = header.match(line)
        if not match:
            continue
        mode = match[1]
        path = line[match.end():]
        if mode.startswith(("l", "h")):
            separator = " -> " if mode.startswith("l") else " link to "
            name, sep, target = path.partition(separator)
            # Ambiguous displays cannot certify a name. The CLI uses tar headers.
            entries.append(_Link(mode, name, target if sep and separator not in target else ""))
        else:
            entries.append((mode, path))
    return entries


def _member_key(path):
    # Only remove inert components; '..' requires the complete link graph.
    return "/".join(p for p in path.split("/") if p not in ("", "."))


def _is_runtime_notice(path):
    return bool(path) and path.startswith(LIB_PREFIX[2:] + "/") and \
        posixpath.basename(path.rstrip("/")) == NOTICE_BASENAME


def _resolve_link(path, links, directories=None, objects=None, follow_final=True):
    """Walk archive components, expanding links before their suffix.

    ``links`` normally maps a symlink path to its target.  The contents
    checker also supplies ``("l", target)`` symlink values and ``("h",
    target)`` hard-link values.  A hard link names the same inode as its
    target; when that inode is a symlink, its target is interpreted from the
    hard-link alias's parent, just as it is after extraction.

    None means notice isolation cannot be certified. Count expansions, not
    distinct names: visiting a link to '.' twice need not be a cycle.
    """
    if len(path) >= 4096:
        return None
    pending = path.split("/")[::-1]
    current = ""
    final_object = None
    hops = 0
    while pending:
        part = pending.pop()
        if part in ("", "."):
            continue
        if part == "..":
            if not current:
                return None
            current = posixpath.dirname(current)
            continue
        child = posixpath.join(current, part)
        if child == NOTICE_PATH[2:] or len(child) >= 4096:
            return None
        alias = links.get(child)
        if alias is None:
            # An absent directory or a regular file cannot be traversed,
            # even when the very next component is '..'.
            if pending and directories is not None and child not in directories:
                return None
            current = child
            if objects is not None:
                final_object = objects.get(child)
            continue
        if isinstance(alias, tuple) and len(alias) == 2 and alias[0] in ("l", "h"):
            kind, target = alias
        else:
            kind, target = "l", alias
        if kind == "h":
            if objects is None:
                return None
            final_object = objects.get(child)
            if final_object is None:
                return None
            if final_object[0] != "symlink":
                if pending:
                    return None
                current = child
                continue
            target = final_object[1]
        if not pending and not follow_final:
            current = child
            if objects is not None:
                final_object = objects.get(child)
            continue
        hops += 1
        if hops > 40 or not target or len(target) >= 4096:  # Linux link limits
            return None
        if target.startswith("/"):
            current = ""
        pending.extend(reversed(target.split("/")))
    if objects is not None and final_object == objects.get(NOTICE_PATH[2:]):
        return None
    if not current or NOTICE_PATH[2:].startswith(current + "/"):
        return None
    return current


def check_contents(entries):
    """Return a list of errors for parsed contents entries.

    entries: iterable of (mode, path) pairs from parse_contents().
    Every data path must live under ./data/data/com.termux/files/usr/,
    bin/hermes-ft must be a regular file (not a symlink), and
    lib/hermes-for-termux/hermes-ft must be present. Forbidden
    basenames (state.db/.env/auth.json) anywhere are rejected.
    """
    entries = list(entries)
    errors = []
    seen = set()
    notice_seen = False
    links = {}
    rooted_paths = []
    directories = set()
    objects = {}
    hard_targets = {}
    for entry in entries:
        mode, path = entry
        if len(path) >= 4096:
            return [NOTICE_ENTRY_ERROR]
        normalized = _member_key(path)
        if ".." in normalized.split("/"):
            if isinstance(entry, _Link):  # cannot index an ambiguous link source
                return [NOTICE_ENTRY_ERROR]
            rooted_paths.append((normalized, True))
        # Tar may omit explicit directory entries. Never treat a member
        # beneath a symlink as evidence that the link is a directory.
        parent = normalized if mode.startswith("d") else posixpath.dirname(normalized)
        while parent and parent not in directories:
            directories.add(parent)
            parent = posixpath.dirname(parent)
        if isinstance(entry, _Link):
            if (not normalized or not entry.target
                    or NOTICE_PATH[2:].startswith(normalized + "/")
                    or normalized in links):
                return [NOTICE_ENTRY_ERROR]
            kind = "l" if mode.startswith("l") else "h"
            links[normalized] = (kind, entry.target)
            if kind == "l":
                objects[normalized] = ("symlink", entry.target)
            else:
                hard_targets[normalized] = entry.target
                rooted_paths.append((entry.target, False))  # preserve a final symlink target
        elif mode.startswith("d"):
            objects.setdefault(normalized, ("directory", normalized))
        elif mode.startswith("-"):
            objects.setdefault(normalized, ("regular", normalized))
        # Count before extraction can overwrite a duplicate or an alias.
        if normalized == NOTICE_PATH[2:]:
            if notice_seen or (mode, path) != ("-rw-r--r--", NOTICE_PATH):
                return [NOTICE_ENTRY_ERROR]
            notice_seen = True

    hard_cache = {}

    def resolve_hard_object(path):
        sentinel = object()
        stack = []
        active_paths = set()
        current = path
        value = None
        while True:
            cached = hard_cache.get(current, sentinel)
            if cached is not sentinel:
                value = cached
                break
            if current in active_paths:
                value = None
                break
            active_paths.add(current)
            stack.append(current)
            target = hard_targets.get(current)
            if target is None:
                value = objects.get(current)
                break
            target = _member_key(target)
            if not target or ".." in target.split("/"):
                value = None
                break
            if target in hard_targets:
                current = target
                continue
            if target in objects:
                value = objects[target]
                if value[0] == "directory":
                    value = None
                break
            resolved = _resolve_link(target, links, directories, objects, follow_final=False)
            if resolved is None:
                value = None
                break
            if resolved in hard_targets:
                current = resolved
                continue
            value = objects.get(resolved)
            if value is not None and value[0] == "directory":
                value = None
            break
        for member in reversed(stack):
            hard_cache[member] = value
        return value

    for path in hard_targets:
        value = resolve_hard_object(path)
        if value is None:
            return [NOTICE_ENTRY_ERROR]
        objects[path] = value

    # Resolve the complete graph before recording any member diagnostics. A
    # hard-linked symlink keeps its link text, but the alias path supplies the
    # parent used to interpret that text after extraction.
    if not notice_seen or not directories.isdisjoint(links):
        return [NOTICE_ENTRY_ERROR]
    if any(_resolve_link(p, links, directories, objects) is None for p in links):
        return [NOTICE_ENTRY_ERROR]
    if any(_resolve_link(p, links, directories, objects, follow_final=follow_final) is None
           for p, follow_final in rooted_paths):
        return [NOTICE_ENTRY_ERROR]
    if NOTICE_PATH[2:] in directories:
        return [NOTICE_ENTRY_ERROR]

    for entry in entries:
        mode, path = entry
        normalized = _member_key(path)
        if normalized == NOTICE_PATH[2:]:
            continue  # Never include a rejected notice spelling in diagnostics.
        if _is_runtime_notice(normalized):
            return [NOTICE_ENTRY_ERROR]
        if mode.startswith(("-", "h")):
            resolved = _resolve_link(
                normalized, links, directories, objects, follow_final=not mode.startswith("h")
            )
            if _is_runtime_notice(resolved):
                return [NOTICE_ENTRY_ERROR]
        if path in (WRAPPER_PATH, LIB_LAUNCHER):
            seen.add(path)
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
        if path == WRAPPER_PATH:
            if mode.startswith("l"):
                errors.append("bin/hermes-ft must be a regular file, not a symlink")
            elif not mode.startswith("-"):
                errors.append("bin/hermes-ft must be a regular file, mode %r" % mode)
    if WRAPPER_PATH not in seen:
        errors.append("missing required entry: %s" % WRAPPER_PATH)
    if LIB_LAUNCHER not in seen:
        errors.append("missing required entry: %s" % LIB_LAUNCHER)
    return errors


def _valid_notice(data):
    return len(data) == NOTICE_SIZE and hashlib.sha256(data).hexdigest() == NOTICE_SHA256


def _tar_entries(archive):
    while (member := archive.next()) is not None:
        archive.members.clear()  # r| still caches headers on older Python.
        name = member.name
        permissions = stat.filemode(stat.S_IFREG | (member.mode & 0o7777))[1:]
        if member.islnk() or member.issym():
            kind = "h" if member.islnk() else "l"
            yield _Link(kind + permissions, name, member.linkname)
        elif member.isdir():
            yield "d" + permissions, name.rstrip("/") + "/"
        else:
            kind = "-" if member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) else "?"
            # Verify only the exact regular member, never dereference a link.
            # A bad digest must preempt even unrelated member diagnostics.
            if name == NOTICE_PATH and kind == "-":
                if member.size != NOTICE_SIZE:
                    raise ValueError("invalid notice size")
                with archive.extractfile(member) as stream:
                    if not _valid_notice(stream.read(NOTICE_SIZE + 1)):
                        raise ValueError("invalid notice digest")
            yield kind + permissions, name


def _check_archive(deb):
    failure = ["cannot verify Webapp notice archive"]
    try:
        with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", deb], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as producer:
            assert producer.stdout is not None
            try:
                with tarfile.open(fileobj=producer.stdout, mode="r|") as archive:
                    errors = check_contents(_tar_entries(archive))
            finally:
                # Consume padding and any remainder after early rejection before wait().
                while producer.stdout.read(65536):
                    pass
        if producer.returncode:
            return failure
        # Retain dpkg's independent archive validation, not its lossy display text.
        if subprocess.run(["dpkg-deb", "--contents", deb], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode:
            return failure
        return errors
    except (OSError, tarfile.TarError, EOFError, ValueError, OverflowError, RecursionError):
        return failure


def check_symlinks(entries):
    """Return errors for symlink entries.

    entries: dicts with keys 'name' and 'linkname' (tar members), or
    (path, target) pairs. Every symlink must be relative and resolve
    inside lib/hermes-for-termux.
    """
    errors = []
    links = {}
    for entry in entries:
        name, target = (entry["name"], entry["linkname"]) if isinstance(entry, dict) else entry
        key = _member_key(name)
        if not key or key in links or ".." in name.split("/") or NOTICE_PATH[2:].startswith(key + "/"):
            return [NOTICE_ENTRY_ERROR]
        links[key] = target
    lib = LIB_PREFIX[2:]
    for name, target in links.items():
        resolved = _resolve_link(name, links)
        if resolved is None:
            return [NOTICE_ENTRY_ERROR]
        if target.startswith("/"):
            errors.append("absolute symlink")
        elif not (resolved == lib or resolved.startswith(lib + "/")):
            errors.append("symlink escapes lib/hermes-for-termux")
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

    archive_errors = _check_archive(deb)
    if archive_errors:
        print(json.dumps({"ok": False, "errors": archive_errors}))
        return 1

    info = _run(["dpkg-deb", "--info", deb])
    if info.returncode != 0:
        errors.append("dpkg-deb --info failed")
    else:
        fields = parse_control(info.stdout)
        errors.extend(check_control(fields))

    # Extract only after validating the member names and link relationships.
    tmpdir = tempfile.mkdtemp(prefix="deb-checks-")
    try:
        ex = subprocess.run(["dpkg-deb", "-x", deb, tmpdir], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
        if ex.returncode != 0:
            errors.append("dpkg-deb -x failed")
        else:
            # Confirm isolation again before any alias could feed diagnostics.
            try:
                metadata = os.lstat(os.path.join(tmpdir, NOTICE_PATH))
            except OSError:
                metadata = None
            if not metadata or not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                print(json.dumps({"ok": False, "errors": [NOTICE_ENTRY_ERROR]}))
                return 1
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
                            path = "./" + rel
                            payloads[path] = fh.read(NOTICE_SIZE + 1) if path == NOTICE_PATH else fh.read()
                        if rel.endswith("/bin/hermes-ft") and "/lib/" not in rel:
                            wrapper_path_fs = full
            link_errors = check_symlinks(link_entries)
            if not _valid_notice(payloads.get(NOTICE_PATH, b"")):
                print(json.dumps({"ok": False, "errors": ["Webapp notice size or checksum mismatch"]}))
                return 1
            if NOTICE_ENTRY_ERROR in link_errors:
                print(json.dumps({"ok": False, "errors": [NOTICE_ENTRY_ERROR]}))
                return 1
            errors.extend(link_errors)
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
