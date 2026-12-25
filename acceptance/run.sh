#!/data/data/com.termux/files/usr/bin/sh
set -eu
unset LD_LIBRARY_PATH LD_PRELOAD
# Isolate the probe's PATH, locale and positional parameters from the caller.
(
    export LC_ALL=C PATH=/system/bin:/data/data/com.termux/files/usr/bin
    for tool in /system/bin/getconf /data/data/com.termux/files/usr/bin/getconf; do
        [ -e "$tool" ] || [ -L "$tool" ] || continue
        # Keep trailing newlines visible; accept only 4096 and an optional LF.
        size=$("$tool" PAGE_SIZE && printf .) || exit 1
        [ "$size" = 4096. ] || [ "$size" = "$(printf '4096\n.')" ] || exit 1
        exit 0
    done
    # Minimal images may have only od. Use byte units so a truncated ELF64
    # record is never zero-padded. The Linux recipe host has neither bin dir.
    if [ ! -d /system/bin ] && [ ! -d /data/data/com.termux/files/usr/bin ]; then
        PATH=/usr/bin
    fi
    bytes=$(command od -An -v -tx1 /proc/self/auxv) || exit 1
    set -f
    set -- $bytes
    found=no
    while [ "$#" -ge 16 ]; do
        tag=$1$2$3$4$5$6$7$8; shift 8
        value=$1$2$3$4$5$6$7$8; shift 8
        case $tag in
            0600000000000000)  # AT_PAGESZ, little endian
                [ "$found:$value" = no:0010000000000000 ] || exit 1
                found=yes ;;
            0000000000000000)  # AT_NULL must end the vector
                [ "$#" = 0 ] && [ "$value" = "$tag" ] && [ "$found" = yes ] && exit 0
                exit 1 ;;
        esac
    done
    exit 1
) 2>/dev/null || {
    echo 'M1 requires 4096-byte pages (4 KiB); unsupported or unknown page size' >&2
    exit 1
}
# End shared page guard

# Run from the directory holding m1_accept.py, after verifying the archive.
umask 077
[ "$#" = 4 ] || exit 2
case "$1" in offline|online) ;; *) exit 2;; esac
[ "${PREFIX-}" = /data/data/com.termux/files/usr ] || exit 2
[ "${HOME-}" = /data/data/com.termux/files/home ] || exit 2
case "$2" in "$HOME"/*) ;; *) exit 2;; esac
case "$2/" in */../*|*:*|*/./*) exit 2;; esac
unset PYTHONHOME PYTHONPATH PYTHONSTARTUP PYTHONUSERBASE
exec "$2/venv/bin/python" -I -S -B ./m1_accept.py "$@"
