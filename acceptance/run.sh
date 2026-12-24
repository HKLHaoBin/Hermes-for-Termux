#!/data/data/com.termux/files/usr/bin/sh
# Run from the directory holding m1_accept.py, after verifying the archive.
set -eu
umask 077
[ "$#" = 4 ] || exit 2
case "$1" in offline|online) ;; *) exit 2;; esac
[ "${PREFIX-}" = /data/data/com.termux/files/usr ] || exit 2
[ "${HOME-}" = /data/data/com.termux/files/home ] || exit 2
case "$2" in "$HOME"/*) ;; *) exit 2;; esac
case "$2/" in */../*|*:*|*/./*) exit 2;; esac
unset PYTHONHOME PYTHONPATH PYTHONSTARTUP PYTHONUSERBASE LD_PRELOAD LD_LIBRARY_PATH
exec "$2/venv/bin/python" -I -S -B ./m1_accept.py "$@"
