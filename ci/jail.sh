#!/usr/bin/env bash
# Only the private mount namespace setup runs as root. Its root fs disappears
# on exit. No host /run sockets, /home, .work, previous output or other PIDs.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
jail=$1 recipe=$2 kit=$3 output=$4 uid=$5 gid=$6 seal=$7 head=$8 name=$9
[[ $EUID == 0 && $uid =~ ^[1-9][0-9]*$ && $gid =~ ^[1-9][0-9]*$ ]]
[[ $name == runtime || $name == 'cold runtime' ]]
mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs "$jail"
mkdir "$jail"/{usr,etc,proc,dev,tmp,recipe,kit,out}
readonly_bind() {
    mount --bind "$1" "$2"
    mount -o remount,bind,ro,nosuid,nodev "$2"
}
readonly_bind /usr "$jail/usr"
for dir in bin lib sbin lib64; do
    if [[ -d /usr/$dir ]]; then ln -s "usr/$dir" "$jail/$dir"; fi
done
# A numeric account for getpwuid, no runner profile or sudo group.
printf 'builder:x:%s:%s::/tmp/home:/bin/bash\n' "$uid" "$gid" >"$jail/etc/passwd"
printf 'builder:x:%s:\n' "$gid" >"$jail/etc/group"
mkdir "$jail/etc/alternatives"
readonly_bind /etc/alternatives "$jail/etc/alternatives"
for device in null zero random urandom; do
    touch "$jail/dev/$device"
    mount --bind "/dev/$device" "$jail/dev/$device"
done
mount -t proc -o nosuid,nodev,noexec proc "$jail/proc"
ln -s /proc/self/fd "$jail/dev/fd"
ln -s /proc/self/mounts "$jail/etc/mtab"
chmod 1777 "$jail/tmp"
readonly_bind "$recipe" "$jail/recipe"
readonly_bind "$kit" "$jail/kit"
mount --bind "$output" "$jail/out"
exec setpriv --no-new-privs chroot --userspec="$uid:$gid" --groups="$gid" "$jail" \
    /usr/bin/env -i PATH="$PATH" HOME=/tmp/home GNUPGHOME=/tmp/gnupg TMPDIR=/tmp LC_ALL=C.UTF-8 \
    GIT_OPTIONAL_LOCKS=0 GIT_CONFIG_NOSYSTEM=1 GITHUB_SHA="$head" PYTHONDONTWRITEBYTECODE=1 \
    /bin/bash -euo pipefail -c '
        umask 022
        cd /recipe
        mkdir -m 700 "$HOME" "$GNUPGHOME"
        [[ $EUID != 0 && ! -e .work && ! -e /work && ! -e /out/$2 && -w /out ]]
        for src in /recipe /kit; do
            [[ ! -w $src && ,$(findmnt -n -o VFS-OPTIONS -M "$src"), == *,ro,* ]]
        done
        [[ $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
        python3 -B -c "import socket, sys; sys.exit([n for i,n in socket.if_nameindex()] != [\"lo\"])"
        exec python3 -B offline.py assemble /kit "$1" "/out/$2"
    ' cold "$seal" "$name"
