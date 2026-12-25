#!/usr/bin/env bash
# M1 runner-only checks. Never unpack or accept a previous run's runtime.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ ${GITHUB_ACTIONS:-} == true && $EUID != 0 && $(uname -m) == aarch64 ]]
[[ $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
first=.work/first/runtime
python3 -B ci/checks.py staged
cmp pins.json "$first/pins.json"
cmp .work/web/webapp.json "$first/webapp.json"
# Archive only the audited tree. Round-trip mode bits and links before Docker.
archive=out/hermes-ft-aarch64.tar.gz
tar --sort=name --owner=1000 --group=1000 --numeric-owner --mtime=@0 -czf "$archive" -C "$first" .
sha256sum "$archive" >out/SHA256SUMS
sha256sum --check --strict out/SHA256SUMS
mkdir .work/candidate
tar -xzf "$archive" -C .work/candidate --no-same-owner --same-permissions
python3 -B offline.py compare "$first" .work/candidate >out/roundtrip.json
cmp out/compare.json out/roundtrip.json
# Build the .deb from the verified round-tripped candidate just compared
# above (not from .work/first/runtime directly), before the Docker probes,
# so the package is bound to the exact tree that was archived and compared.
# Append its digest to SHA256SUMS now, before the later --check --strict.
bash packaging/deb/build-deb.sh .work/candidate out/hermes-for-termux_1.0.8-1_aarch64.deb
python3 -B ci/deb-checks.py out/hermes-for-termux_1.0.8-1_aarch64.deb >out/deb-checks.json
sha256sum out/hermes-for-termux_1.0.8-1_aarch64.deb >>out/SHA256SUMS
# The runner uid need not be 1000. Do not widen permissions or follow links.
sudo chown -hR 1000:1000 .work/candidate
image=$(jq -er .builder pins.json)
root='/isolated/work/hft test'
home=/data/data/com.termux/files/home
run=(docker run --rm --pull=never --platform linux/arm64 --user 1000:1000
     --read-only --cap-drop ALL --security-opt no-new-privileges
     --tmpfs "$home:uid=1000,gid=1000,mode=0700,exec,nosuid,nodev"
     --tmpfs /data/data/com.termux/files/usr/tmp:uid=1000,gid=1000,mode=0700,exec,nosuid,nodev
     -e HOME="$home" -e HERMES_NODE="$root/bin/node"
     -v "$PWD/.work/candidate:$root:ro")
offline=("${run[@]}" --network none)
cli=("${offline[@]}" -e HFT_HOME="$home/.hermes-ft"
     -e HERMES_HOME=/work/old-profile -e PYTHONHOME=/work/old-python
     -e PYTHONPATH=/work/old-site -e VIRTUAL_ENV=/work/old-venv
     -e HERMES_INSTALL_ROOT=/work/old-root -e HERMES_INSTALL_STATE_DIR=/work/old-state
     "$image" "$root/hermes-ft")
"${cli[@]}" --verify-runtime >out/imports.json
"${cli[@]}" --verify-children >out/children.json
"${cli[@]}" --version >out/version.txt
"${cli[@]}" webapp --help >out/webapp-help.txt
# Standalone Node resolves HFT_HOME before it can create a workspace on its fresh tmpfs.
"${offline[@]}" -e HFT_HOME="$home" "$image" "$root/bin/node" "$root/node_probe.cjs" offline >out/node-offline.json
python3 -B ci/checks.py offline
# No CLI, profile, network namespace, writable layer or HOME reused here.
"${run[@]}" --network bridge -e HFT_HOME="$home" "$image" "$root/bin/node" "$root/node_probe.cjs" online >out/node-online.json
sha256sum --check --strict out/kit.sha256 out/SHA256SUMS
python3 -B ci/checks.py receipt
