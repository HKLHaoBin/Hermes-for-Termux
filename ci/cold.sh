#!/usr/bin/env bash
# Runner only. The native build tree, CAS and checkout never enter the chroot.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
[[ ${GITHUB_ACTIONS:-} == true && $EUID != 0 && $(uname -m) == aarch64 ]]
[[ $(git rev-parse HEAD) == "$GITHUB_SHA" && $GITHUB_SHA =~ ^[a-f0-9]{40}$ ]]
mkdir out
python3 -B offline.py freeze .work/inputs .work/build/native .work/web .work/build/codec .work/kit
sha256sum .work/kit/manifest.json >out/kit.sha256
seal=$(cut -d' ' -f1 out/kit.sha256)
[[ $seal =~ ^[0-9a-f]{64}$ ]]
# Re-checkout tracked files and git objects alone, not .work or the working .git.
mkdir .work/recipe
git init -q .work/recipe
git -C .work/recipe fetch -q --no-tags --depth=1 "$PWD" "$GITHUB_SHA"
git -C .work/recipe checkout -q --detach "$GITHUB_SHA"
# Reclaim builder space before making independent copies on the hosted runner.
rm -rf -- .work/build/{target,build-home,sources,runtime,buildtools,wheels,codec-cache,codec-home,codec-output,termux-packages,codec-environment.json}

cold() {
    local parent="$PWD/.work/$1" name=$2 jail
    mkdir "$parent"
    jail=$(mktemp -d "$RUNNER_TEMP/m1.XXXXXXXX")
    sudo unshare --mount --net --pid --fork --kill-child --propagation private \
        /bin/bash ci/jail.sh "$jail" "$PWD/.work/recipe" "$PWD/.work/kit" "$parent" \
        "$(id -u)" "$(id -g)" "$seal" "$GITHUB_SHA" "$name"
    rmdir "$jail"
    sha256sum --check --strict out/kit.sha256
    [[ -d $parent/$name && ! -L $parent/$name ]]
}

cold first runtime
cold second 'cold runtime'
first=.work/first/runtime
python3 -B offline.py compare "$first" '.work/second/cold runtime' >out/compare.json
python3 -B m1_audit.py check "$first" out/audit.json
[[ -s out/audit.json && ! -L out/audit.json ]]
python3 -B m1_diff.py .work/inputs/materials out/installed.json --root "$first"
