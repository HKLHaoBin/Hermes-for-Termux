#!/usr/bin/env bash
# Use the same Ubuntu system Python (including packaging) inside and outside chroot.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $(uname -m) == "$1" && $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
sudo apt-get -q update
sudo apt-get -qy install --no-install-recommends python3-packaging patchelf binutils gnupg jq
python3 -B -m unittest -v >"$RUNNER_TEMP/recipe-tests.log" 2>&1 || {
    echo "recipe tests failed; log follows" >&2
    cat "$RUNNER_TEMP/recipe-tests.log" >&2 || true
    exit 1
}
# A depth-one checkout of a SHA need not include its tag. Fetch the real tag,
# never synthesize it: verify the tag object itself, HEAD, peeled commit and tree.
tag=$(jq -er .tag pins.json)
[[ $tag == v1.0.8 ]]
GIT_TERMINAL_PROMPT=0 git -C .work/upstream fetch --depth=1 --no-tags origin "refs/tags/$tag:refs/tags/$tag"
mkdir .work/fetch-home
env -i HOME="$PWD/.work/fetch-home" PATH="$PATH" LC_ALL=C.UTF-8 GITHUB_SHA="$GITHUB_SHA" \
    python3 -B offline.py fetch .work/inputs >"$RUNNER_TEMP/fetch.log" 2>&1 || {
    echo "offline fetch failed; log follows" >&2
    cat "$RUNNER_TEMP/fetch.log" >&2 || true
    exit 1
}
python3 -B m1_diff.py .work/inputs/materials .work/before.json
