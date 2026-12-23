#!/usr/bin/env bash
set -euo pipefail
mkdir out
(cd .work && sha256sum -c SHA256SUMS && tar -xzf runtime.tar.gz && tar -xzf native.tar.gz)
mv .work/web/{dist-webapp,webapp.json} .work/runtime/
cmp pins.json .work/runtime/pins.json
python3 verify_inputs.py
image=$(jq -er .builder pins.json)
docker pull --platform linux/arm64 "$image"
# This fresh container has no mount for the builder, its site, or the original package.
run=(docker run --rm --platform linux/arm64 --user 1000:1000 --network none
     -e HERMES_HOME=/work/old-profile -e PYTHONHOME=/work/old-python -e PYTHONPATH=/work/old-site
     -e HERMES_INSTALL_ROOT=/work/old-root -e HERMES_INSTALL_STATE_DIR=/work/old-state -e VIRTUAL_ENV=/work/old-venv
     -v "$PWD/.work/runtime:/isolated/work/hft test:ro" "$image" "/isolated/work/hft test/hermes-ft")
"${run[@]}" --verify-runtime > out/imports.json
jq -e --slurpfile pins pins.json '
    .platform == "android" and .arch == "aarch64" and (.installed | length == 75) and
    (.modules | keys) == (.installed | keys) and .bionic == $pins[0].termux_libc and
    .venv == "/isolated/work/hft test/venv" and .pm_state == (.home + "/install-state") and
    .home == "/data/data/com.termux/files/home/.hermes-ft"' out/imports.json
"${run[@]}" --version | tee out/version.txt
grep -F '1.0.8' out/version.txt
"${run[@]}" webapp --help > out/webapp-help.txt
grep -F -- '--no-open' out/webapp-help.txt
cp pins.json .work/runtime/webapp.json out/
tar -C .work/runtime -czf out/hermes-ft-aarch64.tar.gz .
(cd out && sha256sum *.tar.gz *.json *.txt > SHA256SUMS)
