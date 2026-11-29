#!/bin/bash
# Runs INSIDE the Fedora build container. /src = repository (read-only), /out = output.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
bash /src/ci/setup-fedora.sh build
cp /tmp/rpm2appimage-build-packages.txt /out/build-container-packages.txt
cd /src
prev=()
[ -s /prev/build-manifest.json ] && prev=(--previous-manifest /prev/build-manifest.json)
python3 -m rpm2appimage build "${APP_CONFIG:-apps/enpass/app.yaml}" --out /out "${prev[@]}"
