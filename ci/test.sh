#!/bin/bash
# Runs INSIDE a fresh Fedora test container. /src = repository, /out = build output.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
bash /src/ci/setup-fedora.sh test
mkdir -p /out/test-results
cp /tmp/rpm2appimage-test-packages.txt /out/test-results/test-container-packages.txt
export R2A_BUILD_DIR=/out R2A_TEST_REPORT_DIR=/out/test-results
cd /src
set +e
python3 -m pytest -p no:cacheprovider -v -rA -m "enpass" tests \
  --junitxml=/out/test-results/junit-enpass.xml 2>&1 | tee /out/test-results/pytest-enpass.log
rc=${PIPESTATUS[0]}
# Hermetic suite afterwards (its compiler/rpm-build tooling must not pollute the host-runtime check above)
bash /src/ci/setup-fedora.sh unit >/dev/null
python3 -m pytest -p no:cacheprovider -q -m "not enpass" tests \
  --junitxml=/out/test-results/junit-unit.xml 2>&1 | tee /out/test-results/pytest-unit.log
rc2=${PIPESTATUS[0]}
set -e
python3 tests/summarize_junit.py /out/test-results/junit-enpass.xml /out/test-results/junit-unit.xml \
  --environment "$(. /etc/os-release; echo "$PRETTY_NAME"), fresh container, headless sway+weston" \
  > /out/test-results/test-results.json
python3 -c 'import json; r=json.load(open("/out/test-results/test-results.json")); print({k: r[k] for k in ("passed","failed","skipped","errors")}); [print(c["result"], c["suite"], c["name"], c["detail"] or "") for c in r["cases"] if c["result"] != "passed"]' 
exit $(( rc != 0 || rc2 != 0 ))
