"""Summarise pytest JUnit XML files into JSON for release notes and the build summary."""

import argparse
import json
import xml.etree.ElementTree as ET
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("files", nargs="+")
ap.add_argument("--environment", default="")
a = ap.parse_args()
total = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "suites": {}, "environment": a.environment, "cases": []}
for f in a.files:
    if not Path(f).exists():
        continue
    for tc in ET.parse(f).getroot().iter("testcase"):
        mod = tc.get("classname", "").split(".")[-1] or "?"
        s = total["suites"].setdefault(mod, {"passed": 0, "failed": 0, "skipped": 0, "errors": 0})
        if tc.find("failure") is not None:
            k = "failed"
        elif tc.find("error") is not None:
            k = "errors"
        elif tc.find("skipped") is not None:
            k = "skipped"
        else:
            k = "passed"
        s[k] += 1
        total[k] += 1
        node = tc.find("skipped")
        total["cases"].append({"suite": mod, "name": tc.get("name"), "result": k,
                               "detail": (node.get("message") if node is not None else None)})
print(json.dumps(total, indent=2))
