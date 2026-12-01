"""Every adapter must answer the path-identity question explicitly (docs/adr/0001-stable-launch-path.md)."""
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
ADAPTERS = sorted((ROOT / "apps").glob("*/app.yaml"))


def test_adr_exists():
    assert (ROOT / "docs" / "adr" / "0001-stable-launch-path.md").is_file()


@pytest.mark.parametrize("adapter", ADAPTERS, ids=lambda p: p.parent.name)
def test_adapter_sets_stable_path_explicitly(adapter):
    runtime = (yaml.safe_load(adapter.read_text()) or {}).get("runtime") or {}
    assert isinstance(runtime.get("stable_path"), bool), (
        f"{adapter.relative_to(ROOT)}: set runtime.stable_path to true or false explicitly, after going "
        "through the adapter checklist in docs/adr/0001-stable-launch-path.md")
