"""Shared fixtures and markers.

Markers:
  fixture_rpm  - needs gcc, zlib-devel, rpmbuild, rpmsign, gpg (hermetic signed test RPM)
  network      - talks to the real vendor repository
  enpass       - inspects a real Enpass build (set R2A_BUILD_DIR to the build --out directory)
  wayland      - launches the AppImage inside a headless Wayland compositor
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))


def pytest_configure(config):
    for m in ("fixture_rpm", "network", "enpass", "wayland"):
        config.addinivalue_line("markers", f"{m}: see tests/conftest.py")


def _have(*tools):
    return all(shutil.which(t) for t in tools)


@pytest.fixture(scope="session")
def fixture(tmp_path_factory):
    if not _have("gcc", "rpmbuild", "rpmsign", "gpg", "rpm2cpio", "cpio", "rpmkeys"):
        pytest.skip("fixture RPM tooling not installed")
    from make_fixture import make_fixture
    return make_fixture(tmp_path_factory.mktemp("fixture"))


@pytest.fixture
def fake_https(monkeypatch, fixture):
    """Serve https://repo.invalid/... from the fixture repository directory."""
    from rpm2appimage import packager, source, trust, util

    real = util.https_get

    def fake(url, dest=None, *, timeout=120):
        if url.startswith("https://repo.invalid/"):
            rel = url[len("https://repo.invalid/"):]
            if rel == "demo.repo":
                p = fixture.repo_dir / "demo.repo"
            elif rel == "KEY":
                p = fixture.key_asc
            else:
                p = fixture.repo_dir / rel.replace("stable/", "", 1)
            if not p.exists():
                raise FileNotFoundError(url)
            data = p.read_bytes()
            if dest is None:
                return data
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            return dest
        return real(url, dest, timeout=timeout)

    for mod in (source, trust, packager):
        monkeypatch.setattr(mod, "https_get", fake)
    return fake


@pytest.fixture(scope="session")
def enpass_build():
    d = os.environ.get("R2A_BUILD_DIR")
    if not d or not (Path(d) / "dist" / "build-manifest.json").exists():
        pytest.skip("R2A_BUILD_DIR does not point at a completed Enpass build")
    return Path(d)
