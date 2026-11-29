import copy
from pathlib import Path

import pytest
import yaml

from rpm2appimage.config import load_app_config, normalize_fingerprint, parse_app_config
from rpm2appimage.errors import ConfigError

ROOT = Path(__file__).resolve().parent.parent
ENPASS = ROOT / "apps" / "enpass" / "app.yaml"


def raw():
    return yaml.safe_load(ENPASS.read_text())


def test_enpass_config_loads():
    c = load_app_config(ENPASS)
    assert c.source.repo_id == "enpass"
    assert "enpass-x11" in c.source.forbidden_repo_ids
    assert c.target.display == "wayland" and c.target.release == 44 and c.target.arch == "x86_64"
    assert c.runtime.qt_platform == "wayland"
    assert c.release_tag("6.12.6.2258") == "enpass-v6.12.6.2258-fedora44-wayland-x86_64"
    assert c.appimage_name == "Enpass-x86_64.AppImage"
    assert c.policy.exists()


def _parse(r):
    return parse_app_config(r, ENPASS)


def test_x11_repo_cannot_be_selected():
    r = raw(); r["source"]["repo_id"] = "enpass-x11"
    with pytest.raises(ConfigError, match="forbidden"):
        _parse(r)


@pytest.mark.parametrize("value", ["wayland;xcb", "xcb", "offscreen"])
def test_qt_platform_must_be_exactly_wayland(value):
    r = raw(); r["runtime"]["qt_platform"] = value
    with pytest.raises(ConfigError):
        _parse(r)


def test_display_must_be_wayland():
    r = raw(); r["target"]["display"] = "x11"
    with pytest.raises(ConfigError, match="Wayland-only"):
        _parse(r)


@pytest.mark.parametrize("k,v", [("DISPLAY", ":0"), ("QT_QPA_PLATFORM", "wayland"), ("FOO", "xcb")])
def test_runtime_env_cannot_reintroduce_x11(k, v):
    r = raw(); r["runtime"]["env"] = {k: v}
    with pytest.raises(ConfigError):
        _parse(r)


def test_unknown_keys_rejected():
    r = raw(); r["trust"]["fingerprint_chek"] = "disabled"
    with pytest.raises(ConfigError, match="unknown"):
        _parse(r)


def test_non_https_rejected():
    r = raw(); r["trust"]["key_url"] = "http://yum.enpass.io/key"
    with pytest.raises(ConfigError, match="https"):
        _parse(r)


def test_fingerprint_modes():
    r = raw(); r["trust"]["fingerprint_check"] = "pinned"
    c = _parse(r)
    with pytest.raises(ConfigError, match="no trusted signing-key fingerprint"):
        c.trust.resolve_fingerprint({})
    assert c.trust.resolve_fingerprint({"ENPASS_SIGNING_KEY_FINGERPRINT": "7908 70E4 E1AD 3825 2092  696D 29CD 5AFE 0058 74D6"}) \
        == "790870E4E1AD38252092696D29CD5AFE005874D6"
    r2 = raw(); r2["trust"]["fingerprint_check"] = "disabled"
    c2 = _parse(r2)
    assert c2.trust.resolve_fingerprint({}) is None
    # a configured pin is still enforced when checking is disabled
    assert c2.trust.resolve_fingerprint({"ENPASS_SIGNING_KEY_FINGERPRINT": "790870E4E1AD38252092696D29CD5AFE005874D6"})
    r3 = raw(); r3["trust"]["fingerprint_check"] = "off"
    with pytest.raises(ConfigError):
        _parse(r3)


@pytest.mark.parametrize("bad", ["29CD5AFE005874D6", "005874D6", "", "Z" * 40, "790870E4E1AD38252092696D29CD5AFE005874D"])
def test_short_or_invalid_fingerprints_rejected(bad):
    with pytest.raises(ConfigError):
        normalize_fingerprint(bad)
