"""Hermetic end-to-end tests of the generic engine using a locally built, signed test RPM.

Covers: trust (good key, wrong pin, wrong signer, unsigned, corrupted, key-change detection),
metadata signature, extraction (permissions, inventory, scriptlets not run), dependency
classification (payload / host / bundle / missing), AppDir layout and AppImage Type 2 output.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from rpm2appimage import deps, extract, pipeline, source, trust
from rpm2appimage.config import load_app_config
from rpm2appimage.errors import DependencyError, TrustError

pytestmark = pytest.mark.fixture_rpm
ROOT = Path(__file__).resolve().parent.parent
HOST_LIBDIRS = [d for d in ("/usr/lib64", "/lib64", "/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu") if Path(d).is_dir()]


def write_app(tmp: Path, fixture, *, fingerprint_check="pinned", bundle_extra=("libz.so.1",), policy_extra=None) -> Path:
    pol = yaml.safe_load((ROOT / "policies" / "fedora-native.yaml").read_text())
    pol["host_search_paths"] = HOST_LIBDIRS
    pol.update(policy_extra or {})
    (tmp / "policy.yaml").write_text(yaml.safe_dump(pol))
    app = {
        "schema_version": 1, "id": "demo", "name": "Demo",
        "source": {"type": "rpm-repo", "repo_file_url": "https://repo.invalid/demo.repo", "repo_id": "demo",
                   "forbidden_repo_ids": ["demo-x11"], "package": "demo-app", "arch": "x86_64",
                   "require_repo_metadata_signature": True},
        "trust": {"key_url": "https://repo.invalid/KEY", "fingerprint_env": "DEMO_FPR", "fingerprint_check": fingerprint_check},
        "target": {"distro": "fedora", "release": 44, "arch": "x86_64", "display": "wayland"},
        "desktop": {"desktop_file": "usr/share/applications/demo.desktop", "icon_name": "demo", "exec": "opt/demo/demo"},
        "runtime": {"qt_platform": "wayland"},
        "dependencies": {"policy": "policy.yaml", "bundle_extra": list(bundle_extra)},
    }
    p = tmp / "app.yaml"
    p.write_text(yaml.safe_dump(app))
    return p


# ---------------------------------------------------------------- trust
def test_valid_signature_accepted(fixture, tmp_path):
    k = trust.load_trusted_key("https://repo.invalid/KEY", fixture.key_fpr, tmp_path, key_file=fixture.key_asc)
    r = trust.verify_rpm(k, fixture.signed_rpm, tmp_path)
    assert r.verified and all(s["result"] == "OK" for s in r.signatures)


def test_wrong_pinned_fingerprint_rejected(fixture, tmp_path):
    with pytest.raises(TrustError, match="fingerprint mismatch"):
        trust.load_trusted_key("https://repo.invalid/KEY", fixture.other_key_fpr, tmp_path, key_file=fixture.key_asc)


def test_package_signed_by_other_key_rejected(fixture, tmp_path):
    k = trust.load_trusted_key("https://repo.invalid/KEY", fixture.key_fpr, tmp_path, key_file=fixture.key_asc)
    with pytest.raises(TrustError, match="NOKEY|signature"):
        trust.verify_rpm(k, fixture.other_signed_rpm, tmp_path)


def test_incorrect_key_rejects_valid_package(fixture, tmp_path):
    k = trust.load_trusted_key("https://x.invalid/other", fixture.other_key_fpr, tmp_path, key_file=fixture.other_key_asc)
    with pytest.raises(TrustError):
        trust.verify_rpm(k, fixture.signed_rpm, tmp_path)


def test_unsigned_rejected(fixture, tmp_path):
    k = trust.load_trusted_key("https://repo.invalid/KEY", fixture.key_fpr, tmp_path, key_file=fixture.key_asc)
    with pytest.raises(TrustError, match="no OpenPGP signature"):
        trust.verify_rpm(k, fixture.unsigned_rpm, tmp_path)


@pytest.mark.parametrize("where", ["payload", "header"])
def test_corrupted_rpm_rejected(fixture, tmp_path, where):
    k = trust.load_trusted_key("https://repo.invalid/KEY", fixture.key_fpr, tmp_path, key_file=fixture.key_asc)
    bad = tmp_path / "corrupt.rpm"
    data = bytearray(fixture.signed_rpm.read_bytes())
    # header: flip a byte of the Summary string stored in the main (signed) header
    pos = len(data) - 200 if where == "payload" else data.index(b"RPM2AppImage test fixture") + 3
    data[pos] ^= 0xFF
    bad.write_bytes(bytes(data))
    with pytest.raises(TrustError):
        trust.verify_rpm(k, bad, tmp_path)


def test_unpinned_mode_detects_key_change(fixture, tmp_path):
    k = trust.load_trusted_key("https://repo.invalid/KEY", None, tmp_path, key_file=fixture.key_asc)
    assert k.trust_basis == "unpinned-vendor-key" and k.info.primary_fingerprint == fixture.key_fpr
    with pytest.raises(TrustError, match="changed"):
        trust.load_trusted_key("https://repo.invalid/KEY", None, tmp_path / "b", key_file=fixture.key_asc,
                               previous_fingerprint=fixture.other_key_fpr)
    ok = trust.load_trusted_key("https://repo.invalid/KEY", None, tmp_path / "c", key_file=fixture.key_asc,
                                previous_fingerprint=fixture.other_key_fpr, accept_key_change=True)
    assert ok.info.primary_fingerprint == fixture.key_fpr


def test_unpinned_mode_rejects_multi_key_files(fixture, tmp_path):
    both = tmp_path / "both.asc"
    both.write_text(fixture.key_asc.read_text() + fixture.other_key_asc.read_text())
    with pytest.raises(TrustError, match="primary keys"):
        trust.load_trusted_key("https://repo.invalid/KEY", None, tmp_path, key_file=both)
    # with a pin, only the pinned key is exported from a multi-key file
    k = trust.load_trusted_key("https://repo.invalid/KEY", fixture.key_fpr, tmp_path / "p", key_file=both)
    assert [x.primary_fingerprint for x in trust.inspect_keys(k.armored)] == [fixture.key_fpr]


def test_detached_metadata_signature(fixture, tmp_path):
    k = trust.load_trusted_key("https://repo.invalid/KEY", fixture.key_fpr, tmp_path, key_file=fixture.key_asc)
    md = fixture.repo_dir / "x86_64/repodata/repomd.xml"
    assert trust.verify_detached(k, md, md.with_suffix(".xml.asc")).valid
    tampered = tmp_path / "repomd.xml"
    tampered.write_text(md.read_text().replace("<revision>1<", "<revision>2<"))
    with pytest.raises(TrustError):
        trust.verify_detached(k, tampered, md.with_suffix(".xml.asc"))


# ---------------------------------------------------------------- source
def test_resolve_latest_from_signed_metadata(fixture, fake_https, tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_FPR", fixture.key_fpr)
    cfg = load_app_config(write_app(tmp_path, fixture))
    k = trust.load_trusted_key(cfg.trust.key_url, cfg.trust.resolve_fingerprint(), tmp_path / "k")
    res = source.resolve_latest(cfg, k, tmp_path / "repo")
    assert res.package.nevra == "demo-app-1.0-1.x86_64"  # 1.0 > 1.0~beta > 0.9, aarch64 ignored
    assert res.repo.repo_id == "demo" and res.repomd_signature["valid"]
    rpm = source.download(res.package, tmp_path / "dl")
    assert rpm.read_bytes() == fixture.signed_rpm.read_bytes()


def test_download_checksum_mismatch_rejected(fixture, fake_https, tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_FPR", fixture.key_fpr)
    cfg = load_app_config(write_app(tmp_path, fixture))
    k = trust.load_trusted_key(cfg.trust.key_url, cfg.trust.resolve_fingerprint(), tmp_path / "k")
    res = source.resolve_latest(cfg, k, tmp_path / "repo")
    res.package.checksum = "0" * 64
    with pytest.raises(TrustError, match="does not match"):
        source.download(res.package, tmp_path / "dl")


def test_metadata_signature_required(fixture, fake_https, tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_FPR", fixture.other_key_fpr)
    cfg = load_app_config(write_app(tmp_path, fixture))
    k = trust.load_trusted_key("https://x/other", fixture.other_key_fpr, tmp_path / "k", key_file=fixture.other_key_asc)
    with pytest.raises(TrustError):
        source.resolve_latest(cfg, k, tmp_path / "repo")


# ---------------------------------------------------------------- extraction
def test_extraction_preserves_permissions_and_inventory(fixture, tmp_path):
    root = extract.extract(fixture.signed_rpm, tmp_path / "payload")
    assert extract.verify_against_header(fixture.signed_rpm, root) == []
    assert (root / "opt/demo/demo").stat().st_mode & 0o777 == 0o755
    assert (root / "opt/demo/demo-helper").stat().st_mode & 0o777 == 0o750
    assert (root / "opt/demo/secret-mode-file").stat().st_mode & 0o777 == 0o600
    inv = extract.build_inventory(root, fixture.signed_rpm)
    kinds = {f.path: f.kind for f in inv.files}
    assert kinds["opt/demo/demo"] == "elf-executable"
    assert kinds["opt/demo/lib/libpriv.so.1"] == "elf-library"
    assert kinds["usr/share/applications/demo.desktop"] == "desktop"
    assert kinds["usr/share/icons/hicolor/256x256/apps/demo.png"] == "icon"
    assert "postinstall" in inv.scriptlets
    assert not Path("/tmp/rpm2appimage-scriptlet-ran").exists()


def test_tampered_extraction_detected(fixture, tmp_path):
    root = extract.extract(fixture.signed_rpm, tmp_path / "payload")
    (root / "opt/demo/demo").chmod(0o777)
    (root / "usr/share/applications/demo.desktop").write_text("tampered")
    probs = extract.verify_against_header(fixture.signed_rpm, root)
    assert any("mode mismatch: opt/demo/demo" in p for p in probs)
    assert any("digest mismatch: usr/share/applications/demo.desktop" in p for p in probs)


# ---------------------------------------------------------------- dependencies
def _policy(tmp_path, fixture, **extra):
    cfg = load_app_config(write_app(tmp_path, fixture, policy_extra=extra))
    return cfg, deps.load_policy(cfg.policy)


def test_dependency_classification(fixture, tmp_path):
    cfg, pol = _policy(tmp_path, fixture)
    root = extract.extract(fixture.signed_rpm, tmp_path / "payload")
    rep = deps.analyze(root, pol, bundle_extra=cfg.bundle_extra)
    cat = {d.soname: d.category for d in rep.dependencies}
    assert cat["libc.so.6"] == "host"            # glibc never bundled
    assert cat["libpriv.so.1"] == "payload"      # $ORIGIN/lib RUNPATH resolved inside the RPM
    assert cat["libz.so.1"] == "bundle"          # explicitly requested application library
    assert not rep.by_category("missing")
    elves = {e["path"] for e in rep.elf_files}
    assert {"opt/demo/demo", "opt/demo/demo-helper", "opt/demo/lib/libpriv.so.1"} <= elves


def test_host_default_when_not_requested(fixture, tmp_path):
    cfg, pol = _policy(tmp_path, fixture)
    root = extract.extract(fixture.signed_rpm, tmp_path / "payload")
    rep = deps.analyze(root, pol, bundle_extra=())
    assert {d.soname: d.category for d in rep.dependencies}["libz.so.1"] == "host"


def test_missing_dependency_detected(fixture, tmp_path):
    cfg, pol = _policy(tmp_path, fixture)
    root = extract.extract(fixture.signed_rpm, tmp_path / "payload")
    (root / "opt/demo/lib/libpriv.so.1").unlink()
    with pytest.raises(DependencyError, match="libpriv.so.1"):
        deps.analyze(root, pol)


def test_policy_rejects_bundling_glibc(tmp_path, fixture):
    with pytest.raises(Exception, match="both"):
        _policy(tmp_path, fixture, always_bundle=["libc.so.6"])


# ---------------------------------------------------------------- full pipeline + AppImage
@pytest.fixture
def built(fixture, fake_https, tmp_path_factory, monkeypatch):
    tmp = tmp_path_factory.mktemp("build")
    monkeypatch.setenv("DEMO_FPR", fixture.key_fpr)
    cfg = load_app_config(write_app(tmp, fixture))
    out = tmp / "out"
    m = pipeline.build(cfg, out, require_target_os=False)
    return cfg, out, m


def test_pipeline_manifest(built, fixture):
    cfg, out, m = built
    assert m["rpm"]["nevra"] == "demo-app-1.0-1.x86_64"
    assert m["signing_key"]["primary_fingerprint"] == fixture.key_fpr
    assert m["signing_key"]["trust_basis"] == "pinned-fingerprint"
    assert m["verification"]["repomd_signature"]["valid"]
    assert m["rpm"]["scriptlets_not_executed"] == ["postinstall"]
    assert m["release_tag"] == "demo-v1.0-fedora44-wayland-x86_64"
    assert json.loads((out / "dist/build-manifest.json").read_text())["inputs_sha256"] == m["inputs_sha256"]


def test_appdir_layout(built):
    cfg, out, m = built
    ad = out / "work/AppDir"
    assert os.access(ad / "AppRun", os.X_OK)
    assert (ad / "demo.desktop").read_text().count("Exec=demo %U") == 1
    assert os.readlink(ad / ".DirIcon") == "demo.png"
    assert (ad / "usr/lib/rpm2appimage/libz.so.1").exists()   # bundled
    assert not list(ad.rglob("libc.so*"))                    # host lib not duplicated
    assert not (ad / "usr/lib/.build-id").exists()
    assert (ad / "opt/demo/demo-helper").stat().st_mode & 0o777 == 0o750
    if shutil.which("desktop-file-validate"):
        cp = subprocess.run(["desktop-file-validate", str(ad / "demo.desktop")], capture_output=True, text=True)
        assert cp.returncode == 0, cp.stdout + cp.stderr


def test_appimage_type2_and_checksum(built, tmp_path):
    cfg, out, m = built
    img = out / "dist" / "Demo-x86_64.AppImage"
    head = img.read_bytes()[:16]
    assert head[:4] == b"\x7fELF" and head[8:11] == b"AI\x02"
    assert m["appimage"]["type"] == 2 and m["appimage"]["squashfs_magic_ok"]
    cp = subprocess.run(["sha256sum", "-c", img.name + ".sha256"], cwd=img.parent, capture_output=True, text=True)
    assert cp.returncode == 0 and ": OK" in cp.stdout
    # extraction with the embedded runtime
    cp = subprocess.run([str(img), "--appimage-extract"], cwd=tmp_path, capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr
    sq = tmp_path / "squashfs-root"
    assert (sq / "AppRun").exists() and (sq / "opt/demo/demo").exists()
    assert (sq / "usr/share/rpm2appimage/build-info.json").exists()
    # AppRun (via the runtime) refuses to start without Wayland
    env = {"PATH": os.environ["PATH"], "APPIMAGE_EXTRACT_AND_RUN": "1", "HOME": str(tmp_path), "DISPLAY": ":0"}
    cp = subprocess.run([str(img)], env=env, capture_output=True, text=True, cwd=tmp_path)
    assert cp.returncode == 78 and "Wayland only" in cp.stderr
    # info entry point works through the runtime
    cp = subprocess.run([str(img), "--rpm2appimage-info"], env=env, capture_output=True, text=True, cwd=tmp_path)
    assert json.loads(cp.stdout)["rpm_nevra"] == "demo-app-1.0-1.x86_64"
