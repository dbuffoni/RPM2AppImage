"""Integration tests against a real Enpass build (R2A_BUILD_DIR=<build --out dir>).

These run in a *fresh* Fedora container that has only the declared host packages installed,
so they also validate that the AppImage's Fedora-native runtime assumptions hold on the target
Fedora release.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from rpm2appimage import deps, extract, source, trust
from rpm2appimage.config import load_app_config
from rpm2appimage.errors import TrustError

pytestmark = pytest.mark.enpass
ROOT = Path(__file__).resolve().parent.parent
CFG = load_app_config(ROOT / "apps" / "enpass" / "app.yaml")


@pytest.fixture(scope="module")
def m(enpass_build):
    return json.loads((enpass_build / "dist" / "build-manifest.json").read_text())


@pytest.fixture(scope="module")
def rpm(enpass_build, m):
    p = enpass_build / "work" / "rpm" / m["rpm"]["location"].rsplit("/", 1)[-1]
    assert p.exists(), "downloaded RPM missing from build directory"
    return p


@pytest.fixture(scope="module")
def tkey(enpass_build, m, tmp_path_factory):
    return trust.load_trusted_key(CFG.trust.key_url, m["signing_key"]["primary_fingerprint"],
                                  tmp_path_factory.mktemp("k"), key_file=enpass_build / "work" / "trust" / "downloaded-key.asc")


@pytest.fixture(scope="module")
def squashfs(enpass_build, m, tmp_path_factory):
    d = tmp_path_factory.mktemp("extract")
    img = enpass_build / "dist" / m["appimage"]["file"]
    cp = subprocess.run([str(img), "--appimage-extract"], cwd=d, capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr
    return d / "squashfs-root"


# ------------------------------------------------------------------ A. source
@pytest.mark.network
def test_repository_metadata_and_latest_resolution(tmp_path, m):
    res = source.resolve_latest(CFG, None, tmp_path)
    assert res.repo.repo_id == "enpass" and "/stable/" in res.baseurl and "x11" not in res.baseurl
    assert res.candidates > 1
    # the build used the newest package available at build time; a newer one may appear later
    from rpm2appimage.rpmver import EVR
    built = EVR(m["rpm"]["epoch"], m["rpm"]["version"], m["rpm"]["release"])
    assert res.package.evr >= built


@pytest.mark.network
def test_resolution_agrees_with_dnf(tmp_path):
    if not shutil.which("dnf5"):
        pytest.skip("dnf5 not available")
    res = source.resolve_latest(CFG, None, tmp_path / "py")
    reposd = tmp_path / "reposd"; reposd.mkdir()
    (reposd / "enpass.repo").write_text((tmp_path / "py" / "upstream.repo").read_text())
    cp = subprocess.run(["dnf5", "-q", f"--setopt=reposdir={reposd}", f"--setopt=cachedir={tmp_path / 'cache'}",
                         "--disablerepo=*", "--enablerepo=enpass", "repoquery", "--latest-limit=1",
                         "--arch=x86_64", "--qf", "%{name}-%{version}-%{release}.%{arch}\n", "enpass"],
                        capture_output=True, text=True, timeout=300)
    assert cp.returncode == 0, cp.stderr
    assert cp.stdout.strip().splitlines()[-1] == res.package.nevra


def test_rpm_download_matches_metadata(rpm, m):
    from rpm2appimage.util import sha256_file
    assert sha256_file(rpm) == m["rpm"]["sha256"]
    if m["rpm"]["checksum_type"] == "sha256":
        assert m["rpm"]["checksum"] == m["rpm"]["sha256"]
    assert rpm.stat().st_size == m["rpm"]["size"]


def test_rpm_signature_valid(tkey, rpm, tmp_path, m):
    r = trust.verify_rpm(tkey, rpm, tmp_path)
    assert r.verified and r.signatures and all(s["result"] == "OK" for s in r.signatures)
    assert m["verification"]["repomd_signature"]["primary_fingerprint"] == m["signing_key"]["primary_fingerprint"]


def test_incorrect_signing_key_rejected(rpm, tmp_path):
    home = tmp_path / "g"; home.mkdir(mode=0o700)
    subprocess.run(["gpg", "--homedir", str(home), "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                    "--quick-gen-key", "Wrong Key <wrong@example.invalid>", "rsa2048", "sign", "never"], check=True,
                   capture_output=True)
    fpr = next(l.split(":")[9] for l in subprocess.run(["gpg", "--homedir", str(home), "--with-colons", "-k"],
               capture_output=True, text=True).stdout.splitlines() if l.startswith("fpr"))
    asc = tmp_path / "wrong.asc"
    asc.write_text(subprocess.run(["gpg", "--homedir", str(home), "--armor", "--export", fpr], capture_output=True, text=True).stdout)
    wrong = trust.load_trusted_key("https://wrong.invalid/key", fpr, tmp_path / "w", key_file=asc)
    with pytest.raises(TrustError, match="NOKEY|signature"):
        trust.verify_rpm(wrong, rpm, tmp_path / "w")


def test_wrong_pin_rejected(enpass_build, tmp_path):
    with pytest.raises(TrustError, match="mismatch"):
        trust.load_trusted_key(CFG.trust.key_url, "0" * 40, tmp_path, key_file=enpass_build / "work/trust/downloaded-key.asc")


def test_corrupted_rpm_rejected(tkey, rpm, tmp_path):
    bad = tmp_path / "corrupt.rpm"
    shutil.copyfile(rpm, bad)
    with open(bad, "r+b") as fh:
        fh.seek(-4096, 2)
        b = fh.read(1)
        fh.seek(-4096, 2)
        fh.write(bytes([b[0] ^ 0xFF]))
    with pytest.raises(TrustError):
        trust.verify_rpm(tkey, bad, tmp_path)


# ------------------------------------------------------------------ B. extraction
def test_payload_matches_header_and_permissions(enpass_build, rpm):
    payload = enpass_build / "work" / "payload"
    assert extract.verify_against_header(rpm, payload) == []
    assert (payload / "opt/enpass/Enpass").stat().st_mode & 0o777 == 0o755
    assert (payload / "opt/enpass/qt.conf").stat().st_mode & 0o777 == 0o644


def test_inventory_identifies_executables_and_desktop(enpass_build):
    inv = json.loads((enpass_build / "reports" / "inventory.json").read_text())
    kinds = {f["path"]: f["kind"] for f in inv["files"]}
    assert kinds["opt/enpass/Enpass"] == "elf-executable"
    assert kinds["usr/share/applications/enpass.desktop"] == "desktop"
    assert sum(1 for k in kinds.values() if k == "elf-executable") >= 2
    assert any(k == "icon" for k in kinds.values())
    assert "postinstall" in inv["scriptlets_ignored"]


def test_required_resources_present(squashfs):
    for rel in ("AppRun", "enpass.desktop", "enpass.png", ".DirIcon", "opt/enpass/Enpass", "opt/enpass/qt.conf",
                "usr/share/icons/hicolor/256x256/apps/enpass.png", "usr/share/mime/packages/application-enpass.xml",
                "usr/share/rpm2appimage/build-info.json", "usr/bin/enpass"):
        assert os.path.lexists(squashfs / rel), rel


# ------------------------------------------------------------------ C. dependencies
def test_all_elf_dependencies_identified(enpass_build):
    rep = json.loads((enpass_build / "reports" / "dependencies.json").read_text())
    assert rep["summary"]["missing"] == 0
    needed = {n for e in rep["elf_files"] for n in e["needed"]}
    classified = {d["soname"] for d in rep["dependencies"]}
    assert needed <= classified
    assert {"libwayland-client.so.0", "libgtk-3.so.0", "libc.so.6"} <= needed


def test_host_libraries_not_duplicated(squashfs):
    pol = deps.load_policy(CFG.policy)
    for p in squashfs.rglob("*.so*"):
        assert not pol.is_never_bundle(p.name), f"fundamental host library bundled: {p}"


def test_required_application_libraries_bundled(enpass_build, squashfs):
    rep = json.loads((enpass_build / "reports" / "dependencies.json").read_text())
    for d in rep["dependencies"]:
        if d["category"] == "bundle":
            assert (squashfs / "usr/lib/rpm2appimage" / d["soname"]).exists()


def test_host_dependencies_satisfied_on_this_fedora(enpass_build):
    """Dynamic check, in the isolated test container, with the verified binary: the loader must
    resolve every library (the equivalent of ldd, but only after static analysis and signature checks)."""
    payload = enpass_build / "work" / "payload"
    for exe in ("opt/enpass/Enpass", "opt/enpass/crashpad_handler"):
        cp = subprocess.run(["/lib64/ld-linux-x86-64.so.2", "--list", str(payload / exe)], capture_output=True, text=True)
        assert cp.returncode == 0 and "not found" not in cp.stdout, cp.stdout + cp.stderr


def test_qt_plugin_requirements(enpass_build, squashfs):
    rep = json.loads((enpass_build / "reports" / "dependencies.json").read_text())
    qt = rep["qt"]
    assert qt["linkage"] == "static"            # Qt is compiled into opt/enpass/Enpass
    assert qt["wayland_plugin_present"]          # QWaylandIntegrationPlugin is linked in
    assert not list(squashfs.rglob("libqxcb*.so")) and not list(squashfs.rglob("xcbglintegrations"))
    assert not list(squashfs.rglob("platforms"))  # no external platform plugins needed or shipped


# ------------------------------------------------------------------ D. AppImage
def test_appimage_type2(enpass_build, m):
    img = enpass_build / "dist" / m["appimage"]["file"]
    with open(img, "rb") as fh:
        head = fh.read(16)
    assert head[:4] == b"\x7fELF" and head[8:11] == b"AI\x02"
    assert m["appimage"]["type"] == 2 and m["appimage"]["squashfs_magic_ok"]


def test_appimage_inspectable(enpass_build, m):
    img = enpass_build / "dist" / m["appimage"]["file"]
    cp = subprocess.run([str(img), "--appimage-offset"], capture_output=True, text=True)
    assert cp.returncode == 0 and int(cp.stdout.strip()) == m["appimage"]["squashfs_offset"]
    if shutil.which("unsquashfs"):
        cp = subprocess.run(["unsquashfs", "-o", cp.stdout.strip(), "-l", str(img)], capture_output=True, text=True)
        assert "squashfs-root/opt/enpass/Enpass" in cp.stdout


def test_sha256_verification(enpass_build, m):
    cp = subprocess.run(["sha256sum", "-c", m["appimage"]["checksum_file"]], cwd=enpass_build / "dist",
                        capture_output=True, text=True)
    assert cp.returncode == 0 and cp.stdout.strip().endswith(": OK")


def test_apprun_reports_build_info(enpass_build, m):
    img = enpass_build / "dist" / m["appimage"]["file"]
    env = {"PATH": os.environ["PATH"], "APPIMAGE_EXTRACT_AND_RUN": "1", "HOME": "/tmp"}
    cp = subprocess.run([str(img), "--rpm2appimage-info"], env=env, capture_output=True, text=True, timeout=300)
    assert cp.returncode == 0, cp.stderr
    assert json.loads(cp.stdout)["rpm_nevra"] == m["rpm"]["nevra"]


def test_desktop_entry(squashfs):
    d = (squashfs / "enpass.desktop").read_text()
    assert "Exec=enpass %U" in d and "Icon=enpass" in d and "x-scheme-handler/enpass;" in d
    # Apple redirects the iCloud (CloudKit) sign-in back to Enpass through this URL scheme. Without
    # it in the installed desktop entry, iCloud sign-in cannot complete from the AppImage.
    assert "x-scheme-handler/cloudkit-7adb8cc6tf.in.sinew.walletx;" in d
    assert os.readlink(squashfs / "usr/bin/enpass") == "../../AppRun"
    if shutil.which("desktop-file-validate"):
        cp = subprocess.run(["desktop-file-validate", str(squashfs / "enpass.desktop")], capture_output=True, text=True)
        assert cp.returncode == 0, cp.stdout + cp.stderr


def test_declared_host_packages_match_derived(m):
    """apps/enpass/app.yaml documents the host runtime; it must match what the build derived."""
    assert sorted(CFG.host_packages) == sorted(m["dependencies"]["host_packages"]), m["dependencies"]["host_packages"]
