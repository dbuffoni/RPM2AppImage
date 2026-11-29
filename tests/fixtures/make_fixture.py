"""Build a small signed RPM (and a matching fake yum repository) for hermetic tests.

Requires gcc, zlib headers, rpmbuild, rpmsign and gpg. Everything is created in a temporary
directory with a throw-away GnuPG home; no system state is touched.
"""

from __future__ import annotations

import gzip
import hashlib
import os
import shutil
import subprocess
import textwrap
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent


@dataclass
class Fixture:
    root: Path
    gnupg: Path
    key_fpr: str
    key_asc: Path
    other_key_asc: Path
    other_key_fpr: str
    signed_rpm: Path
    unsigned_rpm: Path
    other_signed_rpm: Path
    repo_dir: Path


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def gen_key(home: Path, name: str) -> str:
    home.mkdir(parents=True, exist_ok=True)
    home.chmod(0o700)
    sh(["gpg", "--homedir", str(home), "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
        "--quick-gen-key", f"{name} <{name.lower().replace(' ', '-')}@example.invalid>", "rsa2048", "sign", "never"])
    out = sh(["gpg", "--homedir", str(home), "--batch", "--with-colons", "--list-keys"]).stdout
    return next(l.split(":")[9] for l in out.splitlines() if l.startswith("fpr"))


def build_rpm(work: Path, version: str = "1.0") -> Path:
    top = work / "rpmbuild"
    for d in ("SOURCES", "SPECS", "BUILD", "RPMS", "SRPMS", "BUILDROOT"):
        (top / d).mkdir(parents=True, exist_ok=True)
    binary = work / "demo"
    sh(["gcc", "-O1", "-o", str(binary), str(HERE / "demo.c"), "-lz"])
    # a payload-private shared library exercising $ORIGIN RUNPATH resolution
    (work / "priv.c").write_text("int priv_answer(void) { return 42; }\n")
    sh(["gcc", "-shared", "-fPIC", "-Wl,-soname,libpriv.so.1", "-o", str(work / "libpriv.so.1"), str(work / "priv.c")])
    (work / "user.c").write_text("int priv_answer(void); int main(void){return priv_answer()==42?0:1;}\n")
    sh(["gcc", "-o", str(work / "demo-helper"), str(work / "user.c"), f"-L{work}", "-l:libpriv.so.1",
        "-Wl,-rpath,$ORIGIN/lib"])
    (work / "demo.desktop").write_text(textwrap.dedent("""\
        [Desktop Entry]
        Type=Application
        Name=Demo
        Exec=/opt/demo/demo %U
        Icon=demo
        Categories=Utility;
        """))
    # 1x1 PNG
    png = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010806000000"
                        "1f15c4890000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082")
    (work / "demo.png").write_bytes(png)
    spec = top / "SPECS" / "demo.spec"
    spec.write_text(textwrap.dedent(f"""\
        Name: demo-app
        Version: {version}
        Release: 1
        Summary: RPM2AppImage test fixture
        License: MIT
        BuildArch: x86_64
        AutoReqProv: no
        %global debug_package %{{nil}}
        %global __os_install_post %{{nil}}
        %description
        Test fixture.
        %install
        install -Dm0755 {binary} %{{buildroot}}/opt/demo/demo
        install -Dm0750 {work}/demo-helper %{{buildroot}}/opt/demo/demo-helper
        install -Dm0644 {work}/libpriv.so.1 %{{buildroot}}/opt/demo/lib/libpriv.so.1
        install -Dm0644 {work}/demo.desktop %{{buildroot}}/usr/share/applications/demo.desktop
        install -Dm0644 {work}/demo.png %{{buildroot}}/usr/share/icons/hicolor/256x256/apps/demo.png
        install -Dm0600 /dev/null %{{buildroot}}/opt/demo/secret-mode-file
        %post
        echo "this scriptlet must never run" > /tmp/rpm2appimage-scriptlet-ran
        %files
        /opt/demo
        /usr/share/applications/demo.desktop
        /usr/share/icons/hicolor/256x256/apps/demo.png
        """))
    sh(["rpmbuild", "--define", f"_topdir {top}", "-bb", str(spec)])
    return next((top / "RPMS" / "x86_64").glob("demo-app-*.rpm"))


def sign(rpm: Path, home: Path, fpr: str, dest: Path) -> Path:
    shutil.copyfile(rpm, dest)
    sh(["rpmsign", "--define", f"_gpg_path {home}", "--define", f"_gpg_name {fpr}",
        "--define", "_gpg_sign_cmd_extra_args --pinentry-mode loopback --passphrase ''", "--addsign", str(dest)])
    return dest


def export(home: Path, fpr: str, dest: Path) -> Path:
    dest.write_text(sh(["gpg", "--homedir", str(home), "--batch", "--armor", "--export", fpr]).stdout)
    return dest


def make_repo(repo: Path, rpm: Path, home: Path, fpr: str, *, versions: list[tuple[str, str]]) -> None:
    """Write a minimal yum repository (repomd.xml + primary.xml.gz + detached signature)."""
    (repo / "x86_64" / "repodata").mkdir(parents=True, exist_ok=True)
    pk = repo / "x86_64" / rpm.name
    shutil.copyfile(rpm, pk)
    sha = hashlib.sha256(pk.read_bytes()).hexdigest()
    pkgs = []
    for ver, rel in versions:
        is_real = rpm.name == f"demo-app-{ver}-{rel}.x86_64.rpm"
        loc = rpm.name if is_real else f"demo-app-{ver}-{rel}.x86_64.rpm"
        pkgs.append(f"""<package type="rpm"><name>demo-app</name><arch>x86_64</arch>
<version epoch="0" ver="{ver}" rel="{rel}"/><checksum type="sha256" pkgid="YES">{sha if is_real else '0'*64}</checksum>
<size package="{pk.stat().st_size if is_real else 1}"/><location href="{loc}"/></package>""")
    # a different arch and a forbidden-name package that must be ignored
    pkgs.append("""<package type="rpm"><name>demo-app</name><arch>aarch64</arch><version epoch="0" ver="99" rel="1"/>
<checksum type="sha256" pkgid="YES">0</checksum><size package="1"/><location href="x.rpm"/></package>""")
    primary = ('<?xml version="1.0"?><metadata xmlns="http://linux.duke.edu/metadata/common" '
               'xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="%d">%s</metadata>' % (len(pkgs), "".join(pkgs)))
    blob = gzip.compress(primary.encode())
    psha = hashlib.sha256(blob).hexdigest()
    (repo / "x86_64" / "repodata" / f"{psha}-primary.xml.gz").write_bytes(blob)
    repomd = (f'<?xml version="1.0"?><repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>1</revision>'
              f'<data type="primary"><checksum type="sha256">{psha}</checksum>'
              f'<location href="repodata/{psha}-primary.xml.gz"/></data></repomd>')
    (repo / "x86_64" / "repodata" / "repomd.xml").write_text(repomd)
    sh(["gpg", "--homedir", str(home), "--batch", "--yes", "--local-user", fpr, "--armor", "--detach-sign",
        "--output", str(repo / "x86_64" / "repodata" / "repomd.xml.asc"), str(repo / "x86_64" / "repodata" / "repomd.xml")])
    (repo / "demo.repo").write_text(textwrap.dedent("""\
        [demo]
        name=demo
        baseurl=https://repo.invalid/stable/$basearch/
        gpgcheck=1
        gpgkey=https://repo.invalid/KEY
        enabled=1

        [demo-x11]
        name=demo x11
        baseurl=https://repo.invalid/x11/$basearch/
        gpgcheck=1
        enabled=0
        """))


def make_fixture(root: Path) -> Fixture:
    root.mkdir(parents=True, exist_ok=True)
    home, other = root / "gnupg", root / "gnupg-other"
    fpr = gen_key(home, "RPM2AppImage Test Signing")
    ofpr = gen_key(other, "Untrusted Other")
    rpm = build_rpm(root / "build")
    unsigned = root / "demo-app-unsigned.rpm"
    shutil.copyfile(rpm, unsigned)
    signed = sign(rpm, home, fpr, root / rpm.name)
    other_signed = sign(rpm, other, ofpr, root / "demo-app-other-signed.rpm")
    repo = root / "repo"
    make_repo(repo, signed, home, fpr, versions=[("0.9", "1"), ("1.0", "1"), ("1.0~beta", "1")])
    return Fixture(root, home, fpr, export(home, fpr, root / "test-key.asc"), export(other, ofpr, root / "other-key.asc"),
                   ofpr, signed, unsigned, other_signed, repo)


if __name__ == "__main__":  # pragma: no cover
    import sys
    f = make_fixture(Path(sys.argv[1]))
    print(f)
