"""AppImage Packager: AppImage Type 2 via pinned appimagetool + pinned type2 runtime.

linuxdeploy (and its Qt plugin) was evaluated: it deploys dependencies by walking ``ldd``
output and copying libraries/plugins from the build system, which conflicts with the
Fedora-native policy (host provides fundamental libraries) and, for Qt, would deploy X11 (xcb)
platform plugins. Dependency bundling is therefore done by our own policy-driven analyzer and
only ``appimagetool`` is used to produce the image.
"""

from __future__ import annotations

import os
import shutil
import struct
from dataclasses import dataclass
from pathlib import Path

import yaml

from .errors import PackagingError, TrustError
from .util import https_get, log, run, sha256_file

ROOT = Path(__file__).resolve().parent.parent
TOOLS_LOCK = ROOT / "tools.lock.yaml"


@dataclass
class Tool:
    name: str
    version: str
    url: str
    sha256: str
    path: Path


def fetch_tools(cache: Path, lock: Path = TOOLS_LOCK) -> dict[str, Tool]:
    spec = yaml.safe_load(lock.read_text())
    out = {}
    cache.mkdir(parents=True, exist_ok=True)
    for name in ("appimagetool", "type2-runtime"):
        s = spec[name]
        dest = cache / f"{name}-{s['version']}"
        if not dest.exists() or sha256_file(dest) != s["sha256"]:
            https_get(s["url"], dest, timeout=300)
        got = sha256_file(dest)
        if got != s["sha256"]:
            dest.unlink(missing_ok=True)
            raise TrustError(f"{name} {s['version']}: sha256 {got} does not match pinned {s['sha256']}")
        dest.chmod(0o755)
        out[name] = Tool(name, s["version"], s["url"], s["sha256"], dest)
    return out


def build_appimage(appdir: Path, output: Path, tools: dict[str, Tool], *, source_date_epoch: int | None = None) -> Path:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)
    env = dict(os.environ, ARCH="x86_64", APPIMAGE_EXTRACT_AND_RUN="1", NO_CLEANUP="1")
    if source_date_epoch is not None:
        env["SOURCE_DATE_EPOCH"] = str(source_date_epoch)
    cmd = [str(tools["appimagetool"].path), "--appimage-extract-and-run",
           "--runtime-file", str(tools["type2-runtime"].path), "--no-appstream", str(appdir), str(output)]
    cp = run(cmd, check=False, env=env, timeout=1800)
    log.info("appimagetool output:\n%s%s", cp.stdout, cp.stderr)
    if cp.returncode != 0 or not output.exists():
        raise PackagingError(f"appimagetool failed ({cp.returncode}):\n{cp.stdout}\n{cp.stderr}")
    output.chmod(0o755)
    return output


def appimage_info(path: Path) -> dict:
    """Static inspection: ELF runtime header, AppImage type magic and squashfs offset."""
    with open(path, "rb") as fh:
        head = fh.read(64)
        if head[:4] != b"\x7fELF":
            raise PackagingError("AppImage does not start with an ELF header")
        magic = head[8:11]
        e_shoff, = struct.unpack_from("<Q", head, 0x28)
        e_shentsize, e_shnum = struct.unpack_from("<HH", head, 0x3A)
        offset = e_shoff + e_shentsize * e_shnum
        fh.seek(offset)
        sq = fh.read(4)
    return {"elf": True, "magic": magic.hex(), "type": magic[2] if magic[:2] == b"AI" else None,
            "squashfs_offset": offset, "squashfs_magic_ok": sq == b"hsqs", "size": path.stat().st_size,
            "sha256": sha256_file(path)}


def write_checksum(path: Path) -> Path:
    out = path.with_name(path.name + ".sha256")
    out.write_text(f"{sha256_file(path)}  {path.name}\n")
    return out


def unsquash_list(path: Path, offset: int) -> list[str]:
    if shutil.which("unsquashfs") is None:
        return []
    cp = run(["unsquashfs", "-o", str(offset), "-l", "-d", "", str(path)], check=False)
    return [l.strip() for l in cp.stdout.splitlines() if l.strip() and not l.startswith(("Parallel", "Found"))]
