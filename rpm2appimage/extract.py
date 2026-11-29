"""RPM Extractor: unpack the payload of a *verified* RPM without installing it.

Uses ``rpm2cpio | cpio``; never runs scriptlets and never executes payload binaries. The
extracted tree is cross-checked against the RPM header (file list, modes and digests) and an
inventory classifying executables, libraries, desktop files and resources is produced.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .elf import NotELF, is_elf, parse_elf
from .errors import ExtractionError
from .util import file_digest, log, run


@dataclass
class FileEntry:
    path: str          # payload path, relative, e.g. "opt/enpass/Enpass"
    type: str          # file | dir | symlink
    mode: str          # octal permission bits, e.g. "0755"
    size: int
    kind: str          # elf-executable | elf-library | elf-other | desktop | icon | mime | qt-conf | script | data | dir | symlink
    target: str | None = None
    elf: dict | None = None


@dataclass
class Inventory:
    root: str
    files: list[FileEntry] = field(default_factory=list)
    scriptlets: dict[str, str] = field(default_factory=dict)

    def by_kind(self, kind: str) -> list[FileEntry]:
        return [f for f in self.files if f.kind == kind]

    def record(self) -> dict:
        counts: dict[str, int] = {}
        for f in self.files:
            counts[f.kind] = counts.get(f.kind, 0) + 1
        return {"root": self.root, "counts": counts, "files": [asdict(f) for f in self.files],
                "scriptlets_ignored": sorted(self.scriptlets)}


def extract(rpm_path: Path, dest: Path) -> Path:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    r2c = subprocess.Popen(["rpm2cpio", str(rpm_path.resolve())], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    cpio = subprocess.run(["cpio", "-idm", "--quiet", "--no-absolute-filenames"], stdin=r2c.stdout,
                          cwd=dest, capture_output=True)
    r2c.stdout.close()  # type: ignore[union-attr]
    r2c_err = r2c.stderr.read().decode() if r2c.stderr else ""
    if r2c.wait() != 0 or cpio.returncode != 0:
        raise ExtractionError(f"payload extraction failed: {r2c_err} {cpio.stderr.decode()}")
    log.info("extracted %s into %s", rpm_path.name, dest)
    return dest


def header_files(rpm_path: Path) -> list[dict]:
    """File list from the RPM header (the package is already signature-verified)."""
    qf = "[%{FILENAMES}\\t%{FILEMODES:octal}\\t%{FILEDIGESTS}\\t%{FILELINKTOS}\\t%{FILEFLAGS:fflags}\\n]"
    cp = run(["rpm", "-qp", "--nosignature", "--nodigest", "--qf", qf, str(rpm_path)])
    out = []
    for line in cp.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        name, mode, digest, link, flags = parts[:5]
        out.append({"path": name, "mode": int(mode, 8), "digest": digest, "link": link, "flags": flags})
    return out


def header_digest_algo(rpm_path: Path) -> str:
    cp = run(["rpm", "-qp", "--nosignature", "--nodigest", "--qf", "%{FILEDIGESTALGO}", str(rpm_path)])
    return {"1": "md5", "2": "sha1", "8": "sha256", "9": "sha384", "10": "sha512"}.get(cp.stdout.strip(), "md5")


def scriptlets(rpm_path: Path) -> dict[str, str]:
    tags = {"preinstall": "%{PREIN}", "postinstall": "%{POSTIN}", "preuninstall": "%{PREUN}",
            "postuninstall": "%{POSTUN}", "pretrans": "%{PRETRANS}", "posttrans": "%{POSTTRANS}"}
    out = {}
    for name, tag in tags.items():
        body = run(["rpm", "-qp", "--nosignature", "--nodigest", "--qf", tag, str(rpm_path)]).stdout
        if body and body != "(none)":
            out[name] = body
    return out


def verify_against_header(rpm_path: Path, root: Path) -> list[str]:
    """Return a list of discrepancies between the extracted tree and the RPM header."""
    problems = []
    algo = header_digest_algo(rpm_path)
    for hf in header_files(rpm_path):
        rel = hf["path"].lstrip("/")
        p = root / rel
        if "g" in hf["flags"]:  # %ghost files are not in the payload
            continue
        if not os.path.lexists(p):
            problems.append(f"missing: {rel}")
            continue
        st = os.lstat(p)
        if stat.S_IFMT(st.st_mode) != stat.S_IFMT(hf["mode"]):
            problems.append(f"type mismatch: {rel}")
            continue
        if stat.S_ISLNK(st.st_mode):
            if os.readlink(p) != hf["link"]:
                problems.append(f"symlink target mismatch: {rel}")
            continue
        if stat.S_IMODE(st.st_mode) != stat.S_IMODE(hf["mode"]) and not stat.S_ISDIR(st.st_mode):
            problems.append(f"mode mismatch: {rel} {oct(stat.S_IMODE(st.st_mode))} != {oct(stat.S_IMODE(hf['mode']))}")
        if stat.S_ISREG(st.st_mode) and hf["digest"] and file_digest(p, algo) != hf["digest"]:
            problems.append(f"digest mismatch: {rel}")
    return problems


def classify(root: Path, rel: str, st: os.stat_result) -> FileEntry:
    p = root / rel
    mode = f"{stat.S_IMODE(st.st_mode):04o}"
    if stat.S_ISLNK(st.st_mode):
        return FileEntry(rel, "symlink", mode, 0, "symlink", target=os.readlink(p))
    if stat.S_ISDIR(st.st_mode):
        return FileEntry(rel, "dir", mode, 0, "dir")
    entry = FileEntry(rel, "file", mode, st.st_size, "data")
    if is_elf(p):
        try:
            info = parse_elf(p)
            entry.elf = asdict(info)
            entry.kind = ("elf-executable" if info.is_executable else
                          "elf-library" if info.is_shared_library else "elf-other")
        except (NotELF, ValueError, Exception) as exc:  # noqa: BLE001
            entry.kind = "elf-other"
            entry.elf = {"error": str(exc)}
    elif rel.endswith(".desktop"):
        entry.kind = "desktop"
    elif "/icons/" in f"/{rel}" or rel.endswith((".png", ".svg", ".xpm")) and "/pixmaps/" in f"/{rel}":
        entry.kind = "icon"
    elif rel.startswith("usr/share/mime/"):
        entry.kind = "mime"
    elif rel.endswith("qt.conf"):
        entry.kind = "qt-conf"
    elif st.st_mode & 0o111:
        with open(p, "rb") as fh:
            entry.kind = "script" if fh.read(2) == b"#!" else "data"
    return entry


def build_inventory(root: Path, rpm_path: Path | None = None) -> Inventory:
    inv = Inventory(root=str(root))
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            full = Path(dirpath) / name
            rel = str(full.relative_to(root))
            inv.files.append(classify(root, rel, os.lstat(full)))
    if rpm_path is not None:
        inv.scriptlets = scriptlets(rpm_path)
    return inv
