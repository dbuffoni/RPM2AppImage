"""AppDir Builder: assemble a standard AppDir from the extracted payload.

Layout::

    AppDir/
      AppRun                         generated Wayland-only launcher
      <id>.desktop                   desktop entry (Exec rewritten for AppImage use)
      <icon>.png  .DirIcon           top-level icon required by the AppImage spec
      opt/..., usr/share/...         payload, original directory structure preserved
      usr/lib/rpm2appimage/          bundled libraries (only when the policy requires any)
      usr/share/rpm2appimage/build-info.json   provenance embedded in the image
"""

from __future__ import annotations

import configparser
import fnmatch
import io
import os
import shutil
import stat
from pathlib import Path

from . import __version__
from .config import AppConfig
from .deps import DependencyReport, Policy, copy_bundled
from .errors import PackagingError
from .util import write_json

TEMPLATE = Path(__file__).parent / "templates" / "AppRun.sh"


def _match(rel: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(rel, p) or rel == p.rstrip("/") for p in patterns)


def copy_payload(payload: Path, appdir: Path, cfg: AppConfig, policy: Policy) -> list[str]:
    """Copy payload files preserving structure, modes and symlinks. Returns excluded paths."""
    excluded = []
    for dirpath, dirnames, filenames in os.walk(payload):
        rel_dir = Path(dirpath).relative_to(payload)
        keep_dirs = []
        for d in sorted(dirnames):
            rel = str(rel_dir / d) if str(rel_dir) != "." else d
            if policy.is_excluded(rel) or _match(rel, cfg.exclude):
                excluded.append(rel + "/")
                continue
            keep_dirs.append(d)
            src = Path(dirpath) / d
            if src.is_symlink():
                continue
            (appdir / rel).mkdir(parents=True, exist_ok=True)
            shutil.copystat(src, appdir / rel)
        dirnames[:] = keep_dirs
        for f in sorted(filenames):
            rel = str(rel_dir / f) if str(rel_dir) != "." else f
            if policy.is_excluded(rel) or _match(rel, cfg.exclude) or not _match(rel, cfg.include):
                excluded.append(rel)
                continue
            src, dst = Path(dirpath) / f, appdir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_symlink():
                os.symlink(os.readlink(src), dst)
            else:
                shutil.copy2(src, dst)
    return excluded


def rewrite_desktop(text: str, cfg: AppConfig, version: str) -> str:
    cp = configparser.RawConfigParser(interpolation=None, strict=False, delimiters=("=",))
    cp.optionxform = str  # type: ignore[assignment]
    cp.read_string(text)
    sec = "Desktop Entry"
    if not cp.has_section(sec):
        raise PackagingError("desktop file has no [Desktop Entry] section")
    exec_name = cfg.id
    args = f" {cfg.desktop.exec_args}" if cfg.desktop.exec_args else ""
    cp.set(sec, "Exec", f"{exec_name}{args}")
    if cp.has_option(sec, "TryExec"):
        cp.remove_option(sec, "TryExec")
    cp.set(sec, "Icon", cfg.desktop.icon_name)
    cp.set(sec, "X-AppImage-Version", version)
    cp.set(sec, "X-RPM2AppImage-Display", "wayland-only")
    buf = io.StringIO()
    cp.write(buf, space_around_delimiters=False)
    return buf.getvalue().rstrip() + "\n"


def best_icon(payload: Path, name: str) -> Path:
    cands = []
    for p in (payload / "usr/share/icons").rglob(f"{name}.*") if (payload / "usr/share/icons").exists() else []:
        if "/apps/" not in str(p) or p.suffix not in (".png", ".svg"):
            continue
        size = 10_000 if "scalable" in p.parts else int(next((x.split("x")[0] for x in p.parts if "x" in x and x.split("x")[0].isdigit()), "0"))
        cands.append((size, p))
    pix = payload / "usr/share/pixmaps"
    if pix.exists():
        cands += [(1, p) for p in pix.glob(f"{name}.*")]
    if not cands:
        raise PackagingError(f"icon {name!r} not found in payload")
    # prefer 256px PNG (AppImage recommendation), else the largest raster, else svg
    pngs = sorted((s, p) for s, p in cands if p.suffix == ".png")
    exact = [p for s, p in pngs if s == 256]
    return exact[0] if exact else (pngs[-1][1] if pngs else sorted(cands)[-1][1])


def render_apprun(cfg: AppConfig, report: DependencyReport, rpm_nevra: str, rpm_sha256: str, version: str,
                  host_libdirs: tuple[str, ...] = ("/usr/lib64", "/lib64")) -> str:
    host_sonames = sorted({d.soname for d in report.by_category("host")})
    exports = "\n".join(f"export {k}={_shq(v)}" for k, v in sorted(cfg.runtime.env.items()))
    unsets = "\n".join(f"unset {k}" for k in cfg.runtime.unset_env)
    t = TEMPLATE.read_text()
    repl = {
        "@@R2A_VERSION@@": __version__, "@@APP_NAME@@": cfg.name, "@@APP_VERSION@@": version,
        "@@RPM_NEVRA@@": rpm_nevra, "@@RPM_SHA256@@": rpm_sha256, "@@EXEC_RELPATH@@": cfg.desktop.exec_relpath,
        "@@HOST_SONAMES@@": " ".join(host_sonames), "@@HOST_LIBDIRS@@": " ".join(host_libdirs), "@@HOST_PACKAGES@@": " ".join(report.host_packages),
        "@@APP_ID@@": cfg.id, "@@STABLE_PATH@@": "1" if cfg.runtime.stable_path else "",
        "@@ENV_EXPORTS@@": "\n".join(x for x in (exports, unsets) if x),
    }
    for k, v in repl.items():
        t = t.replace(k, v)
    if "@@" in t:
        raise PackagingError("unreplaced placeholder in AppRun template")
    return t


def _shq(v: str) -> str:
    return "'" + v.replace("'", "'\\''") + "'"


def build_appdir(cfg: AppConfig, payload: Path, appdir: Path, policy: Policy, report: DependencyReport,
                 *, version: str, rpm_nevra: str, rpm_sha256: str, build_info: dict) -> dict:
    if appdir.exists():
        shutil.rmtree(appdir)
    appdir.mkdir(parents=True)
    exe = payload / cfg.desktop.exec_relpath
    if not exe.is_file() or not os.access(exe, os.X_OK):
        raise PackagingError(f"configured executable {cfg.desktop.exec_relpath} not found or not executable in payload")
    excluded = copy_payload(payload, appdir, cfg, policy)

    bundled = copy_bundled(report, appdir / "usr/lib/rpm2appimage") if report.by_category("bundle") else []

    dsrc = payload / cfg.desktop.desktop_file
    if not dsrc.is_file():
        raise PackagingError(f"desktop file {cfg.desktop.desktop_file} not in payload")
    desktop = rewrite_desktop(dsrc.read_text(encoding="utf-8"), cfg, version)
    (appdir / f"{cfg.id}.desktop").write_text(desktop, encoding="utf-8")
    inner = appdir / cfg.desktop.desktop_file
    inner.write_text(desktop, encoding="utf-8")

    icon = best_icon(payload, cfg.desktop.icon_name)
    top_icon = appdir / f"{cfg.desktop.icon_name}{icon.suffix}"
    shutil.copy2(icon, top_icon)
    os.symlink(top_icon.name, appdir / ".DirIcon")

    apprun = appdir / "AppRun"
    apprun.write_text(render_apprun(cfg, report, rpm_nevra, rpm_sha256, version, policy.host_search_paths))
    apprun.chmod(0o755)
    # AppImage-internal launcher name matching the desktop Exec (used by appimaged-style tools)
    bindir = appdir / "usr/bin"
    bindir.mkdir(parents=True, exist_ok=True)
    os.symlink("../../AppRun", bindir / cfg.id)

    write_json(appdir / "usr/share/rpm2appimage/build-info.json", build_info)
    return {"appdir": str(appdir), "excluded_payload": excluded, "bundled_libraries": bundled,
            "icon": str(icon.relative_to(payload)), "desktop_entry": desktop}


def appdir_size(appdir: Path) -> int:
    total = 0
    for dirpath, _d, files in os.walk(appdir):
        for f in files:
            p = Path(dirpath) / f
            if not p.is_symlink():
                total += p.stat().st_size
    return total


_ = stat  # re-exported for tests
