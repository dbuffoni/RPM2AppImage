"""AppRun behaviour: Wayland-only enforcement and no X11 fallback (no real app needed)."""

import os
import socket
import subprocess
from pathlib import Path

import pytest

from rpm2appimage.appdir import render_apprun
from rpm2appimage.config import load_app_config
from rpm2appimage.deps import Dependency, DependencyReport

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def appdir(tmp_path):
    cfg = load_app_config(ROOT / "apps" / "enpass" / "app.yaml")
    rep = DependencyReport("fedora-native", [], [Dependency("libc.so.6", "host")], ["glibc"], {})
    ad = tmp_path / "AppDir"
    exe = ad / cfg.desktop.exec_relpath
    exe.parent.mkdir(parents=True)
    # stand-in executable that reports the environment it was started with
    exe.write_text('#!/bin/sh\necho "QPA=${QT_QPA_PLATFORM:-} GDK=${GDK_BACKEND:-} ARGS=$*"\n')
    exe.chmod(0o755)
    (ad / "usr/share/rpm2appimage").mkdir(parents=True)
    (ad / "usr/share/rpm2appimage/build-info.json").write_text('{"app": "enpass"}')
    ar = ad / "AppRun"
    libdirs = tuple(d for d in ("/usr/lib64", "/lib64", "/lib/x86_64-linux-gnu") if Path(d).is_dir())
    ar.write_text(render_apprun(cfg, rep, "enpass-1-1.x86_64", "0" * 64, "1", libdirs))
    ar.chmod(0o755)
    return ad


def _run(ad, env, *args):
    base = {"PATH": os.environ["PATH"], "HOME": str(ad)}
    return subprocess.run([str(ad / "AppRun"), *args], env={**base, **env}, capture_output=True, text=True)


def test_no_wayland_display_is_a_clear_error_even_with_x11(appdir):
    cp = _run(appdir, {"DISPLAY": ":0", "QT_QPA_PLATFORM": "xcb"})
    assert cp.returncode == 78
    assert "Wayland only" in cp.stderr and "X11 is not supported" in cp.stderr
    assert "QPA=" not in cp.stdout  # the application was never started


def test_missing_socket_is_error(appdir, tmp_path):
    cp = _run(appdir, {"WAYLAND_DISPLAY": "wayland-99", "XDG_RUNTIME_DIR": str(tmp_path)})
    assert cp.returncode == 78 and "does not exist" in cp.stderr


def test_forces_wayland_and_overrides_user_xcb(appdir, tmp_path):
    rt = tmp_path / "rt"; rt.mkdir(mode=0o700)
    s = socket.socket(socket.AF_UNIX); s.bind(str(rt / "wayland-0"))
    try:
        cp = _run(appdir, {"WAYLAND_DISPLAY": "wayland-0", "XDG_RUNTIME_DIR": str(rt),
                           "QT_QPA_PLATFORM": "xcb", "GDK_BACKEND": "x11"}, "enpass://x")
    finally:
        s.close()
    assert cp.returncode == 0, cp.stderr
    assert "QPA=wayland GDK=wayland ARGS=enpass://x" in cp.stdout


def test_info_and_check(appdir, tmp_path):
    assert '"app": "enpass"' in _run(appdir, {}, "--rpm2appimage-info").stdout
    assert _run(appdir, {}, "--rpm2appimage-check").returncode == 78


def test_apprun_has_no_x11_fallback_text(appdir):
    code = [l for l in (appdir / "AppRun").read_text().splitlines() if not l.lstrip().startswith("#")]
    text = "\n".join(code) + "\n"
    assert "xcb" not in text and "x11" not in text.lower().replace("x11 is not supported", "")
    assert "export QT_QPA_PLATFORM=wayland\n" in text
