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
    exe.write_text('#!/bin/sh\necho "QPA=${QT_QPA_PLATFORM:-} GDK=${GDK_BACKEND:-} ARGS=$*"\n'
                   'for v in HOME XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR '
                   'DBUS_SESSION_BUS_ADDRESS; do eval "echo ENV_$v=\\${$v-UNSET}"; done\n'
                   'echo "EXE=$0"\n')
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


def test_profile_and_session_environment_preserved(appdir, tmp_path):
    """Enpass keeps its settings, vault and cloud-sync tokens under HOME/XDG and talks to the
    keyring over the session bus. AppRun must hand all of these through unchanged, so that every
    launch (each with a different /tmp/.mount_* path) sees the same profile."""
    rt = tmp_path / "rt"; rt.mkdir(mode=0o700)
    s = socket.socket(socket.AF_UNIX); s.bind(str(rt / "wayland-0"))
    env = {"WAYLAND_DISPLAY": "wayland-0", "XDG_RUNTIME_DIR": str(rt), "HOME": str(tmp_path / "home"),
           "XDG_CONFIG_HOME": str(tmp_path / "cfg"), "XDG_DATA_HOME": str(tmp_path / "data"),
           "XDG_CACHE_HOME": str(tmp_path / "cache"), "DBUS_SESSION_BUS_ADDRESS": f"unix:path={rt}/bus"}
    try:
        runs = [_run(appdir, env) for _ in range(2)]
    finally:
        s.close()
    for cp in runs:
        assert cp.returncode == 0, cp.stderr
        for k, v in env.items():
            if k != "WAYLAND_DISPLAY":
                assert f"ENV_{k}={v}\n" in cp.stdout, cp.stdout
    assert runs[0].stdout == runs[1].stdout


def test_apprun_does_not_redirect_profile(appdir):
    code = "\n".join(l for l in (appdir / "AppRun").read_text().splitlines() if not l.lstrip().startswith("#"))
    for var in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "DBUS_SESSION_BUS_ADDRESS"):
        assert f"export {var}=" not in code and f"unset {var}" not in code and f"{var}=" not in code.replace(f"${{{var}", "")


# --------------------------------------------------------------- stable launch path
@pytest.fixture
def wayland_env(tmp_path):
    rt = tmp_path / "rt"; rt.mkdir(mode=0o700)
    s = socket.socket(socket.AF_UNIX); s.bind(str(rt / "wayland-0"))
    yield {"WAYLAND_DISPLAY": "wayland-0", "XDG_RUNTIME_DIR": str(rt), "HOME": str(tmp_path / "home"),
           "XDG_CACHE_HOME": str(tmp_path / "cache")}
    s.close()


def _mount_copy(appdir, dest):
    """Simulate a new AppImage launch: the same image content at a different (random) mount path."""
    import shutil
    shutil.copytree(appdir, dest, symlinks=True)
    return dest


def _exe(cp):
    assert cp.returncode == 0, cp.stderr
    return next(l[4:] for l in cp.stdout.splitlines() if l.startswith("EXE="))


def test_enpass_runs_from_the_same_path_on_every_launch(appdir, tmp_path, wayland_env):
    """Regression: from /tmp/.mount_* every launch had a new executable path, so Enpass (Qt
    single-instance keyed on that path) started a new instance per launch: one more tray icon each
    time, and the iCloud sign-in callback went to a new instance instead of the waiting one."""
    m1, m2 = _mount_copy(appdir, tmp_path / ".mount_EnpassAAAA"), _mount_copy(appdir, tmp_path / ".mount_EnpassBBBB")
    e1 = _exe(_run(m1, {**wayland_env, "APPIMAGE": str(tmp_path / "Enpass.AppImage")}))
    e2 = _exe(_run(m2, {**wayland_env, "APPIMAGE": str(tmp_path / "Enpass.AppImage")}, "cloudkit-x://cb"))
    assert e1 == e2
    stable = Path(e1).parents[2]
    assert stable.parent == Path(wayland_env["XDG_CACHE_HOME"]) / "rpm2appimage" / "enpass"
    assert (stable / ".rpm2appimage-complete").exists()
    assert (stable / "AppRun").read_bytes() == (appdir / "AppRun").read_bytes()
    assert not [p for p in stable.parent.iterdir() if ".tmp." in p.name]


def test_stable_copy_is_per_version_and_old_versions_are_pruned(appdir, tmp_path, wayland_env):
    env = {**wayland_env, "APPIMAGE": str(tmp_path / "Enpass.AppImage")}
    old = Path(_exe(_run(_mount_copy(appdir, tmp_path / "m1"), env))).parents[2]
    new_build = _mount_copy(appdir, tmp_path / "m2")
    (new_build / "usr/share/rpm2appimage/build-info.json").write_text('{"app": "enpass", "v": 2}')
    new = Path(_exe(_run(new_build, env))).parents[2]
    assert new != old and new.exists() and not old.exists()


def test_extracted_appimage_runs_in_place(appdir, wayland_env):
    assert _exe(_run(appdir, wayland_env)) == str(appdir / "opt/enpass/Enpass")
    assert not (Path(wayland_env["XDG_CACHE_HOME"]) / "rpm2appimage").exists()


def test_stable_path_opt_out(appdir, tmp_path, wayland_env):
    env = {**wayland_env, "APPIMAGE": "x", "RPM2APPIMAGE_STABLE_PATH": "0"}
    assert _exe(_run(appdir, env)) == str(appdir / "opt/enpass/Enpass")


def test_unwritable_cache_falls_back_to_mount(appdir, tmp_path, wayland_env):
    blocker = tmp_path / "not-a-dir"; blocker.write_text("")  # mkdir below a file fails, even as root
    cp = _run(appdir, {**wayland_env, "APPIMAGE": "x", "XDG_CACHE_HOME": str(blocker / "cache")})
    assert _exe(cp) == str(appdir / "opt/enpass/Enpass")
    assert "could not create" in cp.stderr


def test_stable_path_disabled_by_default(tmp_path):
    from rpm2appimage.config import RuntimeConfig
    assert RuntimeConfig(qt_platform="wayland", env={}, unset_env=()).stable_path is False
