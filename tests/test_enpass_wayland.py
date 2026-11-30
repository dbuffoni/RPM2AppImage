"""Graphical Wayland tests for the Enpass AppImage (headless sway and weston, no XWayland).

Nothing here touches real vault data: HOME and all XDG directories are fresh temporary
directories, so Enpass starts in its first-run state.

Findings that are informational (native messaging, autostart, keyring) are written to
``$R2A_TEST_REPORT_DIR/functional-report.json`` together with logs and screenshots.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

from rpm2appimage.config import load_app_config
from wayland_harness import SessionBus, SwayHeadless, WestonHeadless, wait_for

pytestmark = [pytest.mark.enpass, pytest.mark.wayland]
ROOT = Path(__file__).resolve().parent.parent
CFG = load_app_config(ROOT / "apps" / "enpass" / "app.yaml")
REPORT_DIR = Path(os.environ.get("R2A_TEST_REPORT_DIR", "/tmp/r2a-test-report"))
REPORT: dict = {}
QT_LOG_RULES = "qt.qpa.plugin=true;qt.qpa.wayland*=true;qt.qpa.xcb*=true"


def _need(*tools):
    miss = [t for t in tools if not shutil.which(t)]
    if miss:
        pytest.skip(f"missing tools: {miss}")


@pytest.fixture(scope="module", autouse=True)
def _write_report():
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    yield
    (REPORT_DIR / "functional-report.json").write_text(json.dumps(REPORT, indent=2, sort_keys=True, default=str))


@pytest.fixture(scope="module")
def appimage(enpass_build):
    m = json.loads((enpass_build / "dist" / "build-manifest.json").read_text())
    return enpass_build / "dist" / m["appimage"]["file"]


def _home(tmp: Path) -> dict[str, str]:
    h = tmp / "home"
    for d in ("", ".config", ".local/share", ".cache", ".local/state"):
        (h / d).mkdir(parents=True, exist_ok=True)
    return {"HOME": str(h), "XDG_CONFIG_HOME": str(h / ".config"), "XDG_DATA_HOME": str(h / ".local/share"),
            "XDG_CACHE_HOME": str(h / ".cache"), "XDG_STATE_HOME": str(h / ".local/state")}


def _launch(img: Path, env: dict, log: Path, *args: str) -> subprocess.Popen:
    full = {k: v for k, v in env.items() if k not in ("DISPLAY", "XAUTHORITY", "QT_QPA_PLATFORM")}
    full.update(APPIMAGE_EXTRACT_AND_RUN="1", QT_LOGGING_RULES=QT_LOG_RULES, QT_FORCE_STDERR_LOGGING="1")
    return subprocess.Popen([str(img), *args], env=full, stdout=open(log, "w"), stderr=subprocess.STDOUT,
                            start_new_session=True)


def _children(pid: int) -> list[int]:
    out = []
    for p in Path("/proc").iterdir():
        if p.name.isdigit():
            try:
                if int((p / "stat").read_text().rsplit(")", 1)[1].split()[1]) == pid:
                    out.append(int(p.name))
            except (OSError, ValueError, IndexError):
                pass
    return out


def _tree(pid: int) -> list[int]:
    res, todo = [], [pid]
    while todo:
        p = todo.pop()
        res.append(p)
        todo += _children(p)
    return res


@pytest.fixture(scope="module")
def running(appimage, tmp_path_factory):
    """Enpass running in headless sway with a private session bus and an empty profile."""
    _need("sway", "swaymsg", "dbus-daemon", "dbus-send")
    tmp = tmp_path_factory.mktemp("sway-run")
    with SessionBus() as bus, SwayHeadless(tmp / "sway") as sway:
        blank = REPORT_DIR / "sway-before-launch.png"
        sway.screenshot(blank)
        env = {**sway.env, **_home(tmp), "DBUS_SESSION_BUS_ADDRESS": bus.address}
        log = REPORT_DIR / "enpass-sway.log"
        proc = _launch(appimage, env, log)
        t0 = time.monotonic()
        rx_app, rx_title = re.compile(CFG.tests.app_id_regex), re.compile(CFG.tests.title_regex)

        def find():
            vs = [v for v in sway.views() if rx_app.search(v.get("app_id") or "") or rx_title.search(v.get("name") or "")]
            return vs or None
        views = wait_for(find, CFG.tests.startup_timeout, 1.0)
        REPORT["startup_seconds"] = round(time.monotonic() - t0, 1) if views else None
        REPORT["sway_views"] = sway.views()
        time.sleep(5)  # let the first frame render and D-Bus registrations settle
        yield {"proc": proc, "sway": sway, "bus": bus, "env": env, "log": log, "views": views or [], "tmp": tmp,
               "blank": blank, "home": Path(env["HOME"])}
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
        REPORT["sway_log_tail"] = (sway.log.read_text()[-4000:] if sway.log.exists() else "")


def test_wayland_session_available(running):
    sway = running["sway"]
    assert (sway.runtime / sway.socket_name).is_socket()
    assert "DISPLAY" not in running["env"]
    assert not Path("/tmp/.X11-unix").exists() or not any(Path("/tmp/.X11-unix").iterdir()), "an X server is running"


def test_apprun_check_passes_in_wayland_session(appimage, running):
    env = {k: v for k, v in running["env"].items()} | {"APPIMAGE_EXTRACT_AND_RUN": "1"}
    cp = subprocess.run([str(appimage), "--rpm2appimage-check"], env=env, capture_output=True, text=True, timeout=300)
    assert cp.returncode == 0, cp.stderr
    assert "Wayland session OK" in cp.stdout


def test_main_window_appears(running):
    assert running["views"], f"no Enpass window within {CFG.tests.startup_timeout}s; log:\n" + running["log"].read_text()[-3000:]
    v = running["views"][0]
    REPORT["main_window"] = v
    assert v["visible"] and v["rect"]["width"] > 100 and v["rect"]["height"] > 100


def test_window_is_native_wayland_not_xwayland(running):
    assert running["views"]
    assert all(v["shell"] == "xdg_shell" for v in running["views"]), running["views"]


def test_qt_selected_wayland_platform_plugin(running):
    log = running["log"].read_text()
    pid = running["views"][0]["pid"] if running["views"] else running["proc"].pid
    environ = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
    REPORT["process_qpa_env"] = [e.decode() for e in environ if e.startswith((b"QT_QPA", b"GDK_BACKEND", b"DISPLAY", b"WAYLAND_DISPLAY"))]
    assert b"QT_QPA_PLATFORM=wayland" in environ
    assert not any(e.startswith(b"DISPLAY=") for e in environ)
    assert re.search(r"qt\.qpa\.wayland", log), "no Qt Wayland platform log output (QT_LOGGING_RULES)"
    assert "qt.qpa.xcb" not in log


def test_no_fatal_errors_or_missing_libraries(running):
    log = running["log"].read_text()
    REPORT["enpass_log_tail"] = log[-6000:]
    for pat in CFG.tests.forbidden_log_patterns:
        assert pat not in log, f"forbidden log pattern {pat!r} found"
    assert running["proc"].poll() is None, f"Enpass exited early ({running['proc'].returncode})"


def test_screenshot_shows_content(running):
    _need("grim")
    shot = REPORT_DIR / "enpass-main-window.png"
    assert running["sway"].screenshot(shot)
    blank = running["blank"]
    assert shot.stat().st_size > blank.stat().st_size * 2, "screenshot looks empty compared to the bare desktop"
    REPORT["screenshot"] = {"file": shot.name, "bytes": shot.stat().st_size, "blank_bytes": blank.stat().st_size}


def test_dbus_integration(running):
    bus, pids = running["bus"], set(_tree(running["proc"].pid))
    owned = {n: bus.pid_of(n) for n in bus.names() if n != "org.freedesktop.DBus"}
    mine = sorted(n for n, p in owned.items() if p in pids)
    REPORT["dbus_names_owned_by_enpass"] = mine
    assert mine, f"Enpass holds no session-bus connection (bus names: {owned})"


def test_native_messaging_integration_report(running):
    home = running["home"]
    manifests = [p for p in home.rglob("*.json") if "native" in str(p).lower() or "NativeMessaging" in str(p)]
    found = []
    for p in manifests:
        try:
            data = json.loads(p.read_text())
        except Exception:  # noqa: BLE001
            data = {}
        target = data.get("path")
        found.append({"manifest": str(p.relative_to(home)), "name": data.get("name"), "path": target,
                      "path_exists_while_running": bool(target and Path(target).exists()),
                      "path_in_ephemeral_mount": bool(target and ("/tmp/.mount_" in target or "appimage_extracted" in target))})
    REPORT["native_messaging"] = found
    for f in found:  # whatever Enpass registers must at least be valid while it runs
        assert f["path_exists_while_running"], f


def test_autostart_and_config_paths_report(running):
    home = running["home"]
    REPORT["files_created_in_home"] = sorted(str(p.relative_to(home)) for p in home.rglob("*") if p.is_file())[:200]
    auto = home / ".config/autostart"
    REPORT["autostart_entries"] = {p.name: p.read_text() for p in auto.glob("*.desktop")} if auto.exists() else {}


def test_secret_service_evaluation(running):
    names = running["bus"].names()
    REPORT["secret_service"] = {"org.freedesktop.secrets_on_bus": "org.freedesktop.secrets" in names,
                                "note": "no keyring daemon is started in CI; Enpass vaults are protected by the master password"}


def _enpass_exes() -> dict[int, str]:
    out = {}
    for p in Path("/proc").iterdir():
        if p.name.isdigit():
            try:
                exe = os.readlink(p / "exe")
            except OSError:
                continue
            if exe.endswith("/" + CFG.desktop.exec_relpath):
                out[int(p.name)] = exe
    return out


def test_runs_from_stable_path(running):
    """Enpass must not run from the random AppImage mount path (see runtime.stable_path)."""
    exes = _enpass_exes()
    REPORT["enpass_executables"] = exes
    assert exes, "no Enpass process found"
    cache = Path(running["env"]["XDG_CACHE_HOME"]) / "rpm2appimage" / CFG.id
    assert all(Path(e).is_relative_to(cache) for e in exes.values()), exes


def test_second_launch_reuses_running_instance(running, appimage, tmp_path):
    """Regression for duplicate tray icons and the lost iCloud sign-in: a second launch (as done by
    the desktop entry for a URL-scheme callback) must hand over to the running Enpass and exit,
    not start a second instance. The second launch uses a copy of the AppImage at another path,
    so the image is mounted or extracted somewhere else, as on a real second start."""
    before = _enpass_exes()
    second = tmp_path / "Enpass-copy.AppImage"
    shutil.copy2(appimage, second)
    log = REPORT_DIR / "enpass-second-launch.log"
    proc = _launch(second, running["env"], log, "enpass://rpm2appimage-test")
    exited = wait_for(lambda: proc.poll() is not None, 60, 1)
    after = _enpass_exes()
    REPORT["second_launch"] = {"exited": bool(exited), "returncode": proc.returncode, "before": before,
                               "after": after, "log_tail": log.read_text()[-2000:]}
    if not exited:
        os.killpg(proc.pid, signal.SIGKILL)
    assert exited, "second launch kept running: Enpass started a second instance"
    assert set(after) == set(before), f"Enpass processes changed: {before} -> {after}"
    assert running["proc"].poll() is None, "the first Enpass instance exited"


def test_window_closes_and_process_exits_cleanly(running):
    sway, proc = running["sway"], running["proc"]
    assert running["views"]
    pid = running["views"][0]["pid"]
    sway.msg(f"[pid={pid}] kill")  # xdg_toplevel.close, as a user clicking the close button
    gone = wait_for(lambda: not [v for v in sway.views() if v["pid"] == pid], 20)
    REPORT["close"] = {"window_closed": bool(gone)}
    assert gone, "window did not close"
    exited = wait_for(lambda: proc.poll() is not None, 10)
    if not exited:  # Enpass keeps running in the background (tray) after closing its window
        REPORT["close"]["kept_running_after_window_close"] = True
        os.killpg(proc.pid, signal.SIGTERM)
        exited = wait_for(lambda: proc.poll() is not None, 30)
    REPORT["close"]["exit_code"] = proc.returncode
    assert exited, "Enpass did not terminate after SIGTERM"
    assert proc.returncode in (0, 143, -15), f"unclean exit {proc.returncode}"
    assert "Segmentation fault" not in running["log"].read_text()


def test_runs_under_weston_headless(appimage, tmp_path):
    _need("weston", "dbus-daemon")
    with SessionBus() as bus, WestonHeadless(tmp_path / "weston") as w:
        env = {**w.env, **_home(tmp_path), "DBUS_SESSION_BUS_ADDRESS": bus.address}
        log = REPORT_DIR / "enpass-weston.log"
        proc = _launch(appimage, env, log)
        try:
            ok = wait_for(lambda: "qt.qpa.wayland" in log.read_text() and proc.poll() is None, 60, 1)
            time.sleep(15)
            alive = proc.poll() is None
            text = log.read_text()
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(30)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
        REPORT["weston"] = {"alive_after_15s": alive, "log_tail": text[-3000:]}
        assert ok and alive, text[-3000:]
        assert "qt.qpa.xcb" not in text
        for pat in CFG.tests.forbidden_log_patterns:
            assert pat not in text


def test_missing_wayland_is_clear_error_not_x11_fallback(appimage, tmp_path):
    env = {"PATH": os.environ["PATH"], **_home(tmp_path), "APPIMAGE_EXTRACT_AND_RUN": "1", "DISPLAY": ":0",
           "XDG_RUNTIME_DIR": str(tmp_path)}
    cp = subprocess.run([str(appimage)], env=env, capture_output=True, text=True, timeout=300)
    assert cp.returncode == 78
    assert "Wayland only" in cp.stderr and "X11 is not supported" in cp.stderr


def test_qt_itself_does_not_fall_back_to_xcb(enpass_build, tmp_path):
    """Bypass AppRun: start the verified binary with QT_QPA_PLATFORM=wayland and a dead socket.
    Qt must fail on the Wayland plugin and must not try xcb."""
    exe = enpass_build / "work" / "payload" / "opt/enpass/Enpass"
    rt = tmp_path / "rt"; rt.mkdir(mode=0o700)
    env = {"PATH": os.environ["PATH"], **_home(tmp_path), "XDG_RUNTIME_DIR": str(rt), "WAYLAND_DISPLAY": "wayland-none",
           "QT_QPA_PLATFORM": "wayland", "QT_LOGGING_RULES": QT_LOG_RULES, "DISPLAY": ":99"}
    cp = subprocess.run([str(exe)], env=env, capture_output=True, text=True, timeout=60)
    out = cp.stdout + cp.stderr
    REPORT["qt_no_wayland_output"] = out[-3000:]
    assert cp.returncode != 0
    assert "wayland" in out.lower()
    assert "qt.qpa.xcb" not in out and "xcb_connect" not in out


def test_runs_through_fuse_mount_when_available(appimage, tmp_path):
    """Real AppImage execution path (FUSE mount instead of extract-and-run)."""
    if not (Path("/dev/fuse").exists() and shutil.which("fusermount3") and os.access("/dev/fuse", os.W_OK)):
        pytest.skip("FUSE not available in this environment")
    env = {"PATH": os.environ["PATH"], **_home(tmp_path)}
    cp = subprocess.run([str(appimage), "--rpm2appimage-info"], env=env, capture_output=True, text=True, timeout=120)
    REPORT["fuse_run"] = {"returncode": cp.returncode, "stderr": cp.stderr[-500:]}
    assert cp.returncode == 0, cp.stderr
