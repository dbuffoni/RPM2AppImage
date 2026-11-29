"""Headless Wayland test environments (no X11, no XWayland).

* ``SwayHeadless`` - wlroots headless backend with the pixman renderer and ``xwayland disable``.
  Used for window-level assertions: ``swaymsg -t get_tree`` exposes every toplevel with its
  ``app_id``, title and ``shell`` (``xdg_shell`` for native Wayland clients, ``xwayland`` for X11
  clients - which cannot exist here), and ``grim`` takes screenshots via wlr-screencopy.
* ``WestonHeadless`` - the reference compositor's headless backend (pixman renderer, no
  XWayland module), used as a second, independent compositor for start-up/plugin checks.
* ``SessionBus`` - a private D-Bus session bus.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path


def wait_for(pred, timeout: float, interval: float = 0.25):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        v = pred()
        if v:
            return v
        time.sleep(interval)
    return None


class SessionBus:
    def __init__(self):
        self.proc = None
        self.address = None

    def __enter__(self):
        self.proc = subprocess.Popen(["dbus-daemon", "--session", "--nofork", "--nopidfile", "--print-address=1"],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.address = self.proc.stdout.readline().strip()
        if not self.address:
            raise RuntimeError("dbus-daemon did not start")
        return self

    def __exit__(self, *exc):
        if self.proc:
            self.proc.terminate()
            self.proc.wait(10)

    def call(self, *args: str) -> str:
        env = dict(os.environ, DBUS_SESSION_BUS_ADDRESS=self.address)
        return subprocess.run(["dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.DBus",
                               "/org/freedesktop/DBus", *args], env=env, capture_output=True, text=True).stdout

    def names(self) -> list[str]:
        out = self.call("org.freedesktop.DBus.ListNames")
        return [l.split('"')[1] for l in out.splitlines() if l.strip().startswith('string "')]

    def pid_of(self, name: str) -> int | None:
        out = self.call("org.freedesktop.DBus.GetConnectionUnixProcessID", f"string:{name}")
        for l in out.splitlines():
            if "uint32" in l:
                return int(l.split()[-1])
        return None


class _Compositor:
    name = "compositor"

    def __init__(self, workdir: Path | None = None):
        self.dir = Path(workdir or tempfile.mkdtemp(prefix=f"r2a-{self.name}-"))
        self.runtime = self.dir / "xdg-runtime"
        self.runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.log = self.dir / f"{self.name}.log"
        self.proc: subprocess.Popen | None = None
        self.socket_name = f"wayland-r2a-{self.name}"

    @property
    def env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY")}
        env.update(XDG_RUNTIME_DIR=str(self.runtime), WAYLAND_DISPLAY=self.socket_name)
        return env

    def __enter__(self):
        self.start()
        if not wait_for(lambda: (self.runtime / self.socket_name).exists(), 30):
            self.stop()
            raise RuntimeError(f"{self.name} did not create its Wayland socket:\n{self.log.read_text()}")
        return self

    def __exit__(self, *exc):
        self.stop()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


class SwayHeadless(_Compositor):
    name = "sway"

    def start(self):
        cfg = self.dir / "sway.config"
        cfg.write_text("xwayland disable\noutput HEADLESS-1 resolution 1280x800 position 0 0\n"
                       "default_border normal\nfocus_on_window_activation focus\n")
        env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        env.update(XDG_RUNTIME_DIR=str(self.runtime), WLR_BACKENDS="headless", WLR_LIBINPUT_NO_DEVICES="1",
                   WLR_RENDERER="pixman", WLR_HEADLESS_OUTPUTS="1", SWAYSOCK=str(self.runtime / "sway-ipc.sock"))
        self.swaysock = env["SWAYSOCK"]
        self.proc = subprocess.Popen(["sway", "--unsupported-gpu", "-c", str(cfg), "-d"], env=env,
                                     stdout=open(self.log, "w"), stderr=subprocess.STDOUT)
        # sway picks the first free wayland-N; discover it and expose a stable name
        sock = wait_for(lambda: next((p for p in self.runtime.glob("wayland-*") if not p.name.endswith(".lock")), None), 30)
        if sock is None:
            raise RuntimeError(f"sway did not start:\n{self.log.read_text()}")
        self.socket_name = sock.name
        wait_for(lambda: Path(self.swaysock).exists(), 15)

    @property
    def env(self):
        e = super().env
        e["SWAYSOCK"] = self.swaysock
        return e

    def msg(self, *args: str) -> str:
        return subprocess.run(["swaymsg", "-s", self.swaysock, *args], capture_output=True, text=True, timeout=20).stdout

    def views(self) -> list[dict]:
        tree = json.loads(self.msg("-t", "get_tree", "-r") or "{}")
        out = []

        def walk(n):
            if n.get("type") in ("con", "floating_con") and (n.get("app_id") is not None or n.get("window") is not None or n.get("pid")):
                if n.get("pid"):
                    out.append({k: n.get(k) for k in ("id", "name", "app_id", "pid", "shell", "visible", "rect", "focused")})
            for c in n.get("nodes", []) + n.get("floating_nodes", []):
                walk(c)
        walk(tree)
        return out

    def screenshot(self, path: Path) -> bool:
        if not shutil.which("grim"):
            return False
        return subprocess.run(["grim", "-o", "HEADLESS-1", str(path)], env=self.env, capture_output=True).returncode == 0


class WestonHeadless(_Compositor):
    name = "weston"

    def start(self):
        env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        env["XDG_RUNTIME_DIR"] = str(self.runtime)
        self.proc = subprocess.Popen(["weston", "--backend=headless", "--renderer=pixman", f"--socket={self.socket_name}",
                                      "--width=1280", "--height=800", "--idle-time=0", "--no-config"],
                                     env=env, stdout=open(self.log, "w"), stderr=subprocess.STDOUT)
