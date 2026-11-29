"""Small shared helpers: hashing, subprocess, logging, HTTP downloads."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import urllib.request
from pathlib import Path
from typing import Any, Iterable, Sequence

log = logging.getLogger("rpm2appimage")

USER_AGENT = "rpm2appimage/0.1 (+https://github.com/dbuffoni/RPM2AppImage)"


def sha256_file(path: str | os.PathLike[str]) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def file_digest(path: str | os.PathLike[str], algo: str) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: Sequence[str], *, check: bool = True, capture: bool = True,
        env: dict[str, str] | None = None, cwd: str | os.PathLike[str] | None = None,
        input: bytes | None = None, timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    """Run a command without a shell. Output is decoded as UTF-8 (lossy)."""
    log.debug("run: %s", " ".join(map(str, cmd)))
    proc = subprocess.run(
        list(map(str, cmd)), check=False, cwd=cwd, env=env, timeout=timeout,
        input=input, stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )
    out = proc.stdout.decode("utf-8", "replace") if capture and proc.stdout is not None else ""
    err = proc.stderr.decode("utf-8", "replace") if capture and proc.stderr is not None else ""
    result = subprocess.CompletedProcess(proc.args, proc.returncode, out, err)
    if check and proc.returncode != 0:
        raise subprocess.CalledProcessError(proc.returncode, proc.args, out, err)
    return result


def require_tools(tools: Iterable[str]) -> None:
    missing = [t for t in tools if shutil.which(t) is None]
    if missing:
        raise RuntimeError(f"required tools not found in PATH: {', '.join(missing)}")


def tool_version(cmd: Sequence[str]) -> str:
    try:
        cp = run(cmd, check=False)
    except FileNotFoundError:
        return "not installed"
    text = (cp.stdout or cp.stderr).strip().splitlines()
    return text[0].strip() if text else "unknown"


def https_get(url: str, dest: Path | None = None, *, timeout: float = 120) -> bytes | Path:
    """Download over HTTPS only. Returns bytes, or writes to dest and returns it."""
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (https enforced)
        final = resp.geturl()
        if not final.startswith("https://"):
            raise ValueError(f"redirected to non-HTTPS URL: {final}")
        if dest is None:
            return resp.read()
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        with open(tmp, "wb") as fh:
            shutil.copyfileobj(resp, fh, 1 << 20)
        tmp.replace(dest)
        return dest


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))
