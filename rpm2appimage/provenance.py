"""Build environment, tool versions and input hashing for the build manifest."""

from __future__ import annotations

import hashlib
import json
import os
import platform
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .util import run, tool_version

ROOT = Path(__file__).resolve().parent.parent


def os_release() -> dict[str, str]:
    out = {}
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        if Path(p).exists():
            for line in Path(p).read_text().splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    out[k] = v.strip().strip('"')
            break
    return out


def builder_tree_hash(app_dir: Path) -> str:
    """Hash of every builder input file (engine, app adapter, policy, tool pins)."""
    h = hashlib.sha256()
    paths = []
    for base in (ROOT / "rpm2appimage", app_dir, ROOT / "policies"):
        paths += [p for p in base.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    paths.append(ROOT / "tools.lock.yaml")
    for p in sorted(set(paths)):
        try:
            name = str(p.relative_to(ROOT))
        except ValueError:
            name = str(p.relative_to(app_dir.parent))
        h.update(name.encode() + b"\0")
        h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def git_commit() -> str | None:
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"]
    try:
        cp = run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=False)
    except FileNotFoundError:
        return None
    return cp.stdout.strip() or None


def build_environment() -> dict:
    osr = os_release()
    return {
        "os": {"id": osr.get("ID"), "version_id": osr.get("VERSION_ID"), "pretty_name": osr.get("PRETTY_NAME")},
        "container_image": os.environ.get("R2A_CONTAINER_IMAGE"),
        "container_image_digest": os.environ.get("R2A_CONTAINER_DIGEST"),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "github": {k: os.environ.get(v) for k, v in
                   {"repository": "GITHUB_REPOSITORY", "run_id": "GITHUB_RUN_ID", "run_attempt": "GITHUB_RUN_ATTEMPT",
                    "workflow": "GITHUB_WORKFLOW", "ref": "GITHUB_REF", "sha": "GITHUB_SHA"}.items()},
        "tools": {
            "rpm2appimage": __version__,
            "python": platform.python_version(),
            "rpm": tool_version(["rpm", "--version"]),
            "gnupg": tool_version(["gpg", "--version"]),
            "cpio": tool_version(["cpio", "--version"]),
            "squashfs-tools": tool_version(["unsquashfs", "-version"]),
        },
    }


def inputs_hash(rpm_sha256: str, tree_hash: str, image_digest: str | None) -> str:
    blob = json.dumps({"rpm": rpm_sha256, "builder": tree_hash, "image": image_digest}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
