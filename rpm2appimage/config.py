"""Application configuration (YAML) loading and validation.

The generic builder never contains application knowledge; everything application-specific
lives in ``apps/<id>/app.yaml``. Validation is strict: unknown keys are rejected so that a typo
cannot silently disable a security setting.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .errors import ConfigError

FPR_RE = re.compile(r"^[0-9A-F]{40}$|^[0-9A-F]{64}$")


def normalize_fingerprint(value: str) -> str:
    """Upper-case and strip whitespace/colons. Only full v4 (40) or v5/v6 (64) hex fingerprints
    are accepted; short or long key IDs are rejected because they are forgeable."""
    fp = re.sub(r"[\s:]", "", value or "").upper()
    if fp.startswith("0X"):
        fp = fp[2:]
    if not FPR_RE.match(fp):
        raise ConfigError(
            f"invalid OpenPGP fingerprint {value!r}: a full 40 or 64 hex-digit fingerprint is required")
    return fp


def _take(d: dict[str, Any], key: str, typ: type | tuple[type, ...], where: str, default: Any = ...) -> Any:
    if key not in d:
        if default is ...:
            raise ConfigError(f"{where}: missing required key {key!r}")
        return default
    val = d[key]
    if not isinstance(val, typ):
        raise ConfigError(f"{where}.{key}: expected {typ}, got {type(val).__name__}")
    return val


def _no_extra(d: dict[str, Any], allowed: set[str], where: str) -> None:
    extra = set(d) - allowed
    if extra:
        raise ConfigError(f"{where}: unknown key(s): {', '.join(sorted(extra))}")


@dataclass(frozen=True)
class SourceConfig:
    repo_file_url: str
    repo_id: str
    forbidden_repo_ids: tuple[str, ...]
    package: str
    arch: str
    require_repo_metadata_signature: bool


FINGERPRINT_CHECK_MODES = ("pinned", "disabled")


@dataclass(frozen=True)
class TrustConfig:
    key_url: str
    fingerprint_env: str
    fingerprint: str | None  # explicit pin in YAML (optional); env var wins if set
    # "pinned": a full fingerprint MUST be configured and must match (default).
    # "disabled": for vendors that publish no fingerprint. A configured pin is still enforced if
    #   present; otherwise the vendor key is used as downloaded (trust on first use), with
    #   continuity checking against the previously published release. RPM signature
    #   verification itself is never disabled.
    fingerprint_check: str = "pinned"

    def resolve_fingerprint(self, env: dict[str, str] | None = None) -> str | None:
        """Return the pinned fingerprint, or None when fingerprint_check is disabled and no pin
        is configured."""
        env = os.environ if env is None else env
        raw = (env.get(self.fingerprint_env) or "").strip() or (self.fingerprint or "")
        if not raw:
            if self.fingerprint_check == "disabled":
                return None
            raise ConfigError(
                f"no trusted signing-key fingerprint configured: set the {self.fingerprint_env} "
                "environment variable (GitHub Actions repository variable) or trust.fingerprint in "
                "the app YAML. The builder never trusts a downloaded key without a pinned fingerprint.")
        return normalize_fingerprint(raw)


@dataclass(frozen=True)
class TargetConfig:
    distro: str
    release: int
    arch: str
    display: str


@dataclass(frozen=True)
class DesktopConfig:
    desktop_file: str           # path inside the RPM payload
    icon_name: str
    exec_relpath: str           # payload path of the main executable
    exec_args: str              # args appended in the AppImage desktop entry Exec line


@dataclass(frozen=True)
class RuntimeConfig:
    qt_platform: str | None     # forced QT_QPA_PLATFORM value (no fallback list allowed)
    env: dict[str, str]
    unset_env: tuple[str, ...]
    # Run the payload from a per-version copy under ~/.cache instead of the AppImage's random
    # /tmp/.mount_* path. Needed by applications that derive identity from their own path
    # (single-instance locks, URL-scheme callbacks, native-messaging manifests).
    stable_path: bool = False


@dataclass(frozen=True)
class WaylandTestConfig:
    app_id_regex: str
    title_regex: str
    startup_timeout: int
    forbidden_log_patterns: tuple[str, ...]


@dataclass(frozen=True)
class AppConfig:
    id: str
    name: str
    path: Path                  # path to app.yaml
    source: SourceConfig
    trust: TrustConfig
    target: TargetConfig
    desktop: DesktopConfig
    runtime: RuntimeConfig
    policy: Path
    include: tuple[str, ...]    # payload globs copied into the AppDir
    exclude: tuple[str, ...]    # payload globs never copied
    bundle_extra: tuple[str, ...]  # extra sonames to bundle from the build environment
    host_packages: tuple[str, ...]  # Fedora packages the host must provide (documentation + test env)
    tests: WaylandTestConfig
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def release_tag_prefix(self) -> str:
        return f"{self.id}-v"

    def release_tag(self, version: str) -> str:
        t = self.target
        return f"{self.id}-v{version}-{t.distro}{t.release}-{t.display}-{t.arch}"

    @property
    def appimage_name(self) -> str:
        return f"{self.name}-{self.target.arch}.AppImage"


def load_app_config(path: str | os.PathLike[str]) -> AppConfig:
    p = Path(path).resolve()
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {p}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{p}: top level must be a mapping")
    return parse_app_config(raw, p)


def parse_app_config(raw: dict[str, Any], path: Path) -> AppConfig:
    _no_extra(raw, {"schema_version", "id", "name", "source", "trust", "target", "desktop",
                    "runtime", "dependencies", "payload", "tests", "notes"}, "app")
    if _take(raw, "schema_version", int, "app") != 1:
        raise ConfigError("app.schema_version: only version 1 is supported")
    app_id = _take(raw, "id", str, "app")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", app_id):
        raise ConfigError("app.id must be lower-case alphanumeric/dash")

    s = _take(raw, "source", dict, "app")
    _no_extra(s, {"type", "repo_file_url", "repo_id", "forbidden_repo_ids", "package", "arch",
                  "require_repo_metadata_signature"}, "source")
    if _take(s, "type", str, "source") != "rpm-repo":
        raise ConfigError("source.type: only 'rpm-repo' is supported")
    source = SourceConfig(
        repo_file_url=_https(_take(s, "repo_file_url", str, "source"), "source.repo_file_url"),
        repo_id=_take(s, "repo_id", str, "source"),
        forbidden_repo_ids=tuple(_take(s, "forbidden_repo_ids", list, "source", [])),
        package=_take(s, "package", str, "source"),
        arch=_take(s, "arch", str, "source"),
        require_repo_metadata_signature=_take(s, "require_repo_metadata_signature", bool, "source", True),
    )
    if source.repo_id in source.forbidden_repo_ids:
        raise ConfigError(f"source.repo_id {source.repo_id!r} is listed in forbidden_repo_ids")

    t = _take(raw, "trust", dict, "app")
    _no_extra(t, {"key_url", "fingerprint_env", "fingerprint", "fingerprint_check"}, "trust")
    fp = t.get("fingerprint")
    mode = _take(t, "fingerprint_check", str, "trust", "pinned")
    if mode not in FINGERPRINT_CHECK_MODES:
        raise ConfigError(f"trust.fingerprint_check must be one of {FINGERPRINT_CHECK_MODES}")
    trust = TrustConfig(
        key_url=_https(_take(t, "key_url", str, "trust"), "trust.key_url"),
        fingerprint_env=_take(t, "fingerprint_env", str, "trust"),
        fingerprint=normalize_fingerprint(fp) if fp else None,
        fingerprint_check=mode,
    )

    tg = _take(raw, "target", dict, "app")
    _no_extra(tg, {"distro", "release", "arch", "display"}, "target")
    target = TargetConfig(
        distro=_take(tg, "distro", str, "target"),
        release=_take(tg, "release", int, "target"),
        arch=_take(tg, "arch", str, "target"),
        display=_take(tg, "display", str, "target"),
    )
    if target.display != "wayland":
        raise ConfigError("target.display must be 'wayland': RPM2AppImage is Wayland-only")
    if target.arch != source.arch:
        raise ConfigError("target.arch and source.arch must match")

    d = _take(raw, "desktop", dict, "app")
    _no_extra(d, {"desktop_file", "icon_name", "exec", "exec_args"}, "desktop")
    desktop = DesktopConfig(
        desktop_file=_rel(_take(d, "desktop_file", str, "desktop")),
        icon_name=_take(d, "icon_name", str, "desktop"),
        exec_relpath=_rel(_take(d, "exec", str, "desktop")),
        exec_args=_take(d, "exec_args", str, "desktop", "%U"),
    )

    r = _take(raw, "runtime", dict, "app", {})
    _no_extra(r, {"qt_platform", "env", "unset_env", "stable_path"}, "runtime")
    qt_platform = r.get("qt_platform")
    if qt_platform is not None and qt_platform != "wayland":
        raise ConfigError("runtime.qt_platform must be exactly 'wayland' (no fallback list such as 'wayland;xcb')")
    env = _take(r, "env", dict, "runtime", {})
    for k, v in env.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ConfigError("runtime.env must map strings to strings")
        if "xcb" in v.lower() or k in {"DISPLAY", "QT_QPA_PLATFORM", "GDK_BACKEND"}:
            raise ConfigError(f"runtime.env.{k}: X11-related or reserved variable not allowed")
    runtime = RuntimeConfig(qt_platform=qt_platform, env=dict(env),
                            unset_env=tuple(_take(r, "unset_env", list, "runtime", [])),
                            stable_path=_take(r, "stable_path", bool, "runtime", False))

    dep = _take(raw, "dependencies", dict, "app", {})
    _no_extra(dep, {"policy", "bundle_extra", "host_packages"}, "dependencies")
    policy = (path.parent / _take(dep, "policy", str, "dependencies", "../../policies/fedora-native.yaml")).resolve()

    pl = _take(raw, "payload", dict, "app", {})
    _no_extra(pl, {"include", "exclude"}, "payload")

    te = _take(raw, "tests", dict, "app", {})
    _no_extra(te, {"app_id_regex", "title_regex", "startup_timeout", "forbidden_log_patterns"}, "tests")
    tests = WaylandTestConfig(
        app_id_regex=_take(te, "app_id_regex", str, "tests", ".*"),
        title_regex=_take(te, "title_regex", str, "tests", ".*"),
        startup_timeout=_take(te, "startup_timeout", int, "tests", 90),
        forbidden_log_patterns=tuple(_take(te, "forbidden_log_patterns", list, "tests", [])),
    )

    return AppConfig(
        id=app_id,
        name=_take(raw, "name", str, "app"),
        path=path,
        source=source,
        trust=trust,
        target=target,
        desktop=desktop,
        runtime=runtime,
        policy=policy,
        include=tuple(_take(pl, "include", list, "payload", ["**"])),
        exclude=tuple(_take(pl, "exclude", list, "payload", [])),
        bundle_extra=tuple(_take(dep, "bundle_extra", list, "dependencies", [])),
        host_packages=tuple(_take(dep, "host_packages", list, "dependencies", [])),
        tests=tests,
        extra={"notes": raw.get("notes", "")},
    )


def _https(url: str, where: str) -> str:
    if not url.startswith("https://"):
        raise ConfigError(f"{where}: only https:// URLs are allowed")
    return url


def _rel(p: str) -> str:
    p = p.lstrip("/")
    if ".." in Path(p).parts:
        raise ConfigError(f"path {p!r} must not contain '..'")
    return p
