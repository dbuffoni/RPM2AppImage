"""Dependency Analyzer: static ELF dependency classification under an explicit policy.

Each DT_NEEDED soname of each payload ELF is classified as:

* ``payload``  - satisfied by a library shipped in the RPM itself
* ``host``     - provided by the Fedora host (never_bundle, or found in Fedora system paths)
* ``bundle``   - copied from the Fedora build container into the AppDir (explicit policy only)
* ``missing``  - not resolvable: fails the build

Classification is purely static (ELF parsing). Dynamic inspection (``QT_DEBUG_PLUGINS``,
``LD_DEBUG``) is done later only inside the isolated Wayland test environment, after the
package signature has been verified.
"""

from __future__ import annotations

import fnmatch
import os
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from .elf import is_elf, parse_elf
from .errors import ConfigError, DependencyError
from .util import log, run

QT_STATIC_MARKERS = [
    b"QWaylandIntegrationPlugin", b"QXcbIntegrationPlugin", b"QWaylandEglPlatformIntegrationPlugin",
    b"QWaylandXdgShellIntegrationPlugin", b"QOffscreenIntegrationPlugin", b"QMinimalIntegrationPlugin",
]


@dataclass(frozen=True)
class Policy:
    name: str
    host_search_paths: tuple[str, ...]
    default_action: str
    fail_on_missing: bool
    never_bundle: tuple[str, ...]
    always_bundle: tuple[str, ...]
    exclude_payload: tuple[str, ...]
    # where host-provided libraries are looked up: "filesystem" (the build container) and/or
    # "repository" (Fedora repository metadata via dnf5 --whatprovides, nothing is installed)
    host_resolution: tuple[str, ...] = ("filesystem", "repository")

    def is_never_bundle(self, soname: str) -> bool:
        return any(fnmatch.fnmatchcase(soname, pat) for pat in self.never_bundle)

    def is_excluded(self, rel: str) -> bool:
        return any(fnmatch.fnmatchcase(rel, pat) for pat in self.exclude_payload)


def load_policy(path: Path) -> Policy:
    raw = yaml.safe_load(Path(path).read_text())
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise ConfigError(f"{path}: invalid policy (schema_version 1 required)")
    allowed = {"schema_version", "name", "host_search_paths", "default_action", "fail_on_missing",
               "never_bundle", "always_bundle", "exclude_payload", "host_resolution"}
    if set(raw) - allowed:
        raise ConfigError(f"{path}: unknown policy keys {sorted(set(raw) - allowed)}")
    if raw.get("default_action", "host") not in ("host", "bundle"):
        raise ConfigError("policy.default_action must be 'host' or 'bundle'")
    pol = Policy(
        name=raw.get("name", Path(path).stem),
        host_search_paths=tuple(raw.get("host_search_paths", ["/usr/lib64", "/lib64"])),
        default_action=raw.get("default_action", "host"),
        fail_on_missing=bool(raw.get("fail_on_missing", True)),
        never_bundle=tuple(raw.get("never_bundle", [])),
        always_bundle=tuple(raw.get("always_bundle", [])),
        exclude_payload=tuple(raw.get("exclude_payload", [])),
        host_resolution=tuple(raw.get("host_resolution", ["filesystem", "repository"])),
    )
    if set(pol.host_resolution) - {"filesystem", "repository"}:
        raise ConfigError("policy.host_resolution entries must be 'filesystem' or 'repository'")
    clash = [s for s in pol.always_bundle if pol.is_never_bundle(s)]
    if clash:
        raise ConfigError(f"policy lists {clash} in both always_bundle and never_bundle")
    return pol


@dataclass
class Dependency:
    soname: str
    category: str               # payload | host | bundle | missing
    required_by: list[str] = field(default_factory=list)
    resolved_path: str | None = None
    host_package: str | None = None
    reason: str = ""
    resolved_via: str | None = None


@dataclass
class DependencyReport:
    policy: str
    elf_files: list[dict]
    dependencies: list[Dependency]
    host_packages: list[str]
    qt: dict
    bundled_files: list[str] = field(default_factory=list)

    def by_category(self, cat: str) -> list[Dependency]:
        return [d for d in self.dependencies if d.category == cat]

    def record(self) -> dict:
        d = asdict(self)
        d["summary"] = {c: len(self.by_category(c)) for c in ("payload", "host", "bundle", "missing")}
        return d


def _expand(entry: str, origin: Path, root: Path) -> Path:
    e = entry.replace("$ORIGIN", str(origin)).replace("${ORIGIN}", str(origin))
    p = Path(e)
    if not p.is_absolute():
        p = origin / p
    if not str(p).startswith(str(root)):
        # absolute RPATH such as /opt/app/lib refers to the payload root
        p = root / str(p).lstrip("/")
    return p


def _payload_elves(root: Path, policy: Policy) -> list[Path]:
    out = []
    for dirpath, _d, files in os.walk(root):
        for f in files:
            p = Path(dirpath) / f
            rel = str(p.relative_to(root))
            if p.is_symlink() or policy.is_excluded(rel):
                continue
            if is_elf(p):
                out.append(p)
    return sorted(out)


def _host_lookup(soname: str, policy: Policy, sysroot: Path) -> Path | None:
    if "filesystem" not in policy.host_resolution:
        return None
    for d in policy.host_search_paths:
        cand = sysroot / d.lstrip("/") / soname
        if cand.exists():
            return cand
    return None


_provider_cache: dict[str, str | None] = {}


def repo_provider(capability: str) -> str | None:
    """Name of the Fedora package providing a capability (e.g. ``libgtk-3.so.0()(64bit)``),
    from the enabled Fedora repositories' metadata. Nothing is installed."""
    if capability in _provider_cache:
        return _provider_cache[capability]
    name = None
    if shutil.which("dnf5"):
        cp = run(["dnf5", "-q", "repoquery", "--whatprovides", capability, "--latest-limit=1",
                  "--arch=x86_64,noarch", "--qf", "%{name}\n"], check=False, timeout=600)
        names = sorted({l.strip() for l in cp.stdout.splitlines() if l.strip()})
        name = names[0] if names else None
    _provider_cache[capability] = name
    return name


def soname_capability(soname: str) -> str:
    return f"{soname}()(64bit)"


def _owning_package(path: Path) -> str | None:
    if shutil.which("rpm") is None:
        return None
    cp = run(["rpm", "-qf", "--qf", "%{NAME}\\n", str(path)], check=False)
    if cp.returncode != 0:
        return None
    return cp.stdout.strip().splitlines()[0] if cp.stdout.strip() else None


def _resolve_host(dep: "Dependency", so: str, policy: Policy, sysroot: Path) -> bool:
    hp = _host_lookup(so, policy, sysroot)
    if hp is not None:
        dep.resolved_path, dep.host_package = str(hp), _owning_package(hp)
        dep.resolved_via = "filesystem"
        return True
    if "repository" in policy.host_resolution:
        pkg = repo_provider(soname_capability(so))
        if pkg:
            dep.host_package, dep.resolved_via = pkg, "repository"
            return True
    return False


def detect_qt(root: Path, elves: list[Path]) -> dict:
    shared = sorted(str(p.relative_to(root)) for p in elves if p.name.startswith("libQt") and ".so" in p.name)
    plugin_dirs = sorted({str(p.parent.relative_to(root)) for p in elves if p.parent.name in
                          ("platforms", "wayland-shell-integration", "wayland-graphics-integration-client",
                           "wayland-decoration-client", "platformthemes", "imageformats", "xcbglintegrations")})
    static = {}
    for p in elves:
        if p.stat().st_size > 5_000_000:  # only large binaries can contain a static Qt
            m = {k: v for k, v in contains_markers_cached(p).items() if v}
            if m:
                static[str(p.relative_to(root))] = sorted(m)
    platform_plugins = sorted(str(p.relative_to(root)) for p in elves if p.parent.name == "platforms")
    linkage = "shared" if shared else ("static" if static else "none")
    return {"linkage": linkage, "shared_libraries": shared, "plugin_dirs": plugin_dirs,
            "platform_plugins": platform_plugins, "static_plugins": static,
            "wayland_plugin_present": any("wayland" in p for p in platform_plugins)
            or any("QWaylandIntegrationPlugin" in v for v in static.values()),
            "xcb_plugin_present": any("qxcb" in p for p in platform_plugins)
            or any("QXcbIntegrationPlugin" in v for v in static.values())}


_marker_cache: dict[str, dict[str, bool]] = {}


def contains_markers_cached(p: Path) -> dict[str, bool]:
    from .elf import contains_markers
    k = str(p)
    if k not in _marker_cache:
        _marker_cache[k] = contains_markers(p, QT_STATIC_MARKERS)
    return _marker_cache[k]


def analyze(root: Path, policy: Policy, *, bundle_extra: tuple[str, ...] = (), sysroot: Path = Path("/")) -> DependencyReport:
    elves = _payload_elves(root, policy)
    infos = {p: parse_elf(p) for p in elves}
    # index of libraries available inside the payload (by soname and by file name)
    payload_libs: dict[str, Path] = {}
    for p, info in infos.items():
        if info.soname:
            payload_libs.setdefault(info.soname, p)
        payload_libs.setdefault(p.name, p)
    for dirpath, _d, files in os.walk(root):  # symlinked sonames such as libfoo.so.1 -> libfoo.so.1.2
        for f in files:
            q = Path(dirpath) / f
            if q.is_symlink() and q.exists() and is_elf(q.resolve()):
                payload_libs.setdefault(f, q)

    deps: dict[str, Dependency] = {}
    queue: list[tuple[str, str, Path | None, list[str]]] = []
    for p, info in infos.items():
        rel = str(p.relative_to(root))
        search = [_expand(e, p.parent, root) for e in (info.runpath or info.rpath)]
        for so in info.needed:
            queue.append((so, rel, p, [str(s) for s in search]))

    bundle_set = set(policy.always_bundle) | set(bundle_extra)
    seen_bundled: set[str] = set()
    while queue:
        so, req, _origin, search = queue.pop(0)
        if so in deps:
            if req not in deps[so].required_by:
                deps[so].required_by.append(req)
            continue
        dep = Dependency(so, "missing", [req])
        hit = next((Path(s) / so for s in search if (Path(s) / so).exists()), None) or payload_libs.get(so)
        if hit is not None:
            dep.category, dep.resolved_path, dep.reason = "payload", str(Path(hit).relative_to(root)), "shipped in RPM"
        elif policy.is_never_bundle(so):
            dep.category, dep.reason = "host", "policy never_bundle (fundamental Fedora component)"
            if not _resolve_host(dep, so, policy, sysroot):
                dep.category, dep.reason = "missing", "never_bundle library not provided by the Fedora build environment or repositories"
        elif so in bundle_set or policy.default_action == "bundle":
            hp = _host_lookup(so, policy, sysroot)
            if hp is None:
                dep.reason = "marked for bundling but not found in build environment"
            else:
                dep.category, dep.resolved_path = "bundle", str(hp)
                dep.host_package = _owning_package(hp)
                dep.reason = "policy always_bundle / app bundle_extra"
                if so not in seen_bundled:  # analyse transitive needs of bundled libraries
                    seen_bundled.add(so)
                    for sub in parse_elf(hp.resolve()).needed:
                        queue.append((sub, f"(bundled) {so}", None, []))
        else:
            if _resolve_host(dep, so, policy, sysroot):
                dep.category = "host"
                dep.reason = "provided by Fedora; policy default_action=host"
            else:
                dep.reason = "not found in payload, Fedora host paths or Fedora repositories"
        deps[so] = dep

    missing = [d for d in deps.values() if d.category == "missing"]
    report = DependencyReport(
        policy=policy.name,
        elf_files=[{"path": str(p.relative_to(root)), **{k: v for k, v in asdict(i).items() if k != "path"}}
                   for p, i in infos.items()],
        dependencies=sorted(deps.values(), key=lambda d: (d.category, d.soname)),
        host_packages=sorted({d.host_package for d in deps.values() if d.category == "host" and d.host_package}),
        qt=detect_qt(root, elves),
    )
    # payload libraries that duplicate fundamental host components are a policy violation
    dup = [so for so, p in payload_libs.items() if policy.is_never_bundle(so) and not policy.is_excluded(str(p.relative_to(root)))]
    if dup:
        log.warning("payload ships never_bundle libraries (kept, as shipped by vendor): %s", ", ".join(sorted(dup)))
    if missing and policy.fail_on_missing:
        err = DependencyError("unresolved ELF dependencies: " + ", ".join(
            f"{d.soname} (needed by {', '.join(d.required_by)})" for d in missing))
        err.report = report  # type: ignore[attr-defined]
        raise err
    return report


def copy_bundled(report: DependencyReport, libdir: Path) -> list[str]:
    libdir.mkdir(parents=True, exist_ok=True)
    out = []
    for d in report.by_category("bundle"):
        src = Path(d.resolved_path).resolve()
        dst = libdir / d.soname
        shutil.copy2(src, dst)
        out.append(str(dst))
    report.bundled_files = out
    return out
