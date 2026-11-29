"""End-to-end build orchestration: source -> trust -> extract -> deps -> AppDir -> AppImage."""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import asdict
from pathlib import Path

from . import __version__, appdir as appdir_mod, deps as deps_mod, extract, packager, provenance, source, trust
from .config import AppConfig
from .errors import ConfigError, ExtractionError, PackagingError
from .util import log, read_json, write_json

MANIFEST_SCHEMA = 1


def rpm_requires(rpm_path: Path) -> list[str]:
    from .util import run
    out = run(["rpm", "-qp", "--nosignature", "--nodigest", "--requires", str(rpm_path)]).stdout
    reqs = []
    for line in out.splitlines():
        r = line.split()[0] if line.strip() else ""
        if r and not r.startswith("rpmlib(") and r not in reqs:
            reqs.append(r)
    return reqs


def _rel(p: Path) -> str:
    try:
        return str(p.relative_to(provenance.ROOT))
    except ValueError:
        return str(p)


def previous_fingerprint(manifest_path: Path | None) -> str | None:
    if manifest_path is None or not manifest_path.exists():
        return None
    try:
        return read_json(manifest_path)["signing_key"]["primary_fingerprint"]
    except (KeyError, json.JSONDecodeError):
        return None


def build(cfg: AppConfig, out: Path, *, previous_manifest: Path | None = None, accept_key_change: bool = False,
          key_file: Path | None = None, require_target_os: bool = True) -> dict:
    work, dist, reports = out / "work", out / "dist", out / "reports"
    for d in (work, dist, reports):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
    env = provenance.build_environment()
    osr = env["os"]
    if require_target_os and (osr["id"] != cfg.target.distro or osr["version_id"] != str(cfg.target.release)):
        raise ConfigError(f"build environment is {osr['id']} {osr['version_id']}, but the app targets "
                          f"{cfg.target.distro} {cfg.target.release}; run inside the pinned Fedora container")
    started = provenance.utcnow()

    # 1. Trust: pinned (or explicitly unpinned) vendor key
    pin = cfg.trust.resolve_fingerprint()
    tkey = trust.load_trusted_key(cfg.trust.key_url, pin, work / "trust", key_file=key_file,
                                  previous_fingerprint=previous_fingerprint(previous_manifest),
                                  accept_key_change=accept_key_change)
    log.info("signing key %s (%s)", tkey.info.primary_fingerprint, tkey.trust_basis)

    # 2. Source: authenticated metadata, newest package, checksum-verified download
    res = source.resolve_latest(cfg, tkey, work / "repo")
    rpm_path = source.download(res.package, work / "rpm")

    # 3. RPM signature (fail closed)
    sig = trust.verify_rpm(tkey, rpm_path, work / "trust")
    write_json(reports / "trust.json", {"key": tkey.record(), "repomd_signature": res.repomd_signature,
                                        "rpm_signature": asdict(sig)})

    # 4. Extraction without installation (scriptlets are recorded, never run)
    payload = extract.extract(rpm_path, work / "payload")
    problems = extract.verify_against_header(rpm_path, payload)
    if problems:
        raise ExtractionError("extracted payload does not match RPM header:\n" + "\n".join(problems))
    inv = extract.build_inventory(payload, rpm_path)
    write_json(reports / "inventory.json", inv.record())
    if not (payload / cfg.desktop.exec_relpath).is_file():
        raise ExtractionError(f"main executable {cfg.desktop.exec_relpath} not present in payload")

    # 5. Dependencies
    policy = deps_mod.load_policy(cfg.policy)
    report = deps_mod.analyze(payload, policy, bundle_extra=cfg.bundle_extra)
    # The RPM's own Requires are host requirements too (e.g. curl, lsof); map them to packages.
    requires = rpm_requires(rpm_path)
    req_pkgs = {}
    for r in requires:
        req_pkgs[r] = deps_mod.repo_provider(r)
    unresolved = [r for r, p in req_pkgs.items() if p is None]
    if unresolved and deps_mod.shutil.which("dnf5"):
        raise PackagingError(f"RPM Requires not satisfiable from Fedora {cfg.target.release} repositories: {unresolved}")
    host_packages = sorted(set(report.host_packages) | {p for p in req_pkgs.values() if p})
    report.host_packages = host_packages
    write_json(reports / "dependencies.json", {**report.record(), "rpm_requires": req_pkgs})
    if cfg.runtime.qt_platform == "wayland" and report.qt["linkage"] != "none" and not report.qt["wayland_plugin_present"]:
        raise PackagingError("Qt application without a Wayland platform plugin: refusing to build (no X11 fallback)")

    # 6. AppDir + 7. AppImage
    version = res.package.version
    tree = provenance.builder_tree_hash(cfg.path.parent)
    ihash = provenance.inputs_hash(sig.sha256, tree, env.get("container_image_digest"))
    signing_key = {k: v for k, v in tkey.record().items()}
    build_info = {"app": cfg.id, "version": version, "rpm_nevra": res.package.nevra, "rpm_sha256": sig.sha256,
                  "signing_key_fingerprint": tkey.info.primary_fingerprint, "trust_basis": tkey.trust_basis,
                  "builder": __version__, "builder_commit": provenance.git_commit(), "inputs_hash": ihash,
                  "target": asdict(cfg.target), "built_at": started}
    adir = work / "AppDir"
    ad = appdir_mod.build_appdir(cfg, payload, adir, policy, report, version=version, rpm_nevra=res.package.nevra,
                                 rpm_sha256=sig.sha256, build_info=build_info)
    tools = packager.fetch_tools(out / "tools-cache")
    image = dist / cfg.appimage_name
    sde = int(os.environ.get("SOURCE_DATE_EPOCH", "0")) or None
    packager.build_appimage(adir, image, tools, source_date_epoch=sde)
    info = packager.appimage_info(image)
    if info["type"] != 2 or not info["squashfs_magic_ok"]:
        raise PackagingError(f"output is not a valid AppImage Type 2: {info}")
    checksum = packager.write_checksum(image)

    manifest = {
        "schema_version": MANIFEST_SCHEMA,
        "app": {"id": cfg.id, "name": cfg.name, "version": version, "config": _rel(cfg.path)},
        "release_tag": cfg.release_tag(version),
        "target": asdict(cfg.target),
        "rpm": {**res.package.record(), "sha256": sig.sha256, "repository": res.repo.repo_id,
                "baseurl": res.baseurl, "repomd_revision": res.repomd_revision, "repomd_sha256": res.repomd_sha256,
                "scriptlets_not_executed": sorted(inv.scriptlets)},
        "signing_key": signing_key,
        "verification": {"repomd_signature": res.repomd_signature,
                         "rpm_signatures": sig.signatures, "rpm_digests": sig.digests,
                         "payload_matches_header": True},
        "dependencies": {"policy": report.policy, "summary": report.record()["summary"], "rpm_requires": req_pkgs,
                         "host_packages": report.host_packages, "bundled": ad["bundled_libraries"], "qt": report.qt},
        "appdir": {"excluded_payload": ad["excluded_payload"], "icon": ad["icon"],
                   "size_bytes": appdir_mod.appdir_size(adir)},
        "appimage": {"file": image.name, **info, "checksum_file": checksum.name},
        "tools": {**env["tools"], "appimagetool": {"version": tools["appimagetool"].version, "sha256": tools["appimagetool"].sha256},
                  "type2-runtime": {"version": tools["type2-runtime"].version, "sha256": tools["type2-runtime"].sha256}},
        "build_environment": {k: v for k, v in env.items() if k != "tools"},
        "builder": {"version": __version__, "commit": provenance.git_commit(), "tree_sha256": tree},
        "inputs_sha256": ihash,
        "built_at": started,
        "finished_at": provenance.utcnow(),
    }
    write_json(dist / "build-manifest.json", manifest)
    log.info("built %s (%d bytes) sha256 %s", image, info["size"], info["sha256"])
    return manifest
