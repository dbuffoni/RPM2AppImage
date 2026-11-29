"""Command line interface: ``python3 -m rpm2appimage <command> ...``"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from . import __version__, pipeline, source, trust
from .config import load_app_config
from .errors import RPM2AppImageError, TrustError
from .util import read_json, write_json


def _gh_output(pairs: dict[str, str]) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    lines = [f"{k}={v}" for k, v in pairs.items()]
    if out:
        with open(out, "a") as fh:
            fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))


def cmd_build(a: argparse.Namespace) -> int:
    cfg = load_app_config(a.app)
    m = pipeline.build(cfg, Path(a.out), previous_manifest=Path(a.previous_manifest) if a.previous_manifest else None,
                       accept_key_change=a.accept_key_change or os.environ.get("RPM2APPIMAGE_ACCEPT_KEY_CHANGE") == "true",
                       key_file=Path(a.key_file) if a.key_file else None,
                       require_target_os=not a.allow_foreign_os)
    print(json.dumps({"release_tag": m["release_tag"], "appimage": m["appimage"], "rpm": m["rpm"]["nevra"],
                      "signing_key": m["signing_key"]["primary_fingerprint"],
                      "trust_basis": m["signing_key"]["trust_basis"]}, indent=2))
    return 0


def cmd_resolve(a: argparse.Namespace) -> int:
    cfg = load_app_config(a.app)
    res = source.resolve_latest(cfg, None, Path(a.workdir))
    rec = res.record()
    rec["release_tag"] = cfg.release_tag(res.package.version)
    if a.json:
        write_json(Path(a.json), rec)
    print(json.dumps(rec["package"], indent=2))
    return 0


def cmd_inspect_key(a: argparse.Namespace) -> int:
    cfg = load_app_config(a.app)
    from .util import https_get, sha256_file
    wd = Path(a.workdir)
    wd.mkdir(parents=True, exist_ok=True)
    kf = wd / "key.asc"
    https_get(cfg.trust.key_url, kf)
    keys = trust.inspect_keys(kf)
    print(f"key URL: {cfg.trust.key_url}\nkey file sha256: {sha256_file(kf)}")
    for k in keys:
        print(f"primary fingerprint: {k.primary_fingerprint}\n  uids: {k.uids}\n  algorithm: {k.algorithm}{k.bits}"
              f"\n  created: {k.created} expires: {k.expires or 'never'} validity: {k.validity}"
              f"\n  subkeys: {k.subkey_fingerprints}")
    pin = cfg.trust.resolve_fingerprint()
    print(f"fingerprint_check: {cfg.trust.fingerprint_check}; configured pin: {pin or '(none)'}")
    if pin and pin not in [k.primary_fingerprint for k in keys]:
        print("RESULT: MISMATCH - the downloaded key does not match the pin", file=sys.stderr)
        return 2
    print("RESULT:", "pin matches" if pin else "no pin configured (fingerprint check disabled)")
    return 0


def cmd_check_update(a: argparse.Namespace) -> int:
    cfg = load_app_config(a.app)
    res = source.resolve_latest(cfg, None, Path(a.workdir))
    latest = res.package
    published = None
    if a.published_manifest and Path(a.published_manifest).exists():
        published = read_json(Path(a.published_manifest))
    pub_nevra = published["rpm"]["nevra"] if published else ""
    pub_sha = published["rpm"]["sha256"] if published else ""
    needed = a.force or not published or pub_nevra != latest.nevra or (pub_sha and pub_sha != latest.checksum
                                                                         and latest.checksum_type == "sha256")
    reason = ("forced" if a.force else "no published release" if not published else
              f"new version {latest.nevra} (published {pub_nevra})" if pub_nevra != latest.nevra else
              "same NEVRA but different RPM checksum" if needed else f"up to date ({pub_nevra})")
    print(f"latest: {latest.nevra} ({latest.url})\npublished: {pub_nevra or '(none)'}\ndecision: "
          f"{'BUILD' if needed else 'SKIP'} - {reason}")
    _gh_output({"build_needed": str(bool(needed)).lower(), "version": latest.version, "nevra": latest.nevra,
                "release_tag": cfg.release_tag(latest.version), "reason": reason})
    return 0


def cmd_release_notes(a: argparse.Namespace) -> int:
    m = read_json(Path(a.manifest))
    tests = read_json(Path(a.tests)) if a.tests and Path(a.tests).exists() else None
    k = m["signing_key"]
    lines = [
        f"## {m['app']['name']} {m['app']['version']} for Fedora {m['target']['release']} (Wayland only, {m['target']['arch']})",
        "",
        "Built by RPM2AppImage from the official vendor RPM. The RPM was never installed; it was "
        "signature-verified, extracted and repackaged as an AppImage Type 2.",
        "",
        "| Item | Value |", "|---|---|",
        f"| Enpass version | `{m['app']['version']}` |" if m["app"]["id"] == "enpass" else f"| Version | `{m['app']['version']}` |",
        f"| Original RPM NEVRA | `{m['rpm']['nevra']}` |",
        f"| RPM SHA-256 | `{m['rpm']['sha256']}` |",
        f"| RPM source | {m['rpm']['url']} (repo `{m['rpm']['repository']}`) |",
        f"| Signing-key fingerprint | `{k['primary_fingerprint']}` |",
        f"| Key trust basis | `{k['trust_basis']}`" + (" (vendor publishes no fingerprint; fingerprint check disabled by configuration, key continuity enforced)" if k["trust_basis"] != "pinned-fingerprint" else "") + " |",
        f"| RPM signature | {', '.join(s['part'] + ' ' + s['result'] for s in m['verification']['rpm_signatures'])} |",
        f"| Repository metadata signature | {'OK' if m['verification']['repomd_signature'] else 'not available'} |",
        f"| AppImage SHA-256 | `{m['appimage']['sha256']}` |",
        f"| AppImage size | {m['appimage']['size']:,} bytes |",
        f"| Build environment | {m['build_environment']['os']['pretty_name']} - image `{m['build_environment'].get('container_image')}` |",
        f"| Image digest | `{m['build_environment'].get('container_image_digest')}` |",
        f"| Build timestamp | {m['built_at']} |",
        f"| appimagetool | {m['tools']['appimagetool']['version']} (sha256 `{m['tools']['appimagetool']['sha256'][:16]}...`) |",
        f"| type2 runtime | {m['tools']['type2-runtime']['version']} (sha256 `{m['tools']['type2-runtime']['sha256'][:16]}...`) |",
        f"| rpm / gnupg | {m['tools']['rpm']} / {m['tools']['gnupg']} |",
        f"| Builder commit | `{m['builder']['commit']}` |",
        f"| Inputs hash | `{m['inputs_sha256']}` |",
        "",
        f"Host packages required (Fedora-native runtime): `{' '.join(m['dependencies']['host_packages'])}`",
        "",
    ]
    if tests:
        lines += ["### Test results", "", f"**{tests['passed']} passed, {tests['failed']} failed, "
                  f"{tests['skipped']} skipped, {tests['errors']} errors** (pytest, {tests.get('environment', '')})", ""]
        for suite, s in sorted(tests.get("suites", {}).items()):
            lines.append(f"- `{suite}`: {s['passed']} passed, {s['failed']} failed, {s['skipped']} skipped")
        lines.append("")
    lines += ["### Verify", "", "```sh", f"sha256sum -c {m['appimage']['file']}.sha256", "```", "",
              "AppImage is not a security sandbox: Enpass runs with your user's full privileges."]
    text = "\n".join(lines) + "\n"
    if a.output:
        Path(a.output).write_text(text)
    print(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="rpm2appimage", description="Build Wayland-only Fedora AppImages from signed RPMs")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="full pipeline: resolve, verify, extract, analyze, package")
    b.add_argument("app"); b.add_argument("--out", default="build")
    b.add_argument("--previous-manifest", help="manifest of the last published release (key continuity)")
    b.add_argument("--accept-key-change", action="store_true")
    b.add_argument("--key-file", help="use a local key file instead of downloading trust.key_url (tests)")
    b.add_argument("--allow-foreign-os", action="store_true", help="skip the target-OS check (tests only)")
    b.set_defaults(fn=cmd_build)

    r = sub.add_parser("resolve", help="print the newest package in the configured repository")
    r.add_argument("app"); r.add_argument("--workdir", default="build/resolve"); r.add_argument("--json")
    r.set_defaults(fn=cmd_resolve)

    k = sub.add_parser("inspect-key", help="download and display the vendor signing key")
    k.add_argument("app"); k.add_argument("--workdir", default="build/inspect-key")
    k.set_defaults(fn=cmd_inspect_key)

    c = sub.add_parser("check-update", help="compare repository with the last published release")
    c.add_argument("app"); c.add_argument("--published-manifest"); c.add_argument("--force", action="store_true")
    c.add_argument("--workdir", default="build/check-update")
    c.set_defaults(fn=cmd_check_update)

    n = sub.add_parser("release-notes", help="render GitHub release notes from a manifest")
    n.add_argument("manifest"); n.add_argument("--tests"); n.add_argument("--output")
    n.set_defaults(fn=cmd_release_notes)

    a = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, format="%(levelname)s %(message)s")
    try:
        return a.fn(a)
    except TrustError as exc:
        print(f"SECURITY FAILURE: {exc}", file=sys.stderr)
        return 3
    except RPM2AppImageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
