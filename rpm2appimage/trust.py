"""Trust Manager: pinned OpenPGP keys, detached metadata signatures and RPM signatures.

Security model (fail closed):

* The signing key is downloaded over HTTPS, but HTTPS alone is never trusted. The key is only
  used if its *primary-key fingerprint* equals a full fingerprint pinned out-of-band
  (GitHub repository variable or YAML). Only that primary key and its subkeys are exported into
  isolated keyrings; any other key material in the downloaded file is discarded.
* Revoked or expired keys are rejected.
* Detached signatures (``repomd.xml.asc``) are checked with ``gpgv`` against a keyring that
  contains only the pinned key, and the ``VALIDSIG`` primary fingerprint must equal the pin.
* RPM signatures are checked with ``rpmkeys`` using a private, throw-away rpm root whose
  keyring contains only the pinned key, with ``_pkgverify_level all`` so unsigned packages fail.
  Every signature line must be OK and issued by the pinned key or one of its subkeys.
"""

from __future__ import annotations

import re
import shutil
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .config import normalize_fingerprint
from .errors import TrustError
from .util import https_get, log, run, sha256_file

SIG_LINE_RE = re.compile(
    r"^\s*(?P<what>Header|Payload|)\s*(?:OpenPGP\s+)?V(?P<ver>\d)\s+(?P<algo>\S+)\s+signature,\s+"
    r"key\s+(?:ID|fingerprint)[:\s]+(?P<keyid>[0-9a-fA-F]+):\s+(?P<result>\w+)", re.I)
DIGEST_LINE_RE = re.compile(r"^\s*(?P<what>Header|Payload)\s+(?P<algo>\S+)\s+digest:\s+(?P<result>\w+)", re.I)


@dataclass
class KeyInfo:
    primary_fingerprint: str
    subkey_fingerprints: list[str]
    uids: list[str]
    created: str
    expires: str | None
    validity: str
    algorithm: str
    bits: int

    @property
    def all_fingerprints(self) -> list[str]:
        return [self.primary_fingerprint, *self.subkey_fingerprints]


@dataclass
class TrustedKey:
    """The key used for verification. Holds isolated keyring files containing only this key.

    ``trust_basis`` is "pinned-fingerprint" when the key matched a configured pin, or
    "unpinned-vendor-key" when fingerprint checking was disabled by configuration."""
    info: KeyInfo
    source_url: str
    source_sha256: str
    armored: Path      # armored export of only the pinned key (for rpmkeys --import)
    keyring: Path      # binary keyring of only the pinned key (for gpgv)
    workdir: Path = field(repr=False)
    trust_basis: str = "pinned-fingerprint"

    def matches_keyid(self, keyid: str) -> bool:
        k = keyid.upper()
        # rpm < 4.19 prints 8-hex short IDs; authenticity comes from the isolated keyring (only the
        # pinned key is present), the ID check is a consistency check on top of that.
        return len(k) >= 8 and any(fp.endswith(k) for fp in self.info.all_fingerprints)

    def record(self) -> dict:
        d = {"key_url": self.source_url, "key_file_sha256": self.source_sha256,
             "trust_basis": self.trust_basis, **asdict(self.info)}
        d.pop("workdir", None)
        return d


def _gpg(home: Path, *args: str, check: bool = True):
    return run(["gpg", "--homedir", str(home), "--batch", "--no-tty", "--no-autostart",
                "--no-default-keyring", "--keyring", str(home / "pubring.kbx"), *args], check=check)


def inspect_keys(key_file: Path) -> list[KeyInfo]:
    """List every primary key in an OpenPGP key file without trusting or importing it anywhere
    persistent."""
    home = Path(tempfile.mkdtemp(prefix="r2a-gpg-inspect-"))
    try:
        home.chmod(0o700)
        cp = _gpg(home, "--with-colons", "--fixed-list-mode", "--show-keys", str(key_file), check=False)
        if cp.returncode != 0:
            raise TrustError(f"cannot parse OpenPGP key file {key_file}: {cp.stderr.strip()}")
        return parse_colons(cp.stdout)
    finally:
        shutil.rmtree(home, ignore_errors=True)


def parse_colons(text: str) -> list[KeyInfo]:
    keys: list[KeyInfo] = []
    cur: KeyInfo | None = None
    last = None
    for line in text.splitlines():
        f = line.split(":")
        rec = f[0]
        if rec == "pub":
            cur = KeyInfo("", [], [], f[5], f[6] or None, f[1], _algo(f[3]), int(f[2] or 0))
            keys.append(cur)
            last = "pub"
        elif rec == "sub":
            last = "sub"
        elif rec == "fpr" and cur is not None:
            if last == "pub" and not cur.primary_fingerprint:
                cur.primary_fingerprint = f[9].upper()
            elif last == "sub":
                cur.subkey_fingerprints.append(f[9].upper())
            last = None
        elif rec == "uid" and cur is not None:
            cur.uids.append(f[9])
    return keys


def _algo(code: str) -> str:
    return {"1": "RSA", "17": "DSA", "18": "ECDH", "19": "ECDSA", "22": "EdDSA", "27": "Ed25519",
            "25": "X25519"}.get(code, f"algo{code}")


def load_trusted_key(key_url: str, pinned_fingerprint: str | None, workdir: Path,
                     key_file: Path | None = None, *, previous_fingerprint: str | None = None,
                     accept_key_change: bool = False) -> TrustedKey:
    """Download (or use ``key_file``), verify the pin and build isolated keyrings.

    ``pinned_fingerprint=None`` is only valid when the app config sets
    ``trust.fingerprint_check: disabled``; the caller enforces that. In that mode the key file
    must contain exactly one primary key, and if ``previous_fingerprint`` (from the last
    published release) is known, the key must not have changed unless ``accept_key_change``."""
    pin = normalize_fingerprint(pinned_fingerprint) if pinned_fingerprint else None
    workdir.mkdir(parents=True, exist_ok=True)
    src = workdir / "downloaded-key.asc"
    if key_file is not None:
        shutil.copyfile(key_file, src)
    else:
        https_get(key_url, src)
    keys = inspect_keys(src)
    if not keys:
        raise TrustError(f"no OpenPGP public key found at {key_url}")
    found = [k.primary_fingerprint for k in keys]
    log.info("downloaded key file contains primary fingerprint(s): %s", ", ".join(found))
    basis = "pinned-fingerprint"
    if pin is None:
        if len(keys) != 1:
            raise TrustError(f"fingerprint check disabled, but {key_url} contains {len(keys)} primary keys; "
                             "refusing to guess which one is the signing key")
        pin = keys[0].primary_fingerprint
        basis = "unpinned-vendor-key"
        log.warning("FINGERPRINT CHECK DISABLED by configuration: using vendor key %s as downloaded "
                    "from %s (not independently verified)", pin, key_url)
        if previous_fingerprint and normalize_fingerprint(previous_fingerprint) != pin:
            msg = (f"vendor signing key changed since the last published release: "
                   f"{normalize_fingerprint(previous_fingerprint)} -> {pin}")
            if not accept_key_change:
                raise TrustError(msg + ". Verify the new key out-of-band and re-run with key-change "
                                 "acceptance (RPM2APPIMAGE_ACCEPT_KEY_CHANGE=true) if legitimate.")
            log.warning("%s (accepted explicitly)", msg)
    match = [k for k in keys if k.primary_fingerprint == pin]
    if not match:
        raise TrustError(
            f"signing key fingerprint mismatch: pinned {pin}, but {key_url} contains {', '.join(found)}. "
            "Refusing to trust the key.")
    info = match[0]
    if info.validity in {"r", "e", "d", "i"}:
        raise TrustError(f"pinned key {pin} is not usable (gpg validity flag {info.validity!r}: revoked/expired/invalid)")

    home = workdir / "gnupg"
    shutil.rmtree(home, ignore_errors=True)
    home.mkdir(mode=0o700)
    _gpg(home, "--quiet", "--import", str(src))
    armored = workdir / "trusted-key.asc"
    keyring = workdir / "trusted-keyring.gpg"
    armored.write_text(_gpg(home, "--armor", "--export", pin).stdout)
    keyring.unlink(missing_ok=True)
    _gpg(home, "--output", str(keyring), "--export", pin)
    exported = inspect_keys(armored)
    if [k.primary_fingerprint for k in exported] != [pin]:
        raise TrustError("internal error: exported keyring does not contain exactly the pinned key")
    return TrustedKey(info=exported[0], source_url=key_url, source_sha256=sha256_file(src),
                      armored=armored, keyring=keyring, workdir=workdir, trust_basis=basis)


@dataclass
class DetachedSigResult:
    file: str
    signature_file: str
    valid: bool
    signer_fingerprint: str
    primary_fingerprint: str


def verify_detached(trusted: TrustedKey, data: Path, signature: Path) -> DetachedSigResult:
    cp = run(["gpgv", "--status-fd", "1", "--keyring", str(trusted.keyring), str(signature), str(data)],
             check=False)
    validsig = [l.split() for l in cp.stdout.splitlines() if l.startswith("[GNUPG:] VALIDSIG ")]
    bad = [l for l in cp.stdout.splitlines() if re.match(r"\[GNUPG:\] (BADSIG|ERRSIG|EXPKEYSIG|REVKEYSIG|NO_PUBKEY)", l)]
    if cp.returncode != 0 or not validsig or bad:
        raise TrustError(f"detached signature verification FAILED for {data.name}: "
                         f"{(cp.stderr or cp.stdout).strip()}")
    signer, primary = validsig[0][2].upper(), validsig[0][-1].upper()
    if primary != trusted.info.primary_fingerprint:
        raise TrustError(f"{data.name} signed by {primary}, not by pinned key {trusted.info.primary_fingerprint}")
    return DetachedSigResult(data.name, signature.name, True, signer, primary)


@dataclass
class RpmSigResult:
    rpm: str
    sha256: str
    signatures: list[dict]
    digests: list[dict]
    verified: bool
    rpmkeys_output: str


def verify_rpm(trusted: TrustedKey, rpm_path: Path, workdir: Path) -> RpmSigResult:
    """Verify an RPM's OpenPGP signature(s) and digests with an isolated keyring."""
    root = workdir / "rpmroot"
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True)
    common = ["rpmkeys", "--root", str(root), "--define", "_pkgverify_level all",
              "--define", "_pkgverify_flags 0"]
    imp = run([*common, "--import", str(trusted.armored)], check=False)
    if imp.returncode != 0:
        raise TrustError(f"rpmkeys --import failed: {imp.stderr.strip()}")
    cp = run([*common, "--checksig", "-v", str(rpm_path.resolve())], check=False)
    out = (cp.stdout + cp.stderr).strip()
    sigs, digests = [], []
    for line in out.splitlines():
        if (m := SIG_LINE_RE.match(line)):
            sigs.append({"part": m["what"] or "Header", "version": int(m["ver"]), "algorithm": m["algo"],
                         "keyid": m["keyid"].upper(), "result": m["result"].upper()})
        elif (m := DIGEST_LINE_RE.match(line)):
            digests.append({"part": m["what"], "algorithm": m["algo"], "result": m["result"].upper()})
    problems = []
    if cp.returncode != 0:
        problems.append(f"rpmkeys exit status {cp.returncode}")
    if not sigs:
        problems.append("package carries no OpenPGP signature")
    for s in sigs:
        if s["result"] != "OK":
            problems.append(f"{s['part']} signature by {s['keyid']}: {s['result']}")
        elif not trusted.matches_keyid(s["keyid"]):
            problems.append(f"{s['part']} signature by unexpected key {s['keyid']}")
    if not digests or any(d["result"] != "OK" for d in digests):
        problems.append("header/payload digest check failed or missing")
    if problems:
        raise TrustError(f"RPM signature verification FAILED for {rpm_path.name}: {'; '.join(problems)}\n{out}")
    return RpmSigResult(rpm=rpm_path.name, sha256=sha256_file(rpm_path), signatures=sigs, digests=digests,
                        verified=True, rpmkeys_output=out)
