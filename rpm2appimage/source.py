"""Source Manager: official RPM repository handling without touching the host's DNF setup.

The ``.repo`` file is downloaded and parsed in memory. Only the configured repository section is
used; forbidden sections (e.g. ``enpass-x11``) are checked to be present-but-ignored and can never
be selected. Repository metadata (``repomd.xml``) is verified against the pinned key when a
detached signature is published, then the ``primary`` metadata is checksum-verified and parsed to
find the newest package by RPM EVR ordering. Download URLs and versions are never hardcoded.
"""

from __future__ import annotations

import configparser
import gzip
import io
import lzma
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urljoin

from .config import AppConfig
from .errors import ConfigError, SourceError, TrustError
from .rpmver import EVR
from .trust import TrustedKey, verify_detached
from .util import file_digest, https_get, log

NS = {"repo": "http://linux.duke.edu/metadata/repo", "common": "http://linux.duke.edu/metadata/common",
      "rpm": "http://linux.duke.edu/metadata/rpm"}


@dataclass
class RepoSection:
    repo_id: str
    name: str
    baseurl: str
    gpgcheck: bool
    repo_gpgcheck: bool
    gpgkey: str
    enabled: bool


@dataclass
class PackageRecord:
    name: str
    epoch: int
    version: str
    release: str
    arch: str
    location: str
    url: str
    checksum_type: str
    checksum: str
    size: int

    @property
    def evr(self) -> EVR:
        return EVR(self.epoch, self.version, self.release)

    @property
    def nevra(self) -> str:
        e = f"{self.epoch}:" if self.epoch else ""
        return f"{self.name}-{e}{self.version}-{self.release}.{self.arch}"

    @property
    def filename(self) -> str:
        return self.location.rsplit("/", 1)[-1]

    def record(self) -> dict:
        d = asdict(self)
        d["nevra"] = self.nevra
        return d


def parse_repo_file(text: str) -> dict[str, RepoSection]:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.read_string(text.replace("\r", ""))
    out = {}
    for sec in cp.sections():
        g = cp[sec]
        out[sec] = RepoSection(
            repo_id=sec, name=g.get("name", ""), baseurl=g.get("baseurl", "").strip(),
            gpgcheck=g.get("gpgcheck", "0").strip() == "1",
            repo_gpgcheck=g.get("repo_gpgcheck", "0").strip() == "1",
            gpgkey=g.get("gpgkey", "").strip(), enabled=g.get("enabled", "1").strip() == "1")
    return out


def select_repo(sections: dict[str, RepoSection], cfg: AppConfig) -> RepoSection:
    sc = cfg.source
    if sc.repo_id not in sections:
        raise SourceError(f"repository section [{sc.repo_id}] not found in {sc.repo_file_url}; "
                          f"available: {', '.join(sections)}")
    repo = sections[sc.repo_id]
    if repo.repo_id in sc.forbidden_repo_ids:
        raise ConfigError(f"refusing forbidden repository {repo.repo_id}")
    for fid in sc.forbidden_repo_ids:
        if fid in sections and sections[fid].baseurl.rstrip("/") == repo.baseurl.rstrip("/"):
            raise SourceError(f"selected repository shares its baseurl with forbidden repository {fid}")
    if not repo.gpgcheck:
        raise TrustError(f"repository {repo.repo_id} does not declare gpgcheck=1; refusing")
    if not repo.baseurl.startswith("https://"):
        raise TrustError(f"repository {repo.repo_id} baseurl is not HTTPS: {repo.baseurl}")
    if repo.gpgkey and repo.gpgkey != cfg.trust.key_url:
        log.warning("repo gpgkey (%s) differs from configured trust.key_url (%s)", repo.gpgkey, cfg.trust.key_url)
    return repo


def expand_baseurl(baseurl: str, arch: str, releasever: str) -> str:
    url = baseurl.replace("$basearch", arch).replace("$arch", arch).replace("$releasever", releasever)
    return url if url.endswith("/") else url + "/"


def _decompress(name: str, blob: bytes) -> bytes:
    if name.endswith(".gz"):
        return gzip.decompress(blob)
    if name.endswith(".xz"):
        return lzma.decompress(blob)
    if name.endswith(".zst"):
        try:
            import zstandard  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise SourceError("zstd-compressed metadata requires the 'zstandard' module") from exc
        return zstandard.ZstdDecompressor().stream_reader(io.BytesIO(blob)).read()
    return blob


def _digest(data: bytes, algo: str) -> str:
    import hashlib
    return hashlib.new("sha1" if algo == "sha" else algo, data).hexdigest()


def parse_repomd(xml_bytes: bytes) -> dict[str, dict]:
    root = ET.fromstring(xml_bytes)
    out = {}
    for data in root.findall("repo:data", NS):
        typ = data.get("type")
        ck = data.find("repo:checksum", NS)
        loc = data.find("repo:location", NS)
        if typ and ck is not None and loc is not None:
            out[typ] = {"href": loc.get("href"), "checksum_type": ck.get("type"), "checksum": ck.text.strip()}
    rev = root.find("repo:revision", NS)
    out["_revision"] = {"value": rev.text.strip() if rev is not None and rev.text else ""}
    return out


def parse_primary(xml_bytes: bytes, base: str) -> list[PackageRecord]:
    root = ET.fromstring(xml_bytes)
    pkgs = []
    for p in root.findall("common:package", NS):
        if p.get("type") != "rpm":
            continue
        v = p.find("common:version", NS)
        ck = p.find("common:checksum", NS)
        loc = p.find("common:location", NS)
        size = p.find("common:size", NS)
        href = loc.get("href")
        pbase = loc.get("{http://www.w3.org/XML/1998/namespace}base") or loc.get("xml:base") or base
        pkgs.append(PackageRecord(
            name=p.findtext("common:name", namespaces=NS), arch=p.findtext("common:arch", namespaces=NS),
            epoch=int(v.get("epoch") or 0), version=v.get("ver"), release=v.get("rel"),
            location=href, url=urljoin(pbase if pbase.endswith("/") else pbase + "/", href),
            checksum_type=ck.get("type"), checksum=ck.text.strip(),
            size=int(size.get("package")) if size is not None else -1))
    return pkgs


@dataclass
class Resolution:
    repo: RepoSection
    baseurl: str
    repomd_revision: str
    repomd_sha256: str
    repomd_signature: dict | None
    package: PackageRecord
    candidates: int

    def record(self) -> dict:
        return {"repo": asdict(self.repo), "baseurl": self.baseurl, "repomd_revision": self.repomd_revision,
                "repomd_sha256": self.repomd_sha256, "repomd_signature": self.repomd_signature,
                "package": self.package.record(), "candidate_count": self.candidates}


def resolve_latest(cfg: AppConfig, trusted: TrustedKey | None, workdir: Path) -> Resolution:
    """Resolve the newest package. ``trusted`` may be None only for read-only update scanning,
    in which case the metadata signature is *reported* but not enforced (nothing is trusted or
    built from an unauthenticated resolution)."""
    sc = cfg.source
    workdir.mkdir(parents=True, exist_ok=True)
    repo_text = https_get(sc.repo_file_url).decode("utf-8", "replace")
    (workdir / "upstream.repo").write_text(repo_text)
    repo = select_repo(parse_repo_file(repo_text), cfg)
    base = expand_baseurl(repo.baseurl, sc.arch, str(cfg.target.release))
    log.info("using repository [%s] %s", repo.repo_id, base)

    repomd = https_get(urljoin(base, "repodata/repomd.xml"))
    (workdir / "repomd.xml").write_bytes(repomd)
    sig_record = None
    try:
        asc = https_get(urljoin(base, "repodata/repomd.xml.asc"))
    except Exception as exc:  # noqa: BLE001 - absence is handled by policy below
        asc = None
        log.warning("no repomd.xml.asc available: %s", exc)
    if asc is not None:
        (workdir / "repomd.xml.asc").write_bytes(asc)
        if trusted is not None:
            res = verify_detached(trusted, workdir / "repomd.xml", workdir / "repomd.xml.asc")
            sig_record = asdict(res)
            log.info("repomd.xml signature OK (signed by %s)", res.signer_fingerprint)
    if trusted is not None and sig_record is None and (sc.require_repo_metadata_signature or repo.repo_gpgcheck):
        raise TrustError("repository metadata signature is required but repomd.xml.asc is missing")

    md = parse_repomd(repomd)
    if "primary" not in md:
        raise SourceError("repomd.xml has no primary metadata")
    prim = md["primary"]
    blob = https_get(urljoin(base, prim["href"]))
    if _digest(blob, prim["checksum_type"]) != prim["checksum"]:
        raise TrustError("primary metadata checksum does not match repomd.xml")
    pkgs = [p for p in parse_primary(_decompress(prim["href"], blob), base)
            if p.name == sc.package and p.arch == sc.arch]
    if not pkgs:
        raise SourceError(f"package {sc.package}.{sc.arch} not found in repository {repo.repo_id}")
    latest = max(pkgs, key=lambda p: p.evr)
    if not latest.url.startswith("https://"):
        raise TrustError(f"package URL is not HTTPS: {latest.url}")
    import hashlib
    return Resolution(repo=repo, baseurl=base, repomd_revision=md["_revision"]["value"],
                      repomd_sha256=hashlib.sha256(repomd).hexdigest(), repomd_signature=sig_record,
                      package=latest, candidates=len(pkgs))


def download(pkg: PackageRecord, dest_dir: Path) -> Path:
    dest = dest_dir / pkg.filename
    https_get(pkg.url, dest, timeout=900)
    size = dest.stat().st_size
    if pkg.size >= 0 and size != pkg.size:
        raise TrustError(f"downloaded size {size} != metadata size {pkg.size} for {pkg.filename}")
    got = file_digest(dest, "sha1" if pkg.checksum_type == "sha" else pkg.checksum_type)
    if got != pkg.checksum:
        raise TrustError(f"{pkg.filename}: {pkg.checksum_type} {got} does not match repository metadata {pkg.checksum}")
    log.info("downloaded %s (%d bytes), metadata checksum OK", pkg.filename, size)
    return dest
