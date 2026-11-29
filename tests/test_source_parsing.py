import gzip
import hashlib
from pathlib import Path

import pytest

from rpm2appimage.config import load_app_config
from rpm2appimage.errors import SourceError, TrustError
from rpm2appimage.source import expand_baseurl, parse_primary, parse_repo_file, parse_repomd, select_repo

ROOT = Path(__file__).resolve().parent.parent
# Verbatim copy of https://yum.enpass.io/enpass-yum.repo as fetched on 2026-11-29 (CRLF endings)
ENPASS_REPO = ("[enpass]\r\nname=Enpass password manager repository\r\nbaseurl=https://yum.enpass.io/stable/$basearch/\r\n"
               "gpgcheck=1\r\ngpgkey=https://yum.enpass.io/RPM-GPG-KEY-enpass-signing-key\r\nenabled=1\r\n\r\n"
               "[enpass-testing]\r\nname=Enpass password manager repository\r\nbaseurl=https://yum.enpass.io/testing/$basearch/\r\n"
               "gpgcheck=1\r\ngpgkey=https://yum.enpass.io/RPM-GPG-KEY-enpass-signing-key\r\nenabled=0\r\n \r\n"
               "[enpass-x11]\r\nname=Enpass password manager repository (X11)\r\nbaseurl=https://yum.enpass.io/x11/$basearch/\r\n"
               "gpgcheck=1\r\ngpgkey=https://yum.enpass.io/RPM-GPG-KEY-enpass-signing-key\r\nenabled=0\r\n")


@pytest.fixture
def cfg():
    return load_app_config(ROOT / "apps" / "enpass" / "app.yaml")


def test_parse_real_enpass_repo_file(cfg):
    secs = parse_repo_file(ENPASS_REPO)
    assert set(secs) == {"enpass", "enpass-testing", "enpass-x11"}
    repo = select_repo(secs, cfg)
    assert repo.repo_id == "enpass"
    assert expand_baseurl(repo.baseurl, "x86_64", "44") == "https://yum.enpass.io/stable/x86_64/"
    assert "x11" not in repo.baseurl


def test_missing_section(cfg):
    with pytest.raises(SourceError):
        select_repo(parse_repo_file(ENPASS_REPO.replace("[enpass]", "[other]")), cfg)


def test_gpgcheck_required(cfg):
    with pytest.raises(TrustError):
        select_repo(parse_repo_file(ENPASS_REPO.replace("gpgcheck=1\r\ngpgkey=https://yum.enpass.io/RPM-GPG-KEY-enpass-signing-key\r\nenabled=1",
                                                        "gpgcheck=0\r\nenabled=1")), cfg)


def test_x11_baseurl_alias_rejected(cfg):
    txt = ENPASS_REPO.replace("https://yum.enpass.io/stable/$basearch/", "https://yum.enpass.io/x11/$basearch/", 1)
    with pytest.raises(SourceError, match="forbidden"):
        select_repo(parse_repo_file(txt), cfg)


def test_primary_parsing_and_latest():
    xml = b"""<?xml version="1.0"?><metadata xmlns="http://linux.duke.edu/metadata/common" packages="3">
    <package type="rpm"><name>enpass</name><arch>x86_64</arch><version epoch="0" ver="6.9.2.1563" rel="1"/>
    <checksum type="sha256" pkgid="YES">aa</checksum><size package="10"/><location href="enpass-6.9.2.1563-1.x86_64.rpm"/></package>
    <package type="rpm"><name>enpass</name><arch>x86_64</arch><version epoch="0" ver="6.12.6.2258" rel="1"/>
    <checksum type="sha256" pkgid="YES">bb</checksum><size package="20"/><location href="enpass-6.12.6.2258-1.x86_64.rpm"/></package>
    <package type="rpm"><name>enpass</name><arch>x86_64</arch><version epoch="0" ver="6.10.1.1661" rel="1"/>
    <checksum type="sha256" pkgid="YES">cc</checksum><size package="30"/><location href="enpass-6.10.1.1661-1.x86_64.rpm"/></package>
    </metadata>"""
    pkgs = parse_primary(xml, "https://yum.enpass.io/stable/x86_64/")
    latest = max(pkgs, key=lambda p: p.evr)
    assert latest.nevra == "enpass-6.12.6.2258-1.x86_64"
    assert latest.url == "https://yum.enpass.io/stable/x86_64/enpass-6.12.6.2258-1.x86_64.rpm"


def test_repomd_parsing():
    blob = gzip.compress(b"<x/>")
    sha = hashlib.sha256(blob).hexdigest()
    md = parse_repomd(f'<repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>7</revision><data type="primary">'
                      f'<checksum type="sha256">{sha}</checksum><location href="repodata/p.xml.gz"/></data></repomd>'.encode())
    assert md["primary"]["checksum"] == sha and md["_revision"]["value"] == "7"
