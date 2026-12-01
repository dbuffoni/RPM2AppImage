# RPM2AppImage

RPM2AppImage turns **signed binary RPMs** from Fedora-compatible repositories into
**Fedora-optimised, Wayland-only AppImages (Type 2)**, without ever installing the RPM on the
host. It is a small, policy-driven packaging engine written in Python; applications are
described by YAML adapters. **Enpass Password Manager** is the first adapter and the reference
implementation.

> Personal-use project. Enpass is proprietary software distributed under the
> "SINEW END USER LICENSE AGREEMENT (EULA)" (the RPM's `License` tag). The repository owner
> decided to keep this repository public; review the vendor's redistribution terms before
> sharing the produced AppImages with anyone else.

---

## Contents

1. [Project overview](#1-project-overview)
2. [Goals and design principles](#2-goals-and-design-principles)
3. [Supported distributions and architecture](#3-supported-distributions-and-architecture)
4. [Wayland-only policy](#4-wayland-only-policy)
5. [Project architecture](#5-project-architecture)
6. [Repository structure](#6-repository-structure)
7. [Requirements](#7-requirements)
8. [How to configure an application](#8-how-to-configure-an-application)
9. [How to add a new RPM repository](#9-how-to-add-a-new-rpm-repository)
10. [How RPM signature verification works](#10-how-rpm-signature-verification-works)
11. [How dependency analysis works](#11-how-dependency-analysis-works)
12. [How the AppDir is constructed](#12-how-the-appdir-is-constructed)
13. [How AppImage packaging works](#13-how-appimage-packaging-works)
14. [How to build locally](#14-how-to-build-locally)
15. [How to run tests](#15-how-to-run-tests)
16. [How to configure GitHub Actions](#16-how-to-configure-github-actions)
17. [GitHub repository variables and secrets](#17-github-repository-variables-and-secrets)
18. [How weekly updates work](#18-how-weekly-updates-work)
19. [How GitHub Releases are generated](#19-how-github-releases-are-generated)
20. [How to download and run Enpass.AppImage](#20-how-to-download-and-run-enpassappimage)
21. [Known limitations](#21-known-limitations)
22. [Security considerations](#22-security-considerations)
23. [Troubleshooting](#23-troubleshooting)
24. [Future development roadmap](#24-future-development-roadmap)

Design decisions are recorded as [Architecture Decision Records](docs/adr/README.md).

---

## 1. Project overview

```
official yum repo ──► Source Manager ──► Trust Manager ──► RPM Extractor ──► Dependency Analyzer
 (enpass-yum.repo,     (repomd.xml +      (key, repomd       (rpm2cpio|cpio,      (static ELF parse,
  stable channel)       primary.xml,       signature, RPM     header cross-check,  Fedora-native policy,
                        newest EVR,        signature,         inventory, never     Qt plugin detection)
                        checksummed        fail closed)       runs scriptlets)            │
                        download)                                                         ▼
GitHub Release ◄── tests in a fresh Fedora 44 container ◄── AppImage Packager ◄── AppDir Builder
 (AppImage, .sha256,    (signature, extraction, deps,        (pinned appimagetool  (payload layout kept,
  build-manifest.json)   AppImage, headless sway+weston)      + type2 runtime)      Wayland-only AppRun)
```

Everything runs inside a disposable Fedora 44 container. The host's DNF configuration, RPM
database and home directory are never touched.

## 2. Goals and design principles

- **Official binaries only.** Input is the vendor's binary RPM resolved from the vendor's
  repository metadata. Versions and download URLs are never hard-coded.
- **Never install the RPM.** The payload is unpacked with `rpm2cpio | cpio`. RPM scriptlets are
  recorded in the manifest and **never executed**.
- **Authenticity first, fail closed.** Repository metadata signature, package checksum and RPM
  OpenPGP signature are all mandatory. Any failure aborts the build (`SECURITY FAILURE`, exit 3).
- **Fedora-native, not universal.** The host Fedora provides glibc, the loader, GPU/Mesa stack,
  Wayland libraries and other fundamental components; only application-specific libraries are
  bundled, and only when the policy says so.
- **Wayland only.** No X11 mode and no fallback (see section 4).
- **Generic engine, application adapters.** `rpm2appimage/` contains no Enpass knowledge;
  `apps/enpass/app.yaml` contains no code.
- **Traceability.** Each build emits `build-manifest.json` with RPM NEVRA, SHA-256, signing-key
  fingerprint and trust basis, container image digest, tool versions and hashes, and an inputs hash.

## 3. Supported distributions and architecture

| Property | Value |
|---|---|
| Target distribution | Fedora 44 (`target.release: 44`) |
| Architecture | x86_64 |
| Display protocol | Wayland only |
| Output | AppImage Type 2 |
| Build/test image | `registry.fedoraproject.org/fedora:44` (digest recorded in every manifest) |

Enpass documents Fedora 43 as its tested distribution. **Fedora 44 compatibility is validated
explicitly, not assumed**: the build refuses to run unless `/etc/os-release` reports Fedora 44,
host libraries are resolved against Fedora 44 repository metadata, and the test job installs
*only* the derived Fedora 44 host packages into a fresh container, checks with the dynamic
loader that every library resolves, and starts the application in headless Wayland compositors.

Other Fedora releases are not supported yet. Running the AppImage on a non-Fedora system may
work but is out of scope (the host must provide the packages listed in the manifest).

## 4. Wayland-only policy

- The adapter uses the standard `[enpass]` repository. `enpass-x11` (legacy X11 build) and
  `enpass-testing` are listed in `forbidden_repo_ids`; selecting them is a configuration error,
  and a repository whose `baseurl` equals a forbidden one is rejected too.
- `AppRun` refuses to start unless `WAYLAND_DISPLAY` is set **and** the socket exists
  (exit status 78, message `This AppImage supports Wayland only; X11 is not supported.`). It
  does this even when `DISPLAY` is set.
- `AppRun` exports `QT_QPA_PLATFORM=wayland` (a single value, so Qt has no fallback list),
  `GDK_BACKEND=wayland` (GTK is used by Qt's platform theme), and overrides any user value
  such as `QT_QPA_PLATFORM=xcb`.
- The configuration validator rejects `runtime.qt_platform` values other than `wayland`, and
  rejects `runtime.env` entries that set `DISPLAY`, `QT_QPA_PLATFORM`, `GDK_BACKEND` or any
  value containing `xcb`.
- The dependency policy excludes X11 Qt plugins from AppDirs (`platforms/libqxcb.so`,
  `xcbglintegrations`, `libQt*XcbQpa`). Enpass ships none of these: Qt 6.8.8 is statically
  linked into `/opt/enpass/Enpass` with the Wayland platform plugin compiled in.
- XWayland is not the same as the X11 platform plugin. The binary has a `DT_NEEDED` entry on
  `libX11.so.6` (Qt's GTK3 platform theme links it). That is an ELF dependency, so it is
  provided by the Fedora host like any other library and is not removed. The tests prove the
  application never *uses* X11: sway runs with `xwayland disable`, `DISPLAY` is unset, and
  the window must be an `xdg_shell` view.

## 5. Project architecture

| Module | File | Responsibility |
|---|---|---|
| Configuration | `rpm2appimage/config.py` | Strict YAML schema (unknown keys rejected), Wayland/X11 guards, fingerprint modes |
| Source Manager | `rpm2appimage/source.py` | Parse `.repo` in memory, select the allowed section, fetch and verify `repomd.xml(.asc)`, verify and parse `primary.xml`, pick newest EVR (`rpmver.py`), download, check size and checksum |
| Trust Manager | `rpm2appimage/trust.py` | Download key over HTTPS, inspect fingerprints, pin check or explicit unpinned mode with key-continuity check, isolated `gpgv` and `rpmkeys` keyrings, parse and require OK signatures |
| RPM Extractor | `rpm2appimage/extract.py` | `rpm2cpio | cpio`, cross-check every file's type, mode, symlink target and digest against the RPM header, inventory (executables, libraries, desktop files, icons, MIME, qt.conf), scriptlets recorded and not run |
| ELF inspector | `rpm2appimage/elf.py` | Pure-Python ELF64 parser: interpreter, `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, `DT_RUNPATH`, PIE flag |
| Dependency Analyzer | `rpm2appimage/deps.py` | Classify every soname as payload, host, bundle or missing under `policies/fedora-native.yaml`; detect Qt linkage and plugins |
| AppDir Builder | `rpm2appimage/appdir.py`, `templates/AppRun.sh` | Copy payload preserving structure, modes and symlinks; desktop entry; icons; Wayland-only AppRun; embedded `build-info.json` |
| AppImage Packager | `rpm2appimage/packager.py` | Pinned, checksum-verified appimagetool and type2 runtime; Type 2 validation (ELF, `AI\x02` magic, squashfs offset); `.sha256` |
| Provenance | `rpm2appimage/provenance.py`, `pipeline.py` | Build environment, tool versions, builder tree hash, inputs hash, `build-manifest.json` |
| CLI | `rpm2appimage/cli.py` | `build`, `resolve`, `inspect-key`, `check-update`, `release-notes` |

## 6. Repository structure

```
apps/enpass/app.yaml            Enpass adapter (the only application-specific file)
docs/adr/                       Architecture Decision Records (design decisions and why)
policies/fedora-native.yaml     Fedora-native dependency policy
rpm2appimage/                   Generic engine (Python package, python3 -m rpm2appimage)
  templates/AppRun.sh           Wayland-only launcher template
tools.lock.yaml                 Pinned appimagetool and type2-runtime (URL + SHA-256)
ci/setup-fedora.sh              Installs the packages for a container role (build/test/unit)
ci/build.sh                     Build entry point inside the Fedora container
ci/test.sh                      Test entry point inside a fresh Fedora container
tests/                          pytest suites (see section 15)
  fixtures/make_fixture.py      Builds a signed test RPM and a fake signed yum repository
  wayland_harness.py            Headless sway / weston / private D-Bus helpers
.github/workflows/ci.yml        Hermetic tests on every PR and on main
.github/workflows/build.yml     Workflow B: build, test, release
.github/workflows/update-scan.yml  Workflow A: weekly update scanner
```

## 7. Requirements

To build: a Linux machine with **Podman or Docker** (rootless Podman works; no root on the host
is needed) and network access to the vendor repository, `registry.fedoraproject.org` and
`github.com` (for the pinned packaging tools). Everything else is installed inside the
container by `ci/setup-fedora.sh`:

- build role: `python3 python3-pyyaml rpm gnupg2 cpio file findutils squashfs-tools desktop-file-utils git-core`
- test role: the derived host packages plus `sway weston grim dbus-daemon dbus-tools mesa-dri-drivers mesa-libEGL fuse3 fonts`

To run the Enpass AppImage: Fedora 44 x86_64 with a Wayland session (GNOME, KDE Plasma,
sway, ...). The required host packages are listed in each release's notes and manifest; on a
default Fedora Workstation they are all installed already.

## 8. How to configure an application

An adapter is one YAML file. This is the real Enpass adapter (comments shortened):

```yaml
schema_version: 1
id: enpass
name: Enpass
source:
  type: rpm-repo
  repo_file_url: https://yum.enpass.io/enpass-yum.repo
  repo_id: enpass                                  # standard (Wayland) channel
  forbidden_repo_ids: [enpass-x11, enpass-testing]
  package: enpass
  arch: x86_64
  require_repo_metadata_signature: true
trust:
  key_url: https://yum.enpass.io/RPM-GPG-KEY-enpass-signing-key
  fingerprint_env: ENPASS_SIGNING_KEY_FINGERPRINT  # optional pin (repository variable)
  fingerprint_check: disabled                      # vendor publishes no fingerprint
target: {distro: fedora, release: 44, arch: x86_64, display: wayland}
desktop:
  desktop_file: usr/share/applications/enpass.desktop
  icon_name: enpass
  exec: opt/enpass/Enpass
  exec_args: "%U"
runtime:
  qt_platform: wayland
  stable_path: true          # run from ~/.cache/rpm2appimage/<id>/<build> (single-instance apps)
  env: {}
  unset_env: []
dependencies:
  policy: ../../policies/fedora-native.yaml
  bundle_extra: []
  host_packages: [bash, cups-libs, curl, dbus-libs, ...]   # documented copy of the derived list
payload: {include: ["**"], exclude: []}
tests:
  app_id_regex: "(?i)^enpass$"
  title_regex: "(?i)enpass"
  startup_timeout: 120
  forbidden_log_patterns: ["Could not load the Qt platform plugin", "qt.qpa.xcb", ...]
```

| Key | Meaning |
|---|---|
| `source.*` | Where the RPM comes from. Only `rpm-repo` is supported. All URLs must be HTTPS. |
| `trust.fingerprint_check` | `pinned` (default): a full fingerprint must be configured and match. `disabled`: for vendors that publish no fingerprint (section 10). |
| `trust.fingerprint` / `fingerprint_env` | Full 40- or 64-hex fingerprint, in YAML or via the named environment variable (the variable wins). Short key IDs are rejected. |
| `target.*` | `display` must be `wayland`; `release` is checked against the build container. |
| `desktop.exec` | Payload path of the real entry point. It was verified against the RPM file list, not guessed. |
| `runtime.stable_path` | Run the app from a per-build copy under `~/.cache/rpm2appimage` instead of the random mount path. Required for apps whose single-instance lock, URL-scheme callbacks or integrations depend on their own path. Every adapter must set it explicitly (`true` or `false`) after the [adapter checklist](docs/adr/0001-stable-launch-path.md#checklist-for-new-application-adapters); a test enforces this. |
| `runtime.env` / `unset_env` | Extra environment set or unset by AppRun (X11-related values are rejected). |
| `dependencies.bundle_extra` | Sonames to copy from the build container even though the host could provide them. |
| `payload.include` / `exclude` | Globs over payload paths copied into the AppDir. |
| `tests.*` | How the Wayland tests recognise the main window and which log lines are fatal. |

## 9. How to add a new RPM repository

1. Inspect the vendor's `.repo` file and choose the section to use. List every other section
   that must never be used (X11 builds, testing channels) in `forbidden_repo_ids`.
2. Inspect the signing key: `python3 -m rpm2appimage inspect-key apps/<id>/app.yaml`
   (inside the container, see section 14). Establish the fingerprint through a channel other
   than the key URL if at all possible. Set `fingerprint_check: pinned` and the fingerprint,
   or, only if the vendor publishes none, `fingerprint_check: disabled`.
3. Inspect the real payload (`build` writes `reports/inventory.json` and
   `reports/dependencies.json`) and set `desktop.exec`, `desktop_file` and `icon_name` from it.
4. Run the build; copy the derived `dependencies.host_packages` from the manifest into the
   adapter (a test checks that they match).
5. Add a workflow job or a second `app` input value; the workflows take an `app` input.

## 10. How RPM signature verification works

1. The key is downloaded over HTTPS (redirects to non-HTTPS are refused) into a temporary
   GnuPG home and listed with `gpg --show-keys --with-colons`.
2. **Pinned mode**: the primary-key fingerprint must equal the configured full fingerprint.
   Only that key is exported, so extra key material in the file is ignored. Revoked or expired
   keys are rejected.
3. **Unpinned mode** (`fingerprint_check: disabled`): the key file must contain exactly one
   primary key. Its fingerprint is recorded with `trust_basis: unpinned-vendor-key` in the
   manifest and release notes. If the last published release recorded a different fingerprint,
   the build fails unless `RPM2APPIMAGE_ACCEPT_KEY_CHANGE=true` is set for that run, so a key
   change is never accepted silently. A configured pin is still enforced in this mode.
4. `repomd.xml.asc` is verified with `gpgv` against a keyring that holds only that key; the
   `VALIDSIG` primary fingerprint must match. The `primary` metadata checksum must match
   `repomd.xml`, and the downloaded RPM's size and SHA-256 must match `primary`.
5. The RPM is verified with `rpmkeys --root <empty temp root> --define '_pkgverify_level all' --checksig -v`.
   The temporary root's keyring contains only the trusted key. Every signature line must be
   `OK` and issued by that key or one of its subkeys, header and payload digests must be `OK`,
   and unsigned packages fail.
6. After extraction every payload file is compared with the RPM header (type, mode, symlink
   target, file digest).

**Enpass fingerprint status (verified 2026-11-29).** The RPM, and `repomd.xml.asc`, are signed
by key ID `29CD5AFE005874D6`, whose primary fingerprint is:

```
7908 70E4 E1AD 3825 2092  696D 29CD 5AFE 0058 74D6
Enpass RPM Signing Key <support@enpass.io>, rsa2048, created 2018-08-30, no expiry
```

Enpass publishes this fingerprint nowhere independent of `yum.enpass.io`. It is not on
keys.openpgp.org or keyserver.ubuntu.com, and the installation guide has no fingerprint.
Fingerprints quoted in the Enpass forum (`F433834B…0D0214BC`, `B6DA722E…9798C2FC`) belong to
the **APT** repository keys, not the RPM key. Following the owner's decision, the Enpass adapter
uses `fingerprint_check: disabled`. Signatures are still mandatory, and key continuity is
enforced between releases. To pin it after verifying it yourself (for example by asking Enpass
support), set the repository variable `ENPASS_SIGNING_KEY_FINGERPRINT=790870E4E1AD38252092696D29CD5AFE005874D6`.

## 11. How dependency analysis works

The analysis is **static**: `elf.py` parses every ELF file in the payload, and `ldd` is not
used. Each `DT_NEEDED` soname is resolved in this order:

1. **payload**: found via `RUNPATH`/`RPATH` (with `$ORIGIN` expansion) or anywhere in the payload.
2. **never_bundle**: glibc and the loader, libstdc++/libgcc, GL/EGL/GLX/Vulkan/GBM/DRM/VA,
   NVIDIA, Wayland client libs, xkbcommon, libinput/udev, D-Bus, systemd, fontconfig,
   freetype, X11/xcb libs. These are host-provided and may never be copied.
3. **bundle**: `always_bundle` in the policy or `bundle_extra` in the adapter. These are copied
   from the build container into `usr/lib/rpm2appimage/`, and their own dependencies are analysed too.
4. **host** (default): provided by Fedora. Each one is resolved to a package, from the build
   container's files (`rpm -qf`) or from **Fedora 44 repository metadata**
   (`dnf5 repoquery --whatprovides 'soname()(64bit)'`) without installing anything.
5. **missing**: the build fails.

The RPM's own `Requires:` (for Enpass `curl`, `lsof`, `/bin/sh`, `libbsd`) are mapped to Fedora
packages the same way. The union is the AppImage's **host runtime**. It is written to the
manifest and release notes and embedded in `AppRun`, which prints a `sudo dnf install ...` hint
if a library is missing (exit 79).

Qt is detected as `shared` (bundled `libQt*` plus plugin directories) or `static` (plugin class
markers in a large binary). A Qt app without a Wayland platform plugin is refused.

**Dynamic inspection** happens only in the isolated test container, after signature
verification: the dynamic loader's `--list` mode on the verified binaries, and Qt's
`QT_LOGGING_RULES=qt.qpa.*` output in the Wayland tests.

**Enpass 6.12.6.2258 result:** 4 ELF executables (`Enpass`, `crashpad_handler`,
`importer_enpass`, `wifisyncserver_bin`) and no shared libraries in the payload. Qt 6.8.8 is
linked statically. All 28 sonames are host-provided; nothing is bundled.

## 12. How the AppDir is constructed

```
AppDir/
├── AppRun                          generated from rpm2appimage/templates/AppRun.sh
├── enpass.desktop                  Exec=enpass %U, Icon=enpass, X-AppImage-Version, original MIME types kept
├── enpass.png  .DirIcon -> enpass.png   256x256 icon from the payload
├── opt/enpass/                     unchanged payload: Enpass, crashpad_handler, importer_enpass,
│                                   wifisyncserver_bin, qt.conf (modes preserved)
├── usr/bin/enpass -> ../../AppRun
├── usr/share/applications/enpass.desktop   (same rewritten entry)
├── usr/share/icons/hicolor/...     all payload icons (apps + tray status icons)
├── usr/share/mime/packages/application-enpass.xml
├── usr/share/enpass/gnome-extension/...    shipped, not installed (see limitations)
├── usr/share/rpm2appimage/build-info.json  provenance (NEVRA, SHA-256, key, inputs hash)
└── usr/lib/rpm2appimage/           bundled libraries (empty for Enpass, so not created)
```

`usr/lib/.build-id` symlinks and X11 Qt plugins are excluded by policy. Enpass binaries and
their application logic are copied byte for byte and never patched.

## 13. How AppImage packaging works

`appimagetool` 1.9.1 and the AppImage `type2-runtime` 20251108 are downloaded from their GitHub
releases and verified against the SHA-256 values in `tools.lock.yaml`. A mismatch fails the
build. The image is produced with
`appimagetool --runtime-file <pinned runtime> --no-appstream AppDir Enpass-x86_64.AppImage`,
so appimagetool never fetches a "continuous" runtime. The result is validated statically (ELF
header, `AI\x02` magic at offset 8, squashfs magic at the computed offset), and the
`.sha256` file and `build-manifest.json` are written next to it.

**linuxdeploy was evaluated and not used.** It deploys dependencies by walking `ldd` output and
copying libraries, and its Qt plugin deploys platform plugins including xcb. Both conflict with
the Fedora-native and Wayland-only policies, and Enpass has no shared Qt to deploy. The engine's
own analyzer does the bundling.

## 14. How to build locally

```sh
git clone https://github.com/dbuffoni/RPM2AppImage.git && cd RPM2AppImage
mkdir -p out
podman run --rm -v "$PWD:/src:ro,Z" -v "$PWD/out:/out:Z" \
  -e R2A_CONTAINER_IMAGE=registry.fedoraproject.org/fedora:44 \
  registry.fedoraproject.org/fedora:44 bash /src/ci/build.sh
ls out/dist     # Enpass-x86_64.AppImage  Enpass-x86_64.AppImage.sha256  build-manifest.json
```

This is exactly what the workflow runs (with `docker` instead of `podman`). Useful commands
inside the container (`bash ci/setup-fedora.sh build` first):

```sh
python3 -m rpm2appimage resolve apps/enpass/app.yaml        # newest RPM in [enpass]
python3 -m rpm2appimage inspect-key apps/enpass/app.yaml    # key fingerprints vs. pin
python3 -m rpm2appimage check-update apps/enpass/app.yaml --published-manifest prev/build-manifest.json
python3 -m rpm2appimage build apps/enpass/app.yaml --out /out
```

Intermediate reports are written to `out/reports/` (`trust.json`, `inventory.json`,
`dependencies.json`) and the AppDir to `out/work/AppDir`.

## 15. How to run tests

| Suite | File | Needs | Covers |
|---|---|---|---|
| unit | `test_config.py`, `test_rpmver.py`, `test_source_parsing.py`, `test_elf.py`, `test_apprun.py` | python3, pyyaml, pytest | schema/X11 guards, fingerprint modes, EVR ordering, real Enpass `.repo` parsing, ELF parsing, AppRun Wayland-only behaviour |
| fixture | `test_fixture_pipeline.py` | gcc, zlib-devel, rpm-build, rpm-sign, gpg, squashfs-tools | signed test RPM: valid, wrong pin, wrong signer, unsigned, corrupted header/payload, key change, multi-key file, tampered repomd, checksum mismatch, extraction modes, tamper detection, payload/host/bundle/missing classification, AppDir layout, AppImage Type 2 build + extract + run |
| enpass | `test_enpass_build.py` | a real build (`R2A_BUILD_DIR`) and network | metadata and newest-version resolution (cross-checked with `dnf5 repoquery`), download checksum, real signature valid, random wrong key rejected, wrong pin rejected, corrupted RPM rejected, payload vs. header, inventory, resources, dependency classification, no host duplication, loader resolves all libraries on Fedora 44, static Qt with Wayland plugin and no xcb, Type 2, `--appimage-offset` and unsquashfs, SHA-256, AppRun info, desktop entry |
| wayland | `test_enpass_wayland.py` | sway, weston, grim, dbus | see section 20 and the test results in each release |

```sh
# hermetic suites, in a Fedora 44 container
podman run --rm -v "$PWD:/src:ro,Z" registry.fedoraproject.org/fedora:44 \
  bash -c 'bash /src/ci/setup-fedora.sh unit && cd /src && python3 -m pytest -p no:cacheprovider -m "not enpass" tests'

# everything, against a build in ./out (what the "test" job runs)
podman run --rm --device /dev/fuse --cap-add SYS_ADMIN -v "$PWD:/src:ro,Z" -v "$PWD/out:/out:Z" \
  registry.fedoraproject.org/fedora:44 bash /src/ci/test.sh
```

`ci/test.sh` writes JUnit XML, `test-results.json`, logs, screenshots and
`functional-report.json` to `out/test-results/`.

## 16. How to configure GitHub Actions

Three workflows. Third-party actions are pinned to commit SHAs
(`actions/checkout` v7.0.1, `actions/upload-artifact` v7.0.2, `actions/download-artifact` v8.0.2).
The default token permission is `contents: read`; only the `release` job gets `contents: write`.
No personal access token is used.

- **CI** (`ci.yml`): pull requests and pushes to `main`. Runs the unit and fixture suites in
  `fedora:44`.
- **Build and Release** (`build.yml`): `workflow_dispatch` (inputs `publish`, `app`),
  `workflow_call` (used by the scanner) and pull requests (build and test only).
  - `build`: pulls the Fedora image, records its digest, runs `ci/build.sh` in it with the repo
    mounted read-only, and uploads the output as a tar (keeps file modes).
  - `test`: a fresh Fedora container with only the derived host packages plus test tools runs
    `ci/test.sh`.
  - `release`: runs only if `publish` is true, the ref is `main`, and `test` succeeded with
    0 failures and 0 errors.
- **Weekly Update Scanner** (`update-scan.yml`): see section 18.

Requirement: `main` must be the default branch (scheduled and manual runs use it).

## 17. GitHub repository variables and secrets

No secrets are required. Optional **repository variables** (Settings → Secrets and variables →
Actions → Variables):

| Variable | Effect |
|---|---|
| `ENPASS_SIGNING_KEY_FINGERPRINT` | Full fingerprint to pin the Enpass key (enforced even with `fingerprint_check: disabled`). |
| `RPM2APPIMAGE_ACCEPT_KEY_CHANGE` | Set to `true` for **one** run to accept a vendor key that differs from the last release. Remove it afterwards. |
| `FEDORA_IMAGE` | Override the build/test image, e.g. `registry.fedoraproject.org/fedora:44@sha256:<digest>` to pin a digest. |

Settings → Actions → General → Workflow permissions can stay at "Read repository contents";
the release job requests `contents: write` itself.

## 18. How weekly updates work

`update-scan.yml` runs every Monday at 04:23 UTC (`cron: "23 4 * * 1"`) and on demand. GitHub
may start scheduled runs late or drop them under load, so the decision does not depend on
timing: it compares state.

1. Download `build-manifest.json` from the newest non-draft release whose tag starts with `enpass-v`.
2. Resolve the newest `enpass.x86_64` in `[enpass]` from repository metadata.
3. Same NEVRA and same checksum → print `SKIP - up to date` and exit successfully.
   A new NEVRA, no release yet, or `force` → call `build.yml` with `publish: true`.

## 19. How GitHub Releases are generated

- Tag: `enpass-v<VERSION>-fedora44-wayland-x86_64`, e.g. `enpass-v6.12.6.2258-fedora44-wayland-x86_64`.
- Assets: `Enpass-x86_64.AppImage`, `Enpass-x86_64.AppImage.sha256`, `build-manifest.json`,
  plus `test-results.json` and `enpass-main-window.png` (a screenshot from the headless sway test).
- Notes (from `python3 -m rpm2appimage release-notes`): Enpass version, RPM NEVRA, RPM SHA-256,
  RPM source URL, signing-key fingerprint and trust basis, signature results, AppImage SHA-256
  and size, Fedora image and digest, build timestamp, appimagetool/runtime versions and hashes,
  rpm/gnupg versions, builder commit, inputs hash, host packages, test results per suite.
- **No duplicates**: if the tag exists and its manifest has the same `inputs_sha256` (RPM
  SHA-256 + builder tree hash + image digest), nothing is published. If the inputs changed for
  the same Enpass version, the release gets a `-r<run number>` suffix.

## 20. How to download and run Enpass.AppImage

```sh
tag=$(gh release list -R dbuffoni/RPM2AppImage --limit 1 --json tagName --jq '.[0].tagName')
gh release download "$tag" -R dbuffoni/RPM2AppImage -p 'Enpass-x86_64.AppImage*'
sha256sum -c Enpass-x86_64.AppImage.sha256
chmod +x Enpass-x86_64.AppImage
./Enpass-x86_64.AppImage                     # inside a Wayland session
./Enpass-x86_64.AppImage --rpm2appimage-check  # host libraries + Wayland session check
./Enpass-x86_64.AppImage --rpm2appimage-info   # embedded provenance (JSON)
```

Running the AppImage needs FUSE 3, which Fedora installs by default. Without FUSE use
`./Enpass-x86_64.AppImage --appimage-extract-and-run`.

Optional desktop integration (menu entry and `enpass://` URL handling), done by hand:

```sh
mkdir -p ~/Applications && mv Enpass-x86_64.AppImage ~/Applications/
./Enpass-x86_64.AppImage --appimage-extract enpass.desktop usr/share/icons
sed "s|^Exec=.*|Exec=$HOME/Applications/Enpass-x86_64.AppImage %U|" squashfs-root/enpass.desktop \
  > ~/.local/share/applications/enpass.desktop
cp -r squashfs-root/usr/share/icons/hicolor ~/.local/share/icons/ && update-desktop-database ~/.local/share/applications
```

### What is tested and what is not

Observed on the pull-request CI run
[46276894967](https://github.com/dbuffoni/RPM2AppImage/actions/runs/46276894967) (Enpass
`enpass-6.12.6.2258-1.x86_64`, Fedora 44 image
`sha256:35036f314b7d769954e74e628cadd54c54d7ae90ecf9cb0974aea1a2a92be1b1`): **106 passed, 0
failed, 0 skipped, 0 errors** (69 hermetic tests plus 37 tests against the real Enpass AppImage).
The AppImage was 59,050,488 bytes, Type 2, with the squashfs at offset 944,632.

Tested automatically, on every build:

- Repository metadata signature, the RPM signature and digests, and the key-continuity check.
  The negative cases use a locally signed fixture RPM: a tampered payload, a tampered header, an
  unsigned package, a wrong key, a wrong pinned fingerprint and a changed key.
- Extraction against the RPM header (type, mode, symlink target, digest of every file). No
  scriptlets are run.
- ELF dependency analysis. glibc, the loader, Mesa/GL, Wayland and X11 libraries are never
  bundled, and the derived host package list must equal the one declared in `app.yaml`.
- AppImage structure (ELF, `AI\x02` magic, squashfs), the checksum file and the manifest.
- Enpass under a headless **sway** session. Qt loaded the `wayland` platform plugin, the
  `xdg-shell` integration and Wayland-EGL. The main window (1276x773) was an `xdg_shell`
  surface, not Xwayland (Xwayland is disabled). A screenshot was taken with `grim`.
- Enpass under a headless **weston** session.
- Without a Wayland session, AppRun exits with code 78 and an explicit message. With
  `QT_QPA_PLATFORM=xcb` forced, Qt still does not fall back to X11.
- Running through the real FUSE mount, not only `--appimage-extract-and-run`.
- Closing the window. Enpass stays in the background (tray behavior) and stops cleanly on
  SIGTERM.
- Side effects in a temporary `HOME`. Enpass created `~/.config/sinew.in/Enpass.conf`,
  `~/.local/share/Enpass/` (configuration database, icons, a Sentry `Crashes/` directory) and
  `~/.cache/Enpass/qmlcache`. It created no autostart entry, and in a fresh profile with no browser installed it
  registered no native-messaging manifests. Any manifest it does register is recorded in
  `functional-report.json` and must point to a path that exists while Enpass runs.
- The AppImage's Qt reports only `wayland-egl` and `wayland` as available platform plugins:
  the `xcb` plugin is excluded from the payload.

Not tested automatically (manual checks are listed below):

- Unlocking or creating a vault, sync, and any real credentials. CI never uses real data.
- The browser extension and native messaging with a real Firefox or Chromium.
- The Secret Service or keyring integration. No keyring daemon runs in CI.
- The tray icon. CI has no StatusNotifier host, and Qt logs
  `org.kde.StatusNotifierWatcher was not provided`.
- GPU rendering. CI uses Mesa software rendering, so the `MESA`/`ZINK` warnings in the logs are
  expected there.
- GNOME and KDE sessions on real hardware.

Manual checks on your desktop:

```sh
./Enpass-x86_64.AppImage --rpm2appimage-check   # expect "host libraries OK" and "Wayland session OK"
QT_LOGGING_RULES='qt.qpa.*=true' ./Enpass-x86_64.AppImage 2>&1 | grep 'platform plugin'   # expect "wayland"
xlsclients 2>/dev/null | grep -i enpass || echo "not an X11 client"   # with Xwayland running
```

Then, in Enpass: open or create a test vault, install the Enpass browser extension and confirm
it connects, restart Enpass and confirm it connects again, and check the tray icon (on GNOME
this needs the AppIndicator extension).

**Moving the vault out of `~/Documents/Enpass`.** Enpass picks `~/Documents/Enpass` as its data
location on Linux. To move it, use Enpass itself: **Settings > Advanced > Data Location > Change
Location** (the strings `Data Location`, `Change Location` and `ChangedLocationPath` are present
in the 6.12.6.2258 binary in this AppImage). The choice is stored in
`~/.config/sinew.in/Enpass.conf`, which lives in your real home, so it survives AppImage updates
and the `~/.cache/rpm2appimage` copy. The launcher does not set or override the data location.

- Make a backup first: Settings > Backup > Backup Now, and with Enpass quit from the tray,
  `cp -a ~/Documents/Enpass ~/.config/sinew.in` to a safe place. A backup restore needs the
  master password **and** the keyfile, so make sure the keyfile is not stored only inside the
  folder you are moving.
- Pick a new, empty, local folder outside the current one, for example
  `~/.local/share/enpass-vault`. Do not pick `~/.local/share/Enpass`: Enpass keeps its own
  configuration database there. Network or removable locations are refused.
- After the move, check the item count, unlock with the keyfile, and run Sync Now for cloud
  sync (iCloud, etc.). Keep the old folder (renamed, not deleted) until you have restarted Enpass
  at least once from the new location.

## 21. Known limitations

- **Fedora 44, x86_64, Wayland only.** There is no X11 mode and no fallback, by design. Enpass
  itself officially lists Fedora releases up to 43. The AppImage uses Fedora 44's own libraries
  (glibc, Qt's host dependencies, Mesa), so other distributions are not supported.
- **Host libraries are not bundled.** The AppImage depends on the Fedora packages listed in the
  release notes. `--rpm2appimage-check` reports any that are missing and exits with code 79.
- **Browser integration paths.** Enpass writes native-messaging manifests for browsers while it
  runs, pointing to its own executable. Because Enpass runs from the stable copy in `~/.cache`,
  those paths stay valid between runs of the same build; after an update Enpass rewrites them on
  its next start.
- **Tray and closing.** Closing the window keeps Enpass running in the background. The tray
  icon needs a StatusNotifier host: KDE Plasma has one, GNOME needs the AppIndicator extension.
- **No GNOME Shell extension or autostart is installed.** Apart from the stable copy in
  `~/.cache/rpm2appimage`, the AppImage never writes outside what Enpass itself writes at
  runtime. Enable autostart from Enpass settings or add a `.desktop` file yourself.
- **Keyring and Secret Service** behavior is not covered by CI.
- **Stable copy in `~/.cache`.** To keep Enpass single-instance, each build runs from a copy in
  `~/.cache/rpm2appimage/enpass/` (about 140 MB). See
  [iCloud sign-in and duplicate instances](#icloud-sign-in-and-duplicate-instances).
- **Crash reporting.** Enpass ships a Sentry/Crashpad reporter and creates
  `~/.local/share/Enpass/Crashes`. It is left unchanged, because Enpass's logic is not modified.
- **Key trust is trust on first use.** Enpass publishes no signing-key fingerprint, so the key
  is fetched over HTTPS and then held constant by the continuity check (section 10). Pin a
  fingerprint as soon as you can verify one out of band.
- **No self-update.** New Enpass versions arrive through the weekly scanner, and you download
  them yourself.
- **Licensing.** The AppImage redistributes the unmodified Enpass binaries, and Enpass's EULA
  applies. The repository and its releases are public. Check that redistribution suits you.
- **Weekly granularity.** A new Enpass version is picked up within about 7 days, or immediately
  with a manual run of the scanner.

## 22. Security considerations

- **AppImage is not a security sandbox.** Enpass runs with your user's full privileges and can
  read your home directory, exactly like the RPM-installed version. Use Flatpak, bubblewrap or
  firejail if you want confinement. This project does not add any.
- Authenticity rests on the vendor's OpenPGP key. With `fingerprint_check: disabled`, trust in
  the key comes from HTTPS to `yum.enpass.io` the first time (trust on first use), and from
  continuity afterwards. Pin the fingerprint when you can establish it independently.
- The build never executes payload binaries or RPM scriptlets. The tests execute the verified
  binaries only in a disposable container, with an empty temporary profile and no credentials.
- No vault data, user configuration, credentials or browser profiles are put in the AppImage
  (the payload is copied as shipped; tests use temporary `HOME`/`XDG_*` directories).
- Packaging tools are pinned by SHA-256, actions by commit SHA, the base image is recorded by
  digest, and every release ships a manifest that lets you trace each input.
- `GITHUB_TOKEN` permissions are minimal (`contents: read`, `contents: write` for release only).
- Enpass updates itself only through the RPM repository. The AppImage does not self-update;
  new releases come from the weekly scanner.

## 23. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `rpm2appimage: no Wayland session found ... X11 is not supported` (exit 78) | Not in a Wayland session, or `WAYLAND_DISPLAY`/`XDG_RUNTIME_DIR` not set. By design there is no X11 mode. |
| `rpm2appimage: missing host libraries: ...` (exit 79) | Install the printed packages: `sudo dnf install ...`. |
| `fuse: failed to exec fusermount3` / `Cannot mount AppImage` | `sudo dnf install fuse3`, or run with `--appimage-extract-and-run`. |
| Build: `SECURITY FAILURE: vendor signing key changed since the last published release` | The vendor rotated its key or something is wrong. Verify the new key out of band, then run once with `RPM2APPIMAGE_ACCEPT_KEY_CHANGE=true`. |
| Build: `signing key fingerprint mismatch` | The pin in `ENPASS_SIGNING_KEY_FINGERPRINT` does not match the published key. Do not override it without investigating. |
| Build: `RPM signature verification FAILED` | Corrupted download, or package signed by another key. The build stops; investigate. |
| Build: `build environment is ubuntu 24.04, but the app targets fedora 44` | Run inside the Fedora 44 container (section 14). |
| Build: `unresolved ELF dependencies` | A new Enpass version needs a library Fedora does not provide. Add it to `bundle_extra` or the policy, then rebuild. |
| Test job: `Operation not permitted: 'sway'` | sway's file capabilities cannot be used in an unprivileged container; `ci/setup-fedora.sh` drops them inside the test container. |
| Scanner keeps rebuilding | The latest release lacks `build-manifest.json`, or its tag does not start with `enpass-v`. |
| Enpass: **"iCloud Session Expired"**, or the iCloud sign-in succeeds in the browser but Enpass never syncs | Fixed in builds with `runtime.stable_path` (see below). On an older build, quit Enpass, extract the AppImage to a fixed folder and run its `AppRun`. |
| A new Enpass tray icon appears on every start | Same cause: each launch started another Enpass instance. Fixed by `runtime.stable_path`; quit the extra copies with `pkill -f opt/enpass/Enpass`. |

### iCloud sign-in and duplicate instances

**Cause.** The AppImage runtime mounts the image at a new random path (`/tmp/.mount_XXXXXX`) on
every launch. Enpass is a Qt single-instance application, and its instance lock and socket
(`qtsingleapp-*`) are derived from its own executable path. Every launch therefore looked like a
different program: instead of handing over to the running Enpass, it started another one, adding
a tray icon each time. The iCloud sign-in returns from the browser through the
`cloudkit-7adb8cc6tf.in.sinew.walletx://` URL scheme, which runs the AppImage again. That second
Enpass received the token, and the Enpass that was waiting for it never did, so the sign-in
"succeeded" but sync never started.

**Fix.** With `runtime.stable_path: true` (set for Enpass), AppRun copies the application once per
build to `~/.cache/rpm2appimage/enpass/<build-hash>/` (about 140 MB) and runs it from there, so
every launch of the same build has the same path and a second launch hands over to the running
Enpass. The copy is made on the first start of a new build, copies of older builds are removed
when no process uses them, and if the copy cannot be made AppRun warns and runs from the mount as
before. Set `RPM2APPIMAGE_STABLE_PATH=0` to turn it off, or `RPM2APPIMAGE_CACHE_DIR` to put the
copies elsewhere. An AppImage extracted with `--appimage-extract` already runs from a fixed path
and is not copied. The tests check that two launches from different mount paths run the same
executable, and that a second launch of the real Enpass exits without starting a second instance.

Why this is a launcher option and how to spot the same problem in other applications:
[ADR 0001](docs/adr/0001-stable-launch-path.md).

Enpass keeps the iCloud token in the vault database, not in the keyring, and AppRun passes
`HOME`, `XDG_*` and `DBUS_SESSION_BUS_ADDRESS` through unchanged.

**After updating:** quit every running copy (`pkill -f opt/enpass/Enpass`), make sure the desktop
entry from section 20 is installed (`xdg-mime query default
x-scheme-handler/cloudkit-7adb8cc6tf.in.sinew.walletx` should print `enpass.desktop`), start
Enpass, and set up iCloud sync again. Tick "Keep me signed in" on Apple's page; without it Apple
issues a short-lived session, which also happens with the native Enpass.

## 24. Future development roadmap

- More adapters, plus a matrix over `apps/*/app.yaml` in the workflows.
- Shared-Qt applications: deploy only the Wayland platform, shell-integration and decoration
  plugins that are proven necessary, using the existing Qt detection.
- AppImage update information (zsync) and an OpenPGP signature on the AppImage itself.
- Optional helper that registers a stable native-messaging manifest and autostart entry pointing
  to the AppImage path.
- Multiple Fedora targets (e.g. 44 and 45) as separate release channels.
- Reproducibility checks: rebuild and compare against the published `inputs_sha256`.
