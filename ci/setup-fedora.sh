#!/bin/bash
# Install the packages a role needs inside a clean Fedora container and record their versions.
#   build : everything the builder needs (no Enpass runtime dependencies)
#   test  : the Enpass host runtime (from apps/enpass/app.yaml) + headless Wayland test tools
#   unit  : hermetic unit/fixture test tooling
set -euo pipefail
role="${1:?usage: setup-fedora.sh build|test|unit}"
here="$(cd "$(dirname "$0")/.." && pwd)"

common=(python3 python3-pyyaml rpm gnupg2 cpio file findutils)
case "$role" in
  build) pkgs=("${common[@]}" squashfs-tools desktop-file-utils git-core) ;;
  unit)  pkgs=("${common[@]}" python3-pytest squashfs-tools desktop-file-utils gcc zlib-ng-compat-devel rpm-build rpm-sign
               sway weston grim dbus-daemon dbus-tools) ;;
  test)
    # Host runtime = exactly the Fedora packages the build derived (ELF NEEDED + RPM Requires).
    dnf5 -y -q --setopt=install_weak_deps=False install python3
    host=$(python3 -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["dependencies"]["host_packages"]))' \
           "${R2A_MANIFEST:-/out/dist/build-manifest.json}")
    [ -n "$host" ] || { echo "cannot read host_packages from the build manifest" >&2; exit 1; }
    echo "host runtime packages: $host"
    # shellcheck disable=SC2206
    pkgs=("${common[@]}" python3-pytest squashfs-tools desktop-file-utils dnf5 $host
          sway weston grim dbus-daemon dbus-tools mesa-dri-drivers mesa-libEGL
          fuse3 fuse-libs google-noto-sans-fonts dejavu-sans-fonts procps-ng) ;;
  *) echo "unknown role $role" >&2; exit 2 ;;
esac
dnf5 -y -q --setopt=install_weak_deps=False install "${pkgs[@]}"
if [ "$role" != build ] && [ -x /usr/bin/sway ]; then
  # Fedora ships sway with file capabilities (cap_sys_nice); an unprivileged container cannot
  # exec such a file. Drop them inside this throw-away test container only.
  dnf5 -y -q install libcap >/dev/null && setcap -r /usr/bin/sway 2>/dev/null || true
fi
rpm -q --qf '%{NAME}-%{EVR}.%{ARCH}\n' "${pkgs[@]}" 2>/dev/null | sort -u > "/tmp/rpm2appimage-$role-packages.txt" || true
echo "installed $(wc -l < "/tmp/rpm2appimage-$role-packages.txt") packages for role '$role'"
