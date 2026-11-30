# 0001. Run applications from a stable path, not the random AppImage mount

- Status: Accepted
- Date: 2026-11-30
- Related: PR #2, release `enpass-v6.12.6.2258-fedora44-wayland-x86_64-r11`,
  `runtime.stable_path` in `rpm2appimage/templates/AppRun.sh`

## Context

A Type 2 AppImage is mounted by its runtime at a **new random path on every launch**
(`/tmp/.mount_XXXXXX`). Everything inside the image, including the real executable, therefore
has a different absolute path each time the AppImage starts. The AppImage file itself
(`$APPIMAGE`) is the only path that stays the same.

RPM payloads are built for a fixed install location (`/opt/<vendor>/...`, `/usr/bin/...`), and
desktop applications often use **their own executable path as part of their identity**. Inside
an AppImage that identity changes on every launch, and the application cannot tell.

### What happened with Enpass

Enpass is a Qt single-instance application. Its instance lock and local socket
(`qtsingleapp-*`) are derived from its executable path. From the random mount path:

1. Every launch looked like a different program. Instead of handing its arguments to the
   running Enpass and exiting, a second launch started a second Enpass. Each one added a tray
   icon, so icons piled up.
2. The iCloud sign-in completes in the browser and returns to Enpass through a custom URL scheme
   (`cloudkit-7adb8cc6tf.in.sinew.walletx://`). The desktop entry handles that scheme by running
   the AppImage again. That new process became a second Enpass and received the token; the
   Enpass that was waiting for it never did. Sign-in "succeeded" in the browser and sync never
   started ("iCloud Session Expired").

Nothing was wrong with the bundled libraries, `HOME`, `XDG_*`, the session bus or the keyring
(AppRun passes them through unchanged; Enpass stores the CloudKit token in the vault database).
The only difference from the native RPM install was the executable path. The first diagnosis
looked for a token-storage cause and found none; the symptom ("session expired") pointed away
from the real mechanism ("a second instance consumed the callback").

### Why this will happen again

Any application that does one of the following will misbehave in the same way, often only in a
flow that the build tests do not exercise (sign-in callbacks, "open with", second launch from a
menu):

- derives a single-instance lock, socket, D-Bus name or shared-memory key from its own path;
- registers its own path somewhere outside the image (URL scheme handler, native-messaging
  manifest, autostart entry, desktop file it writes itself, a "launch at login" setting, a
  systemd user unit, a file-manager integration);
- compares a stored path with its current path (update checks, "app was moved" warnings,
  per-install config keys, license or device binding).

## Decision

1. **The launcher can run the application from a stable path.** With `runtime.stable_path: true`
   in the adapter, `AppRun` copies the AppDir once per build to
   `${XDG_CACHE_HOME:-~/.cache}/rpm2appimage/<id>/<build-hash>/` and `exec`s the application from
   there. The build hash is taken from `AppRun` and `build-info.json`, so every launch of the same
   build uses the same path and a new build gets a new one.
   - The copy is atomic (temporary directory + `mv`, completed marker), so concurrent first
     launches are safe.
   - Copies of older builds are removed when no process runs an executable from them.
   - If the copy cannot be made, AppRun warns and runs from the mount (degraded, not broken).
   - `RPM2APPIMAGE_STABLE_PATH=0` turns it off; `RPM2APPIMAGE_CACHE_DIR` moves the copies.
   - An AppImage already extracted with `--appimage-extract` has a fixed path and is not copied.
2. **Path identity is part of every adapter review.** A new adapter is not done until it has
   gone through the checklist below, and every adapter states `runtime.stable_path` explicitly
   (`true` or `false`) so the question is answered, not defaulted. A hermetic test enforces the
   explicit key.
3. **Paths written outside the image point to `$APPIMAGE` or the stable copy, never to the
   mount.** The desktop entry's `Exec` is the bare launcher name, which desktop integration tools
   (Gear Lever, appimaged, AppImageLauncher) rewrite to the AppImage file path. Anything the
   application writes itself must be checked (checklist below).

## Consequences

- Second launches and URL-scheme callbacks reach the running instance; one tray icon; the
  iCloud sign-in works. A Wayland test launches the real Enpass twice and checks the second
  launch exits without starting another instance; hermetic tests check the path logic.
- **Disk:** one extra copy of the application per installed build (about 140 MB for Enpass),
  plus a one-off copy delay on the first start of each new build.
- **Integrity:** the running code is a copy under the user's cache, not the read-only squashfs.
  It is user-writable, like any per-user install; a process running as the user could modify it.
  This is the same trust level as an extracted AppImage and is accepted for single-user desktops.
- The option is per adapter and off by default. Applications that do not care about their path
  keep the plain AppImage behaviour.
- The checklist adds work to every new adapter, on purpose: these bugs show up only on real
  desktops, in flows CI rarely exercises, and cost far more to diagnose after a release.

## Alternatives considered

- **Do nothing / tell users to extract the AppImage.** Works, but loses one-file updates and
  integration tools; every affected user would rediscover the bug.
- **Patch or wrap the single-instance check** (`LD_PRELOAD`, override the lock name, environment
  variables). Application-specific, fragile across vendor updates, and impossible for a
  statically linked proprietary binary like Enpass.
- **Mount at a fixed path** (custom runtime or `--appimage-mount` to a fixed directory). Needs a
  non-standard runtime or a privileged/shared mount point, and breaks when two versions run.
- **Symlink a fixed path to the mount.** Many applications resolve `/proc/self/exe`, which
  follows the symlink back to the random mount.
- **A small helper daemon that forwards callbacks.** Application-specific and more moving parts
  than a cached copy.

## Checklist for new application adapters

Go through this for every new adapter (and when a vendor update changes behaviour). Record the
answers in the adapter's comments, as `apps/enpass/app.yaml` does. Test each "yes" on a real
desktop session, not only in CI.

**Single instance and identity**

- [ ] Does a second launch hand over to the running instance? Test: start the app, start the
      AppImage again (from the menu and from a terminal); count processes and tray icons.
- [ ] How is the instance detected: lock file or local socket keyed on the executable path
      (QtSingleApplication, `QLocalServer`, Electron `requestSingleInstanceLock`, GApplication),
      D-Bus well-known name, PID file, shared memory? Anything derived from the path needs
      `runtime.stable_path: true`.
- [ ] Does the app compare its current path with a stored one (update checks, "moved" warnings,
      per-install settings, license/device binding)?

**Things that start the app again**

- [ ] URL scheme / protocol handlers (`MimeType=x-scheme-handler/...` in the desktop file):
      list them, and confirm the callback reaches the running instance. This covers OAuth and
      cloud sign-ins (iCloud, Google, Dropbox, OneDrive, SSO), magic links and "open in app".
- [ ] File associations and "open with": does opening a file use the running instance?
- [ ] Browser native-messaging manifests (`~/.mozilla/native-messaging-hosts`,
      `~/.config/*/NativeMessagingHosts`): which path do they contain? It must not be the mount.
- [ ] Autostart entries (`~/.config/autostart/*.desktop`), "launch at login" settings, systemd
      user units: which `Exec` path does the app write?
- [ ] Desktop file `Exec`: the generated entry uses the launcher name; check that the app does
      not write its own desktop file with a `/tmp/.mount_*` path.

**Desktop integration**

- [ ] Tray / StatusNotifier icons: exactly one per running instance, and none left after quit.
- [ ] D-Bus services the app owns or activates (`.service` files with absolute paths).
- [ ] Keyring / Secret Service: does it store secrets there, and are they found again after a
      restart and after an AppImage update? (Some apps key secrets on the executable path.)

**Data and configuration**

- [ ] Config, data and cache directories: where are they (`~/.config`, `~/.local/share`,
      `~/Documents`, vendor-specific)? Do they contain absolute paths to the executable or to
      bundled resources (plugins, helpers, translations)?
- [ ] Helper executables the app starts by absolute path (crash reporters, updaters, browser
      helpers): do they resolve relative to the running executable?
- [ ] Built-in updater: disabled or harmless? It must not try to replace files in the read-only
      mount or the cache copy.

**Decision**

- [ ] `runtime.stable_path` set explicitly to `true` or `false`, with a comment saying why.
- [ ] Any flow above that cannot be tested in CI is listed in the README "What is tested and what
      is not" section.
