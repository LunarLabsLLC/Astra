# Linux desktop spike: Tauri 2

- Date: 2026-11-28
- Machine: EndeavourOS, KDE Plasma 6.8.3 on Wayland (KWin 6.8.3), two 1920x1080 outputs
- Gate from ADR 0001: switch to Qt via cxx-qt only if Tauri fails on Linux accessibility or the Wayland clipboard
- Exact versions: [`evidence/versions.txt`](evidence/versions.txt). Tauri 2.12.7, wry 0.57.4, tao 0.37.3, tray-icon 0.25.1, WebKitGTK 2.54.2, GTK 3.24.52, xdg-desktop-portal 1.22.1, xdg-desktop-portal-kde 6.8.3

## Verdict

**Tauri 2 holds for Linux.** Both gate items pass: the Wayland clipboard (item 4) and AT-SPI accessibility (item 7). Do not switch to the Qt fallback.

Every limit found is either in a Tauri plugin that Astra replaces with a few dozen lines in the Rust shell, or in the desktop itself (portals, SNI, compositor placement). Qt would hit the same desktop limits. The conditions under "Required engineering changes" are part of this verdict.

## Results

| # | Item | Result | Gate |
| --- | --- | --- | --- |
| 1 | Native Wayland window; X11 run | Pass | |
| 2 | Tray via StatusNotifierItem on KDE | Pass, with limits. GNOME documented from sources | |
| 3 | Global shortcut via the GlobalShortcuts portal | Partly measured: portal path passes; physical key press not measured. X11 fallback passes | |
| 4 | Clipboard hint and clearing on Wayland; Klipper | Pass | Yes |
| 5 | Secret Service (native) and Secret portal (Flatpak) | Pass on gnome-keyring. ksecretd not measured | |
| 6 | Quick-search placement; single-instance activation | Pass on KWin. GNOME not measured | |
| 7 | AT-SPI tree of the webview | Pass. Orca speech not verified (Orca not installed) | Yes |
| 8 | Packaging | deb, rpm, AppImage built; Flatpak runtime run passes; flatpak-builder missing | |

"Not measured" means this unattended session could not supply the input (a click, a key press or a desktop that isn't installed here). Each case lists the manual step that closes it.

## How it was run

- Spike app: `src/main.rs` (window, tray, quick search, single instance), `src/clipboard.rs` (GTK clipboard with the KDE hint and timed clear), `src/portal.rs` (GlobalShortcuts portal, secrets), `src/bin/xtest_key.rs` (XTEST key injection for X11). Behaviour is driven by `SPIKE_*` environment variables so every run is scripted.
- Off-screen Wayland: `kwin_wayland --virtual` with its own `dbus-run-session`, socket `astra-spike-wl`, and no Xwayland. X11: `Xvfb :87`.
- Real desktop, kept brief: the Klipper test, one placement check, the tray (D-Bus only, no screenshot of the real panel) and the first portal shortcut call.
- Window state comes from a KWin script (`scripts/kwin-windows.js`), not from what the app reports about itself.
- The shell this ran in exported `NO_AT_BRIDGE=1`, which turns accessibility off in GTK. The accessibility run unsets it. A packaged Astra must not set it.

## 1. Native Wayland window and X11 run: pass

Evidence: [`01-wayland-native.txt`](evidence/01-wayland-native.txt), [`01-wayland-nested.png`](evidence/01-wayland-nested.png), [`01-x11-xvfb.txt`](evidence/01-x11-xvfb.txt), [`01-x11-xvfb.png`](evidence/01-x11-xvfb.png)

- Wayland: run with `DISPLAY` unset in a compositor without Xwayland, so a silent X11 fallback was impossible. GDK reports `GdkWaylandDisplay`. The protocol log shows `xdg_wm_base.get_xdg_surface`, `xdg_toplevel.set_title("Astra spike")` and `set_app_id("astra-linux-spike")`. The webview renders (screenshot).
- X11: `GDK_BACKEND=x11` on Xvfb reports `GdkX11Display` and renders.
- The Wayland `app_id` is the binary name, not `gg.scala.astra`. See the required changes below.

## 2. Tray: pass on KDE, with limits

Evidence: [`02-tray-sni.txt`](evidence/02-tray-sni.txt)

Measured through D-Bus (`scripts/sni_probe.py`):

- `org.kde.StatusNotifierWatcher` lists one item owned by the app's PID, at `/org/ayatana/NotificationItem/...` (backend: libayatana-appindicator 0.6.1).
- Properties: `Category=ApplicationStatus`, `Status=Active`. The icon is a PNG that tray-icon writes to `$XDG_RUNTIME_DIR/tray-icon/`, passed as `IconName`; there is no pixmap.
- The dbusmenu layout holds the unlocked menu (Open Astra, Quick search, Lock, Settings, Quit). A `clicked` event on Lock reached the app, which swapped the menu at runtime to the locked menu (Unlock Astra, Quit). The tray rules in the design can be built as drawn.
- **Left click carries no event:** calling `Activate` on the item returns `UnknownMethod` and the app logs no tray-icon event. What the panel shows on a real left click was not observed. tray-icon documents tooltips as unsupported on this backend. Design must not rely on a left-click action or a tooltip.
- libayatana-appindicator prints a deprecation warning at start. tray-icon also has a pure D-Bus `ksni` backend, but Tauri 2.12 does not expose it.
- Qt would show the same item through SNI. The left-click limit belongs to the appindicator backend, not to SNI.

GNOME, from sources (accessed 2026-11-28; not run, because GNOME is not installed here):

- The AppIndicator extension "Adds AppIndicator, KStatusNotifierItem and legacy Tray icons support to the Shell"; its latest version lists GNOME Shell 45 to 51. https://extensions.gnome.org/extension/615/appindicator-support/
- Fedora bug 1709401, "Fedora Workstation needs tray icon/appindicator support", is CLOSED EOL (2025-05-16) with no fix recorded, so there is no evidence that Fedora ships the extension by default. https://bugzilla.redhat.com/show_bug.cgi?id=1709401
- Consequence (unchanged from restrictions.md): on stock GNOME there is no tray. Astra must be fully usable through the launcher and the shortcut. The design for "a desktop with no tray" can proceed.

## 3. Global shortcut: portal path passes, key press not measured

Evidence: [`03-global-shortcuts.txt`](evidence/03-global-shortcuts.txt)

KDE Wayland, through the portal (`ashpd` 0.14):

1. A native app with no installed `.desktop` file is refused: `org.freedesktop.host.portal.Registry.Register` fails with "App info not found for 'gg.scala.astra.spike'", then `CreateSession` fails with `NotAllowed: An app id is required`. A systemd scope named `app-gg.scala.astra.spike-*.scope` did not help. **A native Astra needs an installed `gg.scala.astra.desktop` whose name matches the app ID it registers.**
2. With a temporary `.desktop` file in place: registration succeeds, portal `version` is 2 and the session is created. `BindShortcuts` got no response within 45 s. `/usr/lib/xdg-desktop-portal-kde` contains a "Global Shortcuts Requested" dialog (`GlobalShortcutsDialog.qml`), which most likely waited for a click, but the dialog itself was not observed: the real desktop was not screenshotted. Either way, the design's rule holds: the person assigns the shortcut through the platform.
3. In the nested KWin (own kglobalaccel, own portal, private bus), `BindShortcuts` returned at once with `trigger=""` (bound, no key assigned). Invoking the shortcut through kglobalaccel (`Component.invokeShortcut quick-search`) delivered `Activated` to the app, which opened quick search. **This proves portal-to-app delivery, not the key grab.** Both kglobalaccel instances share `~/.config/kglobalshortcutsrc`. The first real call had already written the component there, which is probably why no dialog appeared in the nested run. That explanation is unverified.

X11 fallback: `tauri-plugin-global-shortcut` (global-hotkey 0.8, X11 `XGrabKey` only) registered Ctrl+Alt+A on Xvfb. An XTEST key press fired both pressed and released events and opened quick search.

**Trap:** on Wayland with no X server, the same plugin returns `Ok(())` and never fires. With Xwayland present, it grabs on Xwayland only (global-hotkey has only an `x11` backend on Linux). Astra must pick by session: the portal on Wayland, the plugin on X11.

Manual step to close the gap: install `gg.scala.astra.spike.desktop`, run with `SPIKE_SHORTCUT=portal`, accept the KDE dialog, press the assigned key, and expect `portal-activated` in the log.

## 4. Clipboard on Wayland: pass (gate)

Evidence: [`04-clipboard.txt`](evidence/04-clipboard.txt)

The write goes through GTK directly (`gtk::Clipboard::set_with_data`). It offers `text/plain;charset=utf-8`, `UTF8_STRING`, `text/plain` and `x-kde-passwordManagerHint` = `secret`. Tauri's clipboard plugin was not evaluated: the GTK path gives control over every offered type and over ownership, which the hint and the safe clear need.

Nested KWin, read with `wl-paste` over `ext_data_control_v1`:

- The offer lists all four types, and the hint reads `secret`.
- Clear while unfocused: another app (kdialog) held focus before and after the deadline, as the KWin script confirms (`"Astra spike" active:false`). At 8 s Astra still owned the selection, called `clear()`, and `wl-paste` then reported "Nothing is copied".
- Another app copies first: when a second client wrote `OTHERAPPTEXT` after Astra's copy, GTK released Astra's source (`clipboard-ownership-lost`). At the deadline Astra logged `clipboard-clear-skipped` and the other app's text survived.

Real Plasma session with Klipper (marker strings, history checked with `grep -c` only):

| Step | Hinted copy | Unhinted control |
| --- | --- | --- |
| In Klipper history after copy | 0 | 1 |
| On clipboard before deadline | 1 | 1 |
| On clipboard after deadline | 0 | 0 (cleared by Astra) |

Klipper honours the hint and keeps the hinted copy out of history. The control proves Klipper was recording. During the real-desktop clear, Astra's own quick-search window had focus. The clear with another app focused is proven by the nested run above, not by this one.

Not measured: Mutter and wlroots compositors, and the X11 clipboard. The "will try to clear" wording in the design stays correct for those.

## 5. Secrets: pass on gnome-keyring; ksecretd not measured

Evidence: [`05-secrets.txt`](evidence/05-secrets.txt), [`05-ksecretd-first-run.png`](evidence/05-ksecretd-first-run.png)

The key is generated at run time with `getrandom`. Only its length and equality are logged.

- **Native, D-Bus Secret Service** (`oo7` 0.7, private bus, gnome-keyring 51.1 with private `XDG_*` dirs): backend `dbus-secret-service`; stored 32 bytes, read 32 bytes, equal; item deleted afterwards. The real keyrings in `~/.local/share/keyrings` were untouched (mtimes unchanged).
- **Flatpak, Secret portal**: the spike ran inside `flatpak build` on `org.gnome.Platform//51` (sandboxed=true, app ID `gg.scala.astra.Spike`) against a private bus with the gnome-keyring portal backend. On a warm portal, `RetrieveSecret` returned a 64-byte per-app master secret. `oo7` then picked the file keyring backed by that secret and round-tripped the 32-byte key (equal), then deleted it. The first, cold call raced portal activation; on a real desktop the portal is already running.
- **ksecretd** (KDE's Secret Service, kwallet 6.32): on a fresh private profile (`scripts/secret-ksecretd-private.sh`), the first access opens the KDE Wallet creation wizard (screenshot). The round trip waits on that wizard and was not measured. On this machine `org.freedesktop.secrets` is owned by gnome-keyring, not ksecretd. Manual step: complete the wizard in a `scripts/secret-ksecretd-private.sh` run, or run `astra-linux-spike secret native` on a Plasma account where ksecretd owns `org.freedesktop.secrets`.

Same under Qt: yes. Both paths are D-Bus or portal calls from Rust.

## 6. Quick-search placement and single instance: pass on KWin

Evidence: [`06-quick-search-single-instance.txt`](evidence/06-quick-search-single-instance.txt)

- **Placement (real desktop):** KWin placed the 560x360 quick search at (2600, 335) on DP-2 (1920,0 1920x1080). Its horizontal centre, 2880, is the output's centre. Its vertical centre is 515 against the output's 540; the cause of the 25 px offset was not determined. Tauri asked for nothing it could enforce, so this is KWin's own placement.
- On the `--virtual` nested KWin, quick search landed with its top left near the screen's centre, at (640, 384). Qt's kdialog landed off centre in one nested run (613, 367) and centred in others (543, 351). The cause was not determined.
- Tauri on Wayland: `center()` and `set_position()` return `Ok` and do nothing. `outer_position()` always reports (0, 0). `is_always_on_top()` reports `false`. KWin marked the quick-search window `keepAbove` whether or not `always_on_top` was requested. `skip_taskbar(true)` had no effect (`skipTaskbar:false`). Design already treats quick search as a self-contained, centred window; nothing changes.
- **Focus:** with kdialog active, a timer-opened quick-search window opened active. In a separate run, kdialog was active when the second instance launched, and the main window became active afterwards (`"Astra spike" active:true`, kdialog `active:false`). Both ran under KWin with this machine's kwinrc, where focus-stealing prevention is unset, so the default applies.
- **Single instance:** `tauri-plugin-single-instance` 2.5 uses a D-Bus name (`<identifier>.SingleInstance`). The second process passes argv and exits with 0. It forwards no `XDG_ACTIVATION_TOKEN`, so compositors stricter than KWin may refuse the raise. GNOME is not measured.

## 7. Accessibility: pass (gate)

Evidence: [`07-atspi-tree.txt`](evidence/07-atspi-tree.txt)

A private AT-SPI bus and registry on the nested session, with `IsEnabled=true`, read with python Atspi (`scripts/atspi_tree.py`):

- The app registers as `astra-linux-spike`, with frame "Astra spike", then `document web` "Astra spike".
- DOM controls come through with role, name and actions: `heading` "Codes", `entry` "Search accounts" (named by its `<label>`), `list item` "Example Mail" with `select`, `button` "Copy code" with `press`, `button` "Quick search", and the `status bar` from `role="status"`. The entry and the buttons are focusable; the heading and list items are not, as expected.
- Calling the `press` action on "Copy code" through AT-SPI ran the real copy path (`copy-request` then `clipboard-set` in the app log).
- Finding for design: the `<ul aria-label="Accounts">` is exposed as `panel`, not `list`, while its children are `list item`. A variant build without `list-style: none` was still `panel`. A variant with `role="list"` was exposed as `list` "Accounts". The cause was not determined. The design system puts `role="list"` on its lists.
- Not verified: speech output with Orca (not installed here). Run Orca on a release build before calling Linux accessibility done, as restrictions.md requires per release.

## 8. Packaging

Evidence: [`08-packaging.txt`](evidence/08-packaging.txt), [`08-flatpak-gui.png`](evidence/08-flatpak-gui.png)

`npx @tauri-apps/cli@2 build --bundles deb,rpm,appimage` (tauri-cli 2.13.0) took 2 min 7 s:

| Format | Result | Notes |
| --- | --- | --- |
| deb | Built, 5.76 MiB | `Depends: libayatana-appindicator3-1, libwebkit2gtk-4.1-0, libgtk-3-0`. Desktop file is `Astra Linux Spike.desktop`; must be renamed to the app ID |
| rpm | Built, 5.76 MiB | Built by the CLI itself, no `rpmbuild` needed |
| AppImage | Built, 105.78 MiB | Downloads linuxdeploy and its AppImage plugin from GitHub at build time (pin them in CI). It bundles WebKitGTK; ran natively on Wayland in the nested KWin |
| Flatpak | Runtime run passes; manifest build not done | `flatpak-builder` is not installed here. The release binary needs GLIBC 2.39 at most, and the GNOME 51 runtime has 2.44. In `flatpak build` with `--socket=wayland --device=dri --share=ipc`, the GUI rendered on Wayland, offered the clipboard hint and cleared it. Tauri's guide builds the Flatpak with flatpak-builder from the .deb on `org.gnome.Platform` 51 and lists `--talk-name=org.kde.StatusNotifierWatcher` and `--filesystem=xdg-run/tray-icon:create` for the tray (https://v2.tauri.app/distribute/flatpak/, accessed 2026-11-28) |
| AUR | Not built | Tauri's guide gives PKGBUILD templates from the .deb or from source (https://v2.tauri.app/distribute/aur/). makepkg is present; a PKGBUILD belongs in the release work |

Every bundle also shipped the `xtest_key` helper binary. Release builds must list their binaries explicitly.

## Required engineering changes (conditions of the verdict)

1. **Clipboard:** write through GTK `set_with_data` with the hint MIME type, and clear only while Astra still owns the selection (ownership tracked through GTK's clear callback). Do not use the Tauri clipboard plugin.
2. **Shortcuts:** use the GlobalShortcuts portal through `ashpd` on Wayland and `tauri-plugin-global-shortcut` only on X11, chosen at run time. Never trust the plugin's `Ok` on Wayland.
3. **App identity:** ship `gg.scala.astra.desktop` in every package. Set the Wayland `app_id` (GTK program name) to `gg.scala.astra` so the portal identity, the desktop file and the window match. Tauri's defaults produce `Astra Linux Spike.desktop` and `app_id=astra-linux-spike`.
4. **Tray:** no left-click action and no tooltip on Linux. In Flatpak, grant `xdg-run/tray-icon` or point tray-icon's temp dir into the app's cache.
5. **Web UI accessibility:** `role="list"` on every list. Never ship `NO_AT_BRIDGE`.

## Side effects on this machine

- The real clipboard was overwritten for about 12 s during the Klipper test. Klipper history keeps one control entry, `SPIKEPLAIN` followed by 8 hex characters; there is no D-Bus call to delete a single entry.
- `~/.local/share/applications/gg.scala.astra.spike.desktop` was created for the portal test and then removed.
- The KDE portal created a kglobalaccel component `gg_scala_astra_spike` and a `[gg.scala.astra.spike]` group in `~/.config/kglobalshortcutsrc`. The component was removed with `Component.cleanUp` in both kglobalaccel instances. After the nested KWin exited, the file holds no `gg.scala.astra` entry.
- The nested KWin shares the real KWin's config. It added a `Virtual-0` output and a matching setup to `~/.config/kwinoutputconfig.json`. Those two entries were removed (backup kept outside the repo), and the file was checked as valid JSON. It also rewrote `~/.config/breezerc` with no visible change. Spectacle, run inside the nested session, set `lastImageSaveLocation` in `~/.config/spectaclerc` to a temporary path; that key was deleted. Its earlier value is not known.
- Downloads: crates into `~/.cargo/registry`, tauri-cli 2.13.0 into the npx cache, and the tauri gstreamer plugin, linuxdeploy and linuxdeploy-plugin-appimage into `~/.cache/tauri`.
- Every nested-session process was killed by PID. The desktop's own at-spi bus launcher, registry and ksecretd were left alone.
- No system packages were installed and no system configuration was changed. Builds ran in a temporary directory because the root filesystem had 0 bytes free when the spike started.

## Reproduce

Run from `spikes/linux-desktop`. `$T` is a short temporary directory and `$BIN` is `target/debug/astra-linux-spike`.

```sh
cargo build
scripts/nested-session.sh "$T/nested" &
export NESTED="$(cat "$T/nested/bus")"
```

| Item | Command |
| --- | --- |
| 1 Wayland | `env -u DISPLAY WAYLAND_DISPLAY=astra-spike-wl DBUS_SESSION_BUS_ADDRESS=$NESTED WAYLAND_DEBUG=1 SPIKE_NO_TRAY=1 SPIKE_EXIT_AT_MS=9000 $BIN` |
| 1 X11 | `Xvfb :87 -screen 0 1280x800x24 -nolisten tcp &`, then `env -u WAYLAND_DISPLAY DISPLAY=:87 GDK_BACKEND=x11 SPIKE_NO_TRAY=1 SPIKE_SHORTCUT=plugin SPIKE_EXIT_AT_MS=12000 $BIN &`, then `DISPLAY=:87 target/debug/xtest_key` |
| 2 Tray | `env -u DISPLAY WAYLAND_DISPLAY=astra-spike-wl SPIKE_EXIT_AT_MS=14000 $BIN &` on the real session bus, then `python3 -I scripts/sni_probe.py $!` |
| 3 Portal, real | install a `gg.scala.astra.spike.desktop`, then `env -u DISPLAY WAYLAND_DISPLAY=astra-spike-wl SPIKE_NO_TRAY=1 SPIKE_SHORTCUT=portal $BIN` on the real session bus |
| 3 Portal, nested | the same with `DBUS_SESSION_BUS_ADDRESS=$NESTED`, then `qdbus6 org.kde.kglobalaccel /component/gg_scala_astra_spike org.kde.kglobalaccel.Component.invokeShortcut quick-search` on `$NESTED` |
| 4 Clipboard, nested | `DBUS_SESSION_BUS_ADDRESS=$NESTED WAYLAND_DISPLAY=astra-spike-wl scripts/clipboard-nested.sh $BIN alone out.txt` (and `other-copies`) |
| 4 Klipper, real | `scripts/klipper-real.sh $BIN` |
| 5 Native | `dbus-run-session -- scripts/secret-native-private.sh $BIN $T/kr` |
| 5 Portal | `flatpak build-init $T/fp gg.scala.astra.Spike org.gnome.Platform org.gnome.Platform 51`, copy `$BIN` to `$T/fp/files/bin/`, then `dbus-run-session -- scripts/secret-portal-flatpak.sh $T/fp $T/krp` |
| 6 | `DBUS_SESSION_BUS_ADDRESS=$NESTED WAYLAND_DISPLAY=astra-spike-wl scripts/activation-nested.sh $BIN` (add `SPIKE_QUICK_AT_MS=6000` for the quick-search variant) |
| 7 | `DBUS_SESSION_BUS_ADDRESS=$NESTED scripts/a11y-nested.sh &`, then `env -u NO_AT_BRIDGE -u DISPLAY WAYLAND_DISPLAY=astra-spike-wl DBUS_SESSION_BUS_ADDRESS=$NESTED SPIKE_NO_TRAY=1 $BIN &`, then `DBUS_SESSION_BUS_ADDRESS=$NESTED python3 -I scripts/atspi_tree.py astra "Copy code"` |
| 8 Bundles | `npx --yes @tauri-apps/cli@2 build --bundles deb,rpm,appimage` |
| 8 Flatpak GUI | `env -u DISPLAY WAYLAND_DISPLAY=astra-spike-wl DBUS_SESSION_BUS_ADDRESS=$NESTED flatpak build --die-with-parent --socket=wayland --device=dri --share=ipc --socket=session-bus --env=SPIKE_NO_TRAY=1 --env=SPIKE_COPY=h:SPIKEFLATPAK --env=SPIKE_CLEAR_SECS=4 $T/fp /app/bin/astra-linux-spike` |

Window state while a test runs: `DBUS_SESSION_BUS_ADDRESS=$NESTED scripts/kwin-windows.sh <label>`. It loads `scripts/kwin-windows.js` into KWin and reads its output from the user journal.

The private keyring directory path must stay under 108 bytes, the Unix socket limit. The nested KWin writes to the real `~/.config/kwinoutputconfig.json`; see "Side effects".
