# vpnd — Portable Default-Deny Per-App & Service VPN Controller (Arch / CachyOS)

Fail-closed, default-deny per-app and background-service WireGuard routing using `nftables` (`table inet app_gate`), cgroup v2 (`NFTSet=`), eBPF outbound discovery (`lib/vpnd_ebpf.py`), and per-launch versioned network namespaces — paired with a native Rust/Slint desktop controller (`vpnd-manager`), per-app route picker (`vpnd-picker`), quick panel (`--panel`), and lightweight `ksni` system tray (`vpnd-tray`).

## Requirements
- Arch Linux, CachyOS, or compatible Arch-based distro with `pacman`
- `systemd >= 255` with unified cgroup v2 (non-systemd distros like Artix are not supported)
- Desktop user in the `wheel` group (Wayland or X11)
- No conflicting firewall manager (`ufw` / `firewalld` must be both stopped and disabled at boot)

## Install on a Fresh OS

### Option A — Arch Linux / CachyOS Native Package (`vpnd-portable-bin` via AUR / `pacman`)
Installs prebuilt stripped binaries into `/usr/bin`, Python backend into `/usr/lib/vpnd`, systemd unit into `/usr/lib/systemd/system/vpnd.service`, and Polkit rules into `/usr/share/polkit-1/rules.d/` **without** activating the firewall or modifying NetworkManager/desktop launchers during install:
```bash
paru -S vpnd-portable-bin
# Or build/install locally from a git clone:
cd packaging/arch && makepkg -p PKGBUILD-local -si
```
Then activate when ready (see **Safe Two-Step Activation** below):
```bash
sudo vpn-setup activate
```

### Option B — GitHub Release Archive (`/usr/local` via `install.sh`)
Download `vpnd-portable-*-linux-x86_64.tar.gz`, verify `SHA256SUMS.txt`, then run the safe installer:
```bash
tar -xzf vpnd-portable-*.tar.gz
cd vpnd-portable-*
sudo bash install.sh
```

### Option C — From `git clone` (Build Rust GUI & Tray Locally into `/usr/local`)
Pass `--build-manager` to compile and strip `vpnd-manager` + `vpnd-tray` automatically (installs `rust` + `pkgconf` if needed):
```bash
git clone https://github.com/thaware12/vpnd-portable.git
cd vpnd-portable
sudo bash install.sh --build-manager
```
*(Or omit `--build-manager` if `cargo` is already installed, or pass `--skip-manager --skip-tray` for a CLI-only install. Do not mix `/usr` (`pacman`) and `/usr/local` (`install.sh`) installs on the same host.)*

## Safe Two-Step Activation
1. **Install package / binaries & dependencies** (safe by default — leaves `/etc/nftables.conf`, drop-ins, global tray units, NetworkManager, and services untouched):
   - AUR / `pacman`: `paru -S vpnd-portable-bin`
   - Source / release tarball: `sudo bash install.sh --build-manager` (or without `--build-manager` from a release archive)
2. **Add at least one WireGuard profile** (1–12 chars `[a-zA-Z0-9_-]`, numeric IP `Endpoint = <ip>:<port>`). You can import securely through **vpnd Manager → VPN Profiles** (validates via `vpn-admin` + `pkexec`, writes `0600 root:root`) or manually:
   ```bash
   sudo install -Dm600 your-profile.conf /etc/vpnd/profiles/your-profile.conf
   ```
3. **Activate default-deny firewall, tray service, NetworkManager connectivity override, `wheel`-user desktop wrappers, and `vpnd`**:
   ```bash
   sudo vpn-setup activate
   # Or via install.sh for /usr/local installs:
   sudo bash install.sh --activate
   # Keep NetworkManager connectivity checks untouched:
   sudo vpn-setup activate --keep-nm-connectivity
   # Activate before importing profiles:
   sudo vpn-setup activate --allow-no-profiles
   ```
   *(To deactivate host firewall/service/desktop integration without removing package files: `sudo vpn-setup deactivate` or `sudo vpn-setup deactivate --stop-apps`.)*

## Desktop GUI, Route Picker, Quick Panel & System Tray
- **`vpnd-manager`** (desktop app + `winit-skia`):
  - **Overview:** Master ON/OFF, Global routing switcher, active WireGuard tunnel stats, running app units.
  - **Applications:** Resync desktop/Flatpak/AppImage/terminal wrappers and assign per-app default routes.
  - **Services:** Dynamically discovers systemd services attempting outbound connections (allowed or blocked via cgroup/eBPF), separates `System Critical · Uses network outside vpnd`, and sets per-service policies (`Block`, `Direct Internet`, `Follow Global`, or `<profile>`).
  - **VPN Profiles:** Safe `.conf` preview & `pkexec` import (`PrivateKey` never exposed to GUI memory/logs) and profile removal.
  - **External / Separated:** Read-only inspection of external host VPNs/mesh tools, host default routes/bridges, and Docker/Podman containers (`Separated · Not routed by vpnd`).
  - **Diagnostics & Logs:** Daemon/firewall/DNS health + live journald log viewer.
  - **Settings & Appearance (`theme.toml` v2):** Direct DNS, single-instance policy, autostart policy, instant Light/Dark macOS palette toggle, selective Liquid Glass accents, density, corner radius, font size, window opacity, and Import/Export/Reset theme config (no raw text/JSON editor). Sample Light preset: `ui/themes/macos-light-sample.toml`.
- **`vpnd-picker`** (`/usr/bin/vpnd-picker` or `/usr/local/bin/vpnd-picker` → `vpnd-manager --pick`): Fast route prompt shown for unconfigured desktop launchers or when "Always open Route Picker" is enabled.
- **`vpnd-manager --panel`**: Compact floating controller opened by left-clicking `vpnd-tray`.
- **`vpnd-tray`**: Standalone Rust `ksni` `StatusNotifierItem` + `DBusMenu` tray service (`vpn-tray.service`).

## Configuration Notes
- **Multi-user permissions:** Activation enforces `wheel` membership because `vpnd.sock` (`0660 root:wheel`) and `transition.lock` (`0640 root:wheel`) are restricted to `wheel`. Desktop sync only wraps launchers for `wheel` users.
- **NetworkManager connectivity checks:** By default, `install.sh --activate` installs `/etc/NetworkManager/conf.d/99-vpnd-connectivity.conf` (`enabled=false`, `uri=`, `interval=0`) and reloads NetworkManager via `nmcli general reload conf` so blocked host probes do not trigger false "Limited / No internet" states or a `+20000` route-metric penalty. Uninstall restores any prior file/symlink or removes the drop-in cleanly. Pass `--keep-nm-connectivity` to opt out. Note that disabling connectivity probes may cause NetworkManager to report `unknown` instead of `full` (depending on the desktop indicator), and disables automatic captive-portal popups—to sign into a public Wi-Fi captive portal manually, launch a browser with `vpn-run --route direct -- <browser>`. To verify whether a "Limited" warning is only a blocked host probe, run `nmcli networking connectivity check` alongside `vpn-run --route direct -- curl -I --max-time 5 https://example.com`.
- **Terminal override:** Set `"terminal": "alacritty"` (or `"wezterm start --"`) in `/etc/vpnd/config.json`, or export `$TERMINAL`.
- **Upgrading from a per-user tray unit:** If `~/.config/systemd/user/vpn-tray.service` exists, it overrides `/etc/systemd/user/vpn-tray.service`. Disable and remove the old per-user file to use the global unit.

## Daily Commands & Verification
- `vpn-ctl status` / `vpn-ctl details` / `vpn-ctl services` / `vpn-ctl reload` / `vpn-ctl panel`
- `vpn-run --route direct -- <command>` (run a command outside VPN)
- `sudo vpn-master off` / `sudo vpn-master on` (bypass toggle for new launches)
- `sudo vpn-selftest` (run full 25-point live verification suite from `/usr/bin/vpn-selftest` or `/usr/local/bin/vpn-selftest`; requires `>= 2` working profiles for Test 3, running from the repo or setting `VPND_UNINSTALL_SH` for Tests 21–23, and cgroup v2/eBPF support for Tests 24–25)
- Unprivileged unit tests:
  ```bash
  python3 -m unittest discover -s tests -v
  cargo test --manifest-path ui/Cargo.toml --workspace --release --locked
  ```

> **Master OFF behavior:** Running `sudo vpn-master off` stops `vpnd`, removes the default-deny `nftables` firewall, restores any emergency-disabled network interfaces, and routes all **new** launches directly through the host network. Applications already running inside a VPN or offline network namespace remain in their original namespace until restarted (Linux does not allow moving running processes out of an existing network namespace).

## Uninstall

### Arch Package (`vpnd-portable-bin`)
`pre_remove()` automatically runs `vpn-setup deactivate --stop-apps --pacman-remove` before package removal, disabling `vpnd`, removing `table inet app_gate`, and restoring backed-up `/etc/nftables.conf`, NetworkManager, systemd drop-ins, and user desktop wrappers (while preserving `/etc/vpnd/profiles/`):
```bash
sudo pacman -Rns vpnd-portable-bin
```

### Source / Tarball (`install.sh`)
```bash
sudo bash uninstall.sh
# Or automatically stop running routed apps during uninstall:
sudo bash uninstall.sh --stop-apps
```
Refuses to uninstall by default while any `vpnd-direct-*`, `vpnd-vpn-*`, or `vpnd-offline-*` transient application units are active—checked both before and immediately after `vpn-master off` stops `vpnd.service` to catch any in-flight launch RPCs (pass `--stop-apps` to stop them automatically and verify they are inactive before continuing). Distinguishes firewall present, confirmed absent, and inspection failure—aborting if `nft list tables` fails, `table inet app_gate` remains active, or any emergency-disabled network interface in `/run/vpnd/disabled-nics.json` fails to restore (checked unconditionally even if `vpnd.service` is already stopped and `table inet app_gate` is already absent, preserving recovery metadata). Validates all backups and the global tray symlink manifest before touching the host, restores and verifies `/etc/nftables.conf`, `/etc/systemd/system/nftables.service.d/vpnd.conf`, `/etc/NetworkManager/conf.d/99-vpnd-connectivity.conf`, `/etc/systemd/user/vpn-tray.service` (unit/mask and symlinks), `nftables.service` enabled/active state, `90-vpnd-route.conf` service drop-ins, and user desktop/autostart entries **first**, and removes controller binaries, `vpnd.service`, and recovery metadata only as the final step. If `/var/lib/vpnd/pre-install-state` is missing on a legacy activated install, uninstall aborts with manual-recovery instructions instead of deleting controller files.
