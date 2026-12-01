# vpnd — Portable Default-Deny Per-App VPN Daemon (Arch / CachyOS)

Fail-closed, default-deny per-app WireGuard routing using `nftables`, cgroup v2 (`NFTSet=`), and per-launch versioned network namespaces.

## Requirements
- Arch Linux, CachyOS, or compatible Arch-based distro with `pacman`
- `systemd >= 255` with unified cgroup v2 (non-systemd distros like Artix are not supported)
- Desktop user in the `wheel` group (Wayland or X11)
- No conflicting firewall manager (`ufw` / `firewalld` must be both stopped and disabled at boot)

## Safe Two-Step Install
1. Install files and packages without modifying `/etc/nftables.conf`, drop-ins, global tray units, or enabling services (reboot-safe):
```bash
sudo bash install.sh
```
2. Add at least one WireGuard profile (1-12 chars `[a-zA-Z0-9_-]`, numeric IP `Endpoint = <ip>:<port>`):
```bash
sudo install -Dm600 your-profile.conf /etc/vpnd/profiles/your-profile.conf
```
3. Activate the default-deny firewall, global tray service, `wheel`-user desktop wrappers, and `vpnd`:
```bash
sudo bash install.sh --activate
```

## Configuration Notes
- **Multi-user permissions:** Activation enforces `wheel` membership because `vpnd.sock` (`0660 root:wheel`) and `transition.lock` (`0640 root:wheel`) are restricted to `wheel`. Desktop sync only wraps launchers for `wheel` users.
- **Terminal override:** Set `"terminal": "alacritty"` (or `"wezterm start --"`) in `/etc/vpnd/config.json`, or export `$TERMINAL`.
- **Upgrading from a per-user tray unit:** If `~/.config/systemd/user/vpn-tray.service` exists, it overrides `/etc/systemd/user/vpn-tray.service`. Disable and remove the old per-user file to use the global unit.

## Daily Commands
- `vpn-ctl status` / `vpn-ctl details` / `vpn-ctl reload` / `vpn-ctl panel`
- `vpn-run --route direct -- <command>` (run a command outside VPN)
- `sudo vpn-master off` / `sudo vpn-master on` (bypass toggle for new launches)
- `sudo /usr/local/bin/vpn-selftest` (run 22-point verification suite; requires >=2 working profiles for Test 3, and running from the repo or setting `VPND_UNINSTALL_SH` for Tests 21–22)

> **Master OFF behavior:** Running `sudo vpn-master off` stops `vpnd`, removes the default-deny `nftables` firewall, restores any emergency-disabled network interfaces, and routes all **new** launches directly through the host network. Applications already running inside a VPN or offline network namespace remain in their original namespace until restarted (Linux does not allow moving running processes out of an existing network namespace).

## Uninstall
```bash
sudo bash uninstall.sh
# Or automatically stop running routed apps during uninstall:
sudo bash uninstall.sh --stop-apps
```
Refuses to uninstall by default while any `vpnd-direct-*`, `vpnd-vpn-*`, or `vpnd-offline-*` transient application units are active—checked both before and immediately after `vpn-master off` stops `vpnd.service` to catch any in-flight launch RPCs (pass `--stop-apps` to stop them automatically and verify they are inactive before continuing). Distinguishes firewall present, confirmed absent, and inspection failure—aborting if `nft list tables` fails, `table inet app_gate` remains active, or any emergency-disabled network interface in `/run/vpnd/disabled-nics.json` fails to restore (checked unconditionally even if `vpnd.service` is already stopped and `table inet app_gate` is already absent, preserving recovery metadata). Validates all backups and the global tray symlink manifest before touching the host, restores and verifies `/etc/nftables.conf`, `/etc/systemd/system/nftables.service.d/vpnd.conf`, `/etc/systemd/user/vpn-tray.service` (unit/mask and symlinks), `nftables.service` enabled/active state, and user desktop/autostart entries **first**, and removes controller binaries, `vpnd.service`, and recovery metadata only as the final step. If `/var/lib/vpnd/pre-install-state` is missing on a legacy activated install, uninstall aborts with manual-recovery instructions instead of deleting controller files.
