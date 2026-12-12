# vpnd-portable — v3 Architecture & Development Rules

## Hard Invariants (Never Violate)
1. Branch discipline: Develop exclusively on `v3-manager`. Keep `main` (`v2.2.6`) untouched and keep existing `sudo /usr/local/bin/vpn-selftest` passing 23/23.
2. Python backend stays authoritative: Keep all routing, WireGuard namespaces, DNS isolation, and `nftables` enforcement in `lib/vpnd.py`. Never rewrite the networking/firewall backend in Rust.
3. Table isolation: All host firewall rules live strictly inside `table inet app_gate`. NEVER execute a global `nft flush ruleset` anywhere.
4. Security boundary:
   - `/run/vpnd/vpnd.sock` is strictly for runtime routing + read-only Manager queries (strip `PrivateKey` from all profile responses and logs).
   - All persistent privileged writes (import/validate/remove WireGuard `.conf` at `0600`, structured `/etc/vpnd/config.json` & `autostart.json` writes, desktop resync) MUST go through a narrow root helper `/usr/local/bin/vpn-admin` invoked via Polkit (`pkexec`). Never run the GUI as root.
5. No built-in raw text or JSON editor anywhere in the Manager.
6. 100% portable: Zero hardcoded personal IPs, hostnames, ports, or WM-specific dependencies.
7. Never claim a feature works until compiled and verified live on this machine.

## UI Architecture (Cargo Workspace under `ui/`)
- `ui/vpnd-core` (lib): Unix socket JSON RPC client (`std::os::unix::net::UnixStream`, `serde`, `serde_json`, no `tokio`) + strict `theme.toml` parser/validator (`toml`, clamped ranges, zero executable code).
- `ui/vpnd-manager` (bin): Rust + Slint `1.19.1` (Rust >= 1.95.0).
  - Default theme: polished macOS-inspired Light/Dark v2 design with opaque layered surfaces (`window_opacity = 1.0` default) and selective Liquid Glass accents (custom vpnd Slint controls bound to a runtime `Theme` global so themes switch immediately without rebuilding).
  - Appearance settings: Instant Light/Dark toggle in the top utility bar and Settings, structured `theme.toml` v2 controls (`Mode`, `Accent`, `Density`, `Glass Accents`, `Corner Radius`, `Font Size`, `Window Opacity`), plus `Import Theme Config`, `Export Theme Config`, and `Reset Default` (`theme.toml` kept strictly separate from WireGuard `.conf` and `config.json`, zero raw text/JSON editor).
  - File picker: `rfd` (`xdg-portal`) with minimal-WM fallback + CLI `--import <path>` support.
- `ui/vpnd-tray` (bin): Lightweight Rust daemon using `ksni` `0.3.8` (no Slint/GPU deps) preserving native bar-rendered `StatusNotifierItem` + `DBusMenu` (`shoji-bar-4` etc.), plus `/usr/local/bin/vpnd-picker` (`vpnd-manager --pick` symlink).

## Workload Rules
- Desktop apps, Flatpaks, AppImages, Terminals: Keep existing desktop wrapper + terminal route-inheritance model. Already-running apps must be closed and reopened to change routes. Leave D-Bus/portals unrouted.
- Docker, Gluetun, NetBird/Tailscale: Separated (no container routing or Gluetun management in v3). Provide a Read-Only "External / Separated" view listing detected containers and external mesh/VPN tools labeled `Separated · Not routed by vpnd`, plus a non-fatal warning banner if an external host VPN owns the main default route.
- Background Services (Phase 5): Never pre-list services. Dynamically record a persistent history of services attempting outbound connections (allowed or blocked via cgroup/eBPF tracking). Controllable services get Block / Direct / Follow Global / VPN profile; system-critical services (`NetworkManager`, `systemd-resolved`, `dbus`, `vpnd`) appear in a read-only section labeled `System Critical · Uses network outside vpnd`.
- Deferred optional add-ons (do NOT build unless explicitly requested): Private Mesh Bridge (`veth` + NAT) and `docker pull` loopback proxy (`127.0.0.1:10808`).

## Staged Build Order (Stop & Verify Each Phase Before Next)
- **Phase 1 (Backend & Admin Contract — Completed):** Added read-only Manager RPCs to `lib/vpnd.py` (safe profile metadata without `PrivateKey`, config read, diagnostics snapshot, read-only external/Docker detection) + implemented `/usr/local/bin/vpn-admin` and Polkit rules. Gate passed: `vpn-selftest` 23/23 + `vpn-admin` tests.
- **Phase 2 (4-Point Rust/Slint Prototype — Verified Live on `shoji_wm`):** Checked Rust >= 1.95.0 (`1.100.1`) and portal backends (`skwir`/`rfd` + built-in fallback), scaffolded `ui/` workspace, and proved live on `shoji_wm`: (1) frameless macOS glass Slint window (default renderer for Phase 3+: `winit-skia`, top-right Minimize/Maximize/Close controls, responsive wrapping/scrolling), (2) live `theme.toml` Import/Export, (3) file chooser + fallback + safe `.conf` preview, (4) standalone `ksni` tray rendered natively by `shoji-bar-4` + release binary size/startup measurement.
- **Phase 3 (Full Stage-2 `vpnd Manager` — Verified Live on `shoji_wm`):** Built Overview, Applications, VPN Profiles, Structured Settings (Import/Export Theme only for appearance), Diagnostics/Logs, Read-Only External/Separated view, and Services placeholder; fixed Direct cgroup D-Bus scope-escape proxy (`vpnd_dbus_proxy.py`), DNS ordering, and `@direct_cgroups` deactivation reconciliation; added CI + GitHub Actions release binary build; verified live Manager UI, Direct browsing/terminals, and `vpn-selftest`.
- **Phase 4 (Rust Tray & Picker Migration — Verified Live on `shoji_wm`):** Replaced Python `bin/vpn-tray` with Rust `ui/vpnd-tray` (`ksni`, ~1.2 MB RSS) + Slint Route Picker (`/usr/local/bin/vpnd-picker -> vpnd-manager --pick`) and `--panel`, fixed `bin/vpn-master` runtime isolation re-exec (`system.slice`), and verified 23/23 `vpn-selftest` PASS; GTK4/Layer-Shell/PyGObject runtime deps dropped.
- **Phase 5 (Background Services — Verified Live on Linux 7.3.8-1-cachyos / `shoji_wm`):** Implemented persistent cgroup/eBPF outbound-attempt discovery (allowed + blocked), protected system-service labels (`System Critical · Uses network outside vpnd`), manual enrollment, and per-service routing; verified `Tests 24 & 25` PASS (`ebpf=True`, SIGTERM history persistence, direct/vpn/global/reblock routing, protected-service isolation, and `@service_direct_cgroups` tamper repair).
- **Phase 6 (Posh macOS UI Polish, Light/Dark Theme v2 & Release Readiness — Completed / Verified Live on `shoji_wm`):** Consistent opaque Light/Dark macOS UI with pure neutral Liquid Glass accents and interactive spring/rubber-band physics, floating inset 2-column sidebar with gliding selection capsule, slim top utility bar, contextual floating action pill, declarative `theme.toml` v2 with v1 backward compatibility, narrow/multi-profile responsive layout down to `820x580`, expanded 25/25 `vpn-selftest` coverage, and fresh-OS install/CI release workflows ready for v3.0.0.
