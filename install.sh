#!/usr/bin/env bash
set -euo pipefail

ACTIVATE=0
ALLOW_NO_PROFILES=0
KEEP_NM_CONNECTIVITY=0
BUILD_MANAGER=0
SKIP_MANAGER=0
SKIP_TRAY=0
MANAGER_BIN=""
TRAY_BIN=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --activate) ACTIVATE=1 ;;
    --allow-no-profiles) ALLOW_NO_PROFILES=1 ;;
    --keep-nm-connectivity) KEEP_NM_CONNECTIVITY=1 ;;
    --build-manager) BUILD_MANAGER=1 ;;
    --skip-manager) SKIP_MANAGER=1 ;;
    --skip-tray) SKIP_TRAY=1 ;;
    --manager-bin)
      shift
      if [ "$#" -eq 0 ] || [ -z "$1" ]; then
        echo "Error: --manager-bin requires a file path" >&2
        exit 2
      fi
      MANAGER_BIN="$1"
      ;;
    --manager-bin=*)
      MANAGER_BIN="${1#--manager-bin=}"
      ;;
    --tray-bin)
      shift
      if [ "$#" -eq 0 ] || [ -z "$1" ]; then
        echo "Error: --tray-bin requires a file path" >&2
        exit 2
      fi
      TRAY_BIN="$1"
      ;;
    --tray-bin=*)
      TRAY_BIN="${1#--tray-bin=}"
      ;;
    -h|--help)
      echo "Usage: sudo bash install.sh [--activate] [--allow-no-profiles] [--keep-nm-connectivity] [--build-manager|--skip-manager|--skip-tray|--manager-bin PATH|--tray-bin PATH]"
      echo "  (default)               Install packages, scripts, and staged templates without touching /etc/nftables.conf, drop-ins, tray units, NetworkManager, or enabling services."
      echo "  --activate              Enforce wheel access, back up existing nftables/tray/NM files, wrap wheel-user apps, enable services, and switch Master ON."
      echo "  --allow-no-profiles     Allow --activate even if /etc/vpnd/profiles/ has no .conf files yet."
      echo "  --keep-nm-connectivity  During --activate, leave NetworkManager connectivity checks completely untouched."
      echo "  --build-manager         Build Rust vpnd-manager and vpnd-tray from source with Cargo (installs rust if missing)."
      echo "  --skip-manager          Skip installing the Rust/Slint vpnd-manager and vpnd-picker GUI binaries."
      echo "  --skip-tray             Skip installing the Rust vpnd-tray applet."
      echo "  --manager-bin PATH      Install a prebuilt stripped vpnd-manager binary from PATH."
      echo "  --tray-bin PATH         Install a prebuilt stripped vpnd-tray binary from PATH."
      exit 0
      ;;
    *)
      echo "Unknown option: $1 (use --help)" >&2
      exit 2
      ;;
  esac
  shift
done

if [ "${EUID}" -ne 0 ]; then
  echo "Run as root via sudo: sudo bash install.sh" >&2
  exit 1
fi

if ! command -v pacman >/dev/null 2>&1; then
  echo "Error: pacman not found. This installer targets Arch Linux / CachyOS." >&2
  exit 1
fi

if [ ! -f /sys/fs/cgroup/cgroup.controllers ]; then
  echo "Error: Unified cgroup v2 is required (/sys/fs/cgroup/cgroup.controllers missing)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

for fw in ufw.service firewalld.service; do
  fw_active=0
  fw_enabled=0
  if systemctl is-active --quiet "$fw"; then
    fw_active=1
  fi
  fw_en_state="$(systemctl is-enabled "$fw" 2>/dev/null || true)"
  case "$fw_en_state" in
    enabled|enabled-runtime)
      fw_enabled=1
      ;;
  esac
  if [ "$fw_active" -eq 1 ] || [ "$fw_enabled" -eq 1 ]; then
    if [ "$fw_active" -eq 1 ] && [ "$fw_enabled" -eq 1 ]; then
      fw_status="active and enabled"
    elif [ "$fw_active" -eq 1 ]; then
      fw_status="currently active"
    else
      fw_status="enabled at boot ($fw_en_state)"
    fi
    echo "Error: $fw is $fw_status and conflicts with nftables.service." >&2
    echo "Disable it first: sudo systemctl disable --now $fw" >&2
    exit 1
  fi
done

SD_VER="$(systemctl --version | head -n1 | grep -oE '[0-9]+' | head -n1)"
if [ -z "$SD_VER" ] || [ "$SD_VER" -lt 255 ]; then
  echo "Error: systemd >= 255 required (found: ${SD_VER:-unknown})." >&2
  exit 1
fi

for conflict in /usr/bin/vpn-admin /usr/bin/vpn-master /usr/lib/vpnd/vpnd.py /usr/share/polkit-1/rules.d/50-vpnd-admin.rules /usr/share/polkit-1/rules.d/50-vpnd-setup.rules; do
  if [ -e "$conflict" ] || [ -L "$conflict" ]; then
    echo "Error: Conflicting /usr installation detected ($conflict, likely from pacman package vpnd-portable-bin)." >&2
    echo "Remove it first before installing under /usr/local: sudo pacman -Rns vpnd-portable-bin" >&2
    exit 1
  fi
done

echo "[1/5] Installing dependencies..."
pacman -S --needed --noconfirm \
  nftables \
  wireguard-tools \
  iproute2 \
  iputils \
  polkit \
  libnotify \
  curl \
  freetype2 \
  fontconfig \
  python \
  python-pyroute2

echo "[2/5] Installing vpnd daemon and CLI/GUI tools..."
install -Dm755 "$SCRIPT_DIR/lib/vpnd.py" /usr/local/lib/vpnd/vpnd.py
install -Dm755 "$SCRIPT_DIR/lib/vpnd_dbus_proxy.py" /usr/local/lib/vpnd/vpnd_dbus_proxy.py
install -Dm755 "$SCRIPT_DIR/lib/vpnd_ebpf.py" /usr/local/lib/vpnd/vpnd_ebpf.py
for b in vpn-run vpn-ctl vpn-master vpn-admin vpn-setup vpn-sync-desktop vpn-sync-all-users vpn-selftest vpn-make-bundle; do
  install -Dm755 "$SCRIPT_DIR/bin/$b" "/usr/local/bin/$b"
done
# Clean legacy Python tray / prototype binary when upgrading to Rust vpnd-tray
rm -f /usr/local/bin/vpn-tray /usr/local/bin/vpnd-tray-proto

resolve_cargo_bin() {
  if command -v cargo >/dev/null 2>&1; then
    command -v cargo
    return 0
  fi
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    local sudo_home
    sudo_home="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
    if [ -n "$sudo_home" ] && [ -x "$sudo_home/.cargo/bin/cargo" ]; then
      echo "$sudo_home/.cargo/bin/cargo"
      return 0
    fi
  fi
  if [ -x /root/.cargo/bin/cargo ]; then
    echo "/root/.cargo/bin/cargo"
    return 0
  fi
  return 1
}

install_rust_bin() {
  local pkg="$1"
  local dest="$2"
  local explicit_bin="$3"
  local label="$4"
  local fail_on_missing="$5"

  local resolved_bin=""
  if [ -n "$explicit_bin" ]; then
    if [ ! -f "$explicit_bin" ]; then
      echo "Error: prebuilt $label path not found: $explicit_bin" >&2
      exit 1
    fi
    resolved_bin="$explicit_bin"
  elif [ "$BUILD_MANAGER" -eq 0 ] && [ -f "$SCRIPT_DIR/dist/$pkg" ]; then
    resolved_bin="$SCRIPT_DIR/dist/$pkg"
  elif [ "$BUILD_MANAGER" -eq 0 ] && [ -f "$SCRIPT_DIR/ui/target/release/$pkg" ]; then
    resolved_bin="$SCRIPT_DIR/ui/target/release/$pkg"
  elif [ -f "$SCRIPT_DIR/ui/Cargo.toml" ]; then
    local cargo_bin=""
    cargo_bin="$(resolve_cargo_bin || true)"
    if [ "$BUILD_MANAGER" -eq 1 ]; then
      local missing_pkgs=()
      [ -n "$cargo_bin" ] || missing_pkgs+=(rust)
      command -v pkg-config >/dev/null 2>&1 || missing_pkgs+=(pkgconf)
      if [ "${#missing_pkgs[@]}" -gt 0 ]; then
        pacman -S --needed --noconfirm "${missing_pkgs[@]}"
        cargo_bin="$(resolve_cargo_bin || true)"
      fi
    fi
    if [ -n "$cargo_bin" ]; then
      local cargo_dir
      cargo_dir="$(dirname "$cargo_bin")"
      echo "Building stripped release binary for $pkg..."
      local build_ok=0
      if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
        if sudo -u "$SUDO_USER" env "PATH=$cargo_dir:$PATH" "$cargo_bin" build --release --locked --manifest-path "$SCRIPT_DIR/ui/Cargo.toml" -p "$pkg"; then
          build_ok=1
        fi
      else
        if env "PATH=$cargo_dir:$PATH" "$cargo_bin" build --release --locked --manifest-path "$SCRIPT_DIR/ui/Cargo.toml" -p "$pkg"; then
          build_ok=1
        fi
      fi
      if [ "$build_ok" -eq 1 ] && [ -f "$SCRIPT_DIR/ui/target/release/$pkg" ]; then
        resolved_bin="$SCRIPT_DIR/ui/target/release/$pkg"
      elif [ "$BUILD_MANAGER" -eq 1 ] || [ "$fail_on_missing" -eq 1 ]; then
        echo "Error: cargo build for $pkg failed." >&2
        exit 1
      else
        echo "WARNING: Could not build $pkg from source; skipping $label." >&2
        return 1
      fi
    elif [ "$BUILD_MANAGER" -eq 1 ] || [ "$fail_on_missing" -eq 1 ]; then
      echo "Error: cargo not found to build $pkg (pass a prebuilt release binary or install rust)." >&2
      exit 1
    else
      echo "NOTE: No prebuilt $pkg binary or cargo found; skipping $label (download a GitHub Release archive or pass --build-manager)."
      return 1
    fi
  fi

  if [ -n "$resolved_bin" ]; then
    install -Dm755 "$resolved_bin" "$dest"
    if command -v strip >/dev/null 2>&1; then
      strip --strip-all "$dest" 2>/dev/null || true
    fi
    echo "Installed $dest."
    return 0
  fi
  return 1
}

install_vpnd_tray() {
  if [ "$SKIP_TRAY" -eq 1 ]; then
    echo "Skipping vpnd-tray installation (--skip-tray)."
    return 0
  fi
  install_rust_bin "vpnd-tray" "/usr/local/bin/vpnd-tray" "$TRAY_BIN" "vpnd-tray" 0 || true
}

install_vpnd_manager() {
  if [ "$SKIP_MANAGER" -eq 1 ]; then
    echo "Skipping vpnd-manager and vpnd-picker installation (--skip-manager)."
    return 0
  fi
  if install_rust_bin "vpnd-manager" "/usr/local/bin/vpnd-manager" "$MANAGER_BIN" "vpnd-manager" 0; then
    ln -sfn /usr/local/bin/vpnd-manager /usr/local/bin/vpnd-picker
    if [ -f "$SCRIPT_DIR/etc/applications/vpnd-manager.desktop" ]; then
      install -Dm644 "$SCRIPT_DIR/etc/applications/vpnd-manager.desktop" /usr/local/share/applications/vpnd-manager.desktop
    fi
    echo "Installed /usr/local/bin/vpnd-picker -> /usr/local/bin/vpnd-manager."
  fi
}

install_vpnd_tray
install_vpnd_manager

echo "[3/5] Installing base configs, vpnd unit, and staged templates..."
install -d -o root -g root -m755 /etc/vpnd /var/lib/vpnd
install -d -o root -g root -m700 /etc/vpnd/profiles

[ -f /etc/vpnd/config.json ] || install -Dm644 "$SCRIPT_DIR/etc/vpnd/config.json" /etc/vpnd/config.json
[ -f /etc/vpnd/autostart.json ] || install -Dm644 "$SCRIPT_DIR/etc/vpnd/autostart.json" /etc/vpnd/autostart.json
[ -f /etc/vpnd/services.json ] || install -Dm644 "$SCRIPT_DIR/etc/vpnd/services.json" /etc/vpnd/services.json
install -Dm644 "$SCRIPT_DIR/etc/nftables.conf" /usr/local/share/vpnd/templates/nftables.conf.vpnd
install -Dm644 "$SCRIPT_DIR/etc/systemd/user/vpn-tray.service" /usr/local/share/vpnd/templates/vpn-tray.service.vpnd
install -Dm644 "$SCRIPT_DIR/etc/NetworkManager/conf.d/99-vpnd-connectivity.conf" /usr/local/share/vpnd/templates/99-vpnd-connectivity.conf.vpnd
install -Dm644 "$SCRIPT_DIR/etc/systemd/system/nftables.service.d/vpnd.conf" /usr/local/share/vpnd/templates/nftables-vpnd.conf
install -Dm644 "$SCRIPT_DIR/etc/pacman.d/hooks/95-vpnd-desktop-sync.hook" /usr/local/share/vpnd/templates/95-vpnd-desktop-sync.hook
if [ -f "$SCRIPT_DIR/ui/themes/macos-light-sample.toml" ]; then
  install -Dm644 "$SCRIPT_DIR/ui/themes/macos-light-sample.toml" /usr/local/share/vpnd/themes/macos-light-sample.toml
fi

install -Dm644 "$SCRIPT_DIR/etc/systemd/system/vpnd.service" /etc/systemd/system/vpnd.service
install -Dm644 "$SCRIPT_DIR/etc/polkit-1/rules.d/50-vpnd-master.rules" /etc/polkit-1/rules.d/50-vpnd-master.rules
install -Dm644 "$SCRIPT_DIR/etc/polkit-1/rules.d/50-vpnd-setup.rules" /etc/polkit-1/rules.d/50-vpnd-setup.rules
install -Dm644 "$SCRIPT_DIR/etc/polkit-1/rules.d/50-vpnd-admin.rules" /etc/polkit-1/rules.d/50-vpnd-admin.rules
systemctl daemon-reload

FOUND_TERM=0
for t in xdg-terminal-exec kitty alacritty foot ghostty wezterm konsole gnome-terminal xfce4-terminal ptyxis lxterminal mate-terminal tilix sakura rio st urxvt xterm; do
  if command -v "$t" >/dev/null 2>&1; then
    FOUND_TERM=1
    break
  fi
done
if [ "$FOUND_TERM" -eq 0 ]; then
  echo "WARNING: No supported terminal emulator detected. Install one (or set \"terminal\" in /etc/vpnd/config.json) if you use Terminal=true desktop launchers."
fi

if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  if ! id -nG "$SUDO_USER" | grep -qw wheel; then
    echo "WARNING: User '$SUDO_USER' is not in the 'wheel' group. Add them before activating: sudo usermod -aG wheel $SUDO_USER"
  fi
  SUDO_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  if [ -n "$SUDO_HOME" ] && [ -f "$SUDO_HOME/.config/systemd/user/vpn-tray.service" ]; then
    echo "NOTE: $SUDO_HOME/.config/systemd/user/vpn-tray.service exists and takes precedence over /etc/systemd/user/vpn-tray.service."
  fi
fi

if [ "$ACTIVATE" -eq 0 ]; then
  echo "[4/5] Skipping firewall, tray-unit, NetworkManager, desktop-wrapper, and service activation (safe install-only mode)."
  echo "[5/5] Done."
  cat << 'DONE_SAFE'

INSTALL COMPLETE (NOT ACTIVATED YET — /etc/nftables.conf, DROP-INS, GLOBAL TRAY UNIT, NETWORKMANAGER, AND ALL SERVICES ARE UNCHANGED).
Next steps:
1. Ensure your desktop user is in the 'wheel' group:
       sudo usermod -aG wheel <username>   (then re-login)
2. Add at least one WireGuard .conf profile via vpnd-manager (hostname endpoints auto-resolve on import) or manually:
       sudo /usr/local/bin/vpn-admin import-profile --name your-vpn --src your-vpn.conf
3. Activate default-deny firewall, tray service, desktop wrappers, and vpnd:
       Open vpnd-manager and click "Activate System" (or run: sudo /usr/local/bin/vpn-setup activate)
   (Or: sudo bash install.sh --activate; pass --keep-nm-connectivity or --allow-no-profiles if needed.)
DONE_SAFE
  exit 0
fi

echo "[4/5] Activating host firewall, tray unit, desktop wrappers, and services via vpn-setup..."
ACTIVATE_ARGS=(activate)
[ "$ALLOW_NO_PROFILES" -eq 1 ] && ACTIVATE_ARGS+=(--allow-no-profiles)
[ "$KEEP_NM_CONNECTIVITY" -eq 1 ] && ACTIVATE_ARGS+=(--keep-nm-connectivity)
echo "[5/5] Running /usr/local/bin/vpn-setup ${ACTIVATE_ARGS[*]}..."
exec /usr/local/bin/vpn-setup "${ACTIVATE_ARGS[@]}"
