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

nm_is_installed() {
  [ -d /etc/NetworkManager ] || systemctl cat NetworkManager.service >/dev/null 2>&1
}

reload_nm_conf() {
  if ! systemctl is-active --quiet NetworkManager.service; then
    return 0
  fi
  if command -v nmcli >/dev/null 2>&1; then
    nmcli general reload conf
  else
    systemctl reload NetworkManager.service
  fi
}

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
for b in vpn-run vpn-ctl vpn-master vpn-admin vpn-sync-desktop vpn-sync-all-users vpn-selftest vpn-make-bundle; do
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
install -Dm644 "$SCRIPT_DIR/etc/nftables.conf" /etc/vpnd/nftables.conf.vpnd
install -Dm644 "$SCRIPT_DIR/etc/systemd/user/vpn-tray.service" /etc/vpnd/vpn-tray.service.vpnd
install -Dm644 "$SCRIPT_DIR/etc/NetworkManager/conf.d/99-vpnd-connectivity.conf" /etc/vpnd/99-vpnd-connectivity.conf.vpnd

install -Dm644 "$SCRIPT_DIR/etc/systemd/system/vpnd.service" /etc/systemd/system/vpnd.service
install -Dm644 "$SCRIPT_DIR/etc/polkit-1/rules.d/50-vpnd-master.rules" /etc/polkit-1/rules.d/50-vpnd-master.rules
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
2. Add at least one WireGuard .conf profile (numeric Endpoint IP:port):
       sudo install -Dm600 your-vpn.conf /etc/vpnd/profiles/your-vpn.conf
3. Activate default-deny firewall, tray service, desktop wrappers, and vpnd:
       sudo bash install.sh --activate
   (Pass --keep-nm-connectivity to leave NetworkManager connectivity checks untouched.)
DONE_SAFE
  exit 0
fi

if ! getent group wheel >/dev/null 2>&1; then
  echo "Error: Required 'wheel' group does not exist on this system." >&2
  exit 1
fi

if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  if ! id -nG "$SUDO_USER" | grep -qw wheel; then
    echo "Error: Invoking user '$SUDO_USER' is not in the 'wheel' group; refusing activation." >&2
    echo "vpnd.sock (0660 root:wheel) and transition.lock (0640 root:wheel) require wheel membership." >&2
    echo "Run: sudo usermod -aG wheel $SUDO_USER  (then log out and back in before activating)." >&2
    exit 1
  fi
else
  WHEEL_USERS="$(python3 - << 'PY'
import grp, pwd
wgr = grp.getgrnam("wheel")
wmem = set(wgr.gr_mem)
found = [
    pw.pw_name for pw in pwd.getpwall()
    if 1000 <= pw.pw_uid < 65534
    and not pw.pw_shell.endswith(("nologin", "false"))
    and (pw.pw_gid == wgr.gr_gid or pw.pw_name in wmem)
]
print(" ".join(found))
PY
)"
  if [ -z "$WHEEL_USERS" ]; then
    echo "Error: No eligible local desktop user (UID >= 1000) belongs to the 'wheel' group; refusing activation." >&2
    echo "Add your desktop user first: sudo usermod -aG wheel <username>" >&2
    exit 1
  fi
fi

PROFILE_COUNT="$(find /etc/vpnd/profiles -maxdepth 1 -type f -name '*.conf' | wc -l)"
if [ "$PROFILE_COUNT" -eq 0 ] && [ "$ALLOW_NO_PROFILES" -eq 0 ]; then
  echo "Error: No WireGuard profiles found in /etc/vpnd/profiles/." >&2
  echo "Add a .conf profile first, or pass --allow-no-profiles if you intentionally want default-deny with no VPN profiles." >&2
  exit 1
fi

echo "[4/5] Recording exact pre-activation state, backing up existing firewall/tray/NM files, and wrapping wheel-user desktop entries..."
STATE_FILE="/var/lib/vpnd/pre-install-state"
TRAY_UNIT_PATH="/etc/systemd/user/vpn-tray.service"
DROPIN_PATH="/etc/systemd/system/nftables.service.d/vpnd.conf"
NM_CONF_PATH="/etc/NetworkManager/conf.d/99-vpnd-connectivity.conf"
NM_STAGED_PATH="/etc/vpnd/99-vpnd-connectivity.conf.vpnd"

MANAGE_NM_NOW=0
if [ "$KEEP_NM_CONNECTIVITY" -eq 0 ] && nm_is_installed; then
  MANAGE_NM_NOW=1
fi

TS="$(date +%Y%m%d-%H%M%S)"
install -d -m700 /var/lib/vpnd/backups

if [ ! -f "$STATE_FILE" ]; then
  NFT_WAS_ENABLED="$(systemctl is-enabled nftables.service 2>/dev/null || true)"
  [ -n "$NFT_WAS_ENABLED" ] || NFT_WAS_ENABLED="disabled"
  NFT_WAS_ACTIVE="$(systemctl is-active nftables.service 2>/dev/null || true)"
  [ -n "$NFT_WAS_ACTIVE" ] || NFT_WAS_ACTIVE="inactive"

  if [ -f /etc/nftables.conf ]; then
    NFT_CONF_EXISTED="yes"
    NFT_CONF_BACKUP="/var/lib/vpnd/backups/nftables.conf.pre-vpnd.${TS}.bak"
    cp -a /etc/nftables.conf "$NFT_CONF_BACKUP"
  else
    NFT_CONF_EXISTED="no"
    NFT_CONF_BACKUP=""
  fi

  if [ -f "$DROPIN_PATH" ]; then
    NFT_DROPIN_EXISTED="yes"
    NFT_DROPIN_BACKUP="/var/lib/vpnd/backups/nftables-vpnd.conf.pre-vpnd.${TS}.bak"
    cp -a "$DROPIN_PATH" "$NFT_DROPIN_BACKUP"
  else
    NFT_DROPIN_EXISTED="no"
    NFT_DROPIN_BACKUP=""
  fi

  if [ -L "$TRAY_UNIT_PATH" ] && [ "$(readlink "$TRAY_UNIT_PATH" 2>/dev/null || true)" = "/dev/null" ]; then
    TRAY_UNIT_EXISTED="masked"
    TRAY_UNIT_BACKUP=""
  elif [ -f "$TRAY_UNIT_PATH" ] || [ -L "$TRAY_UNIT_PATH" ]; then
    TRAY_UNIT_EXISTED="yes"
    TRAY_UNIT_BACKUP="/var/lib/vpnd/backups/vpn-tray.service.pre-vpnd.${TS}.bak"
    cp -a "$TRAY_UNIT_PATH" "$TRAY_UNIT_BACKUP"
  else
    TRAY_UNIT_EXISTED="no"
    TRAY_UNIT_BACKUP=""
  fi

  TRAY_LINKS_BACKUP="/var/lib/vpnd/backups/vpn-tray-links.pre-vpnd.${TS}.json"
  python3 - "$TRAY_LINKS_BACKUP" << 'PY'
import json, os, sys
from pathlib import Path

out_path = Path(sys.argv[1])
root = Path("/etc/systemd/user")
unit_path = root / "vpn-tray.service"
links = []
if root.is_dir():
    for p in sorted(root.rglob("*")):
        if p == unit_path or not p.is_symlink():
            continue
        target = os.readlink(p)
        if p.name == "vpn-tray.service" or Path(target).name == "vpn-tray.service":
            links.append({"rel": p.relative_to(root).as_posix(), "target": target})
out_path.write_text(json.dumps(links, indent=2) + "\n", encoding="utf-8")
os.chmod(out_path, 0o600)
PY

  NM_CONN_MANAGED="no"
  NM_CONN_EXISTED="no"
  NM_CONN_BACKUP=""
  if [ "$MANAGE_NM_NOW" -eq 1 ]; then
    NM_CONN_MANAGED="yes"
    if [ -L "$NM_CONF_PATH" ] || [ -f "$NM_CONF_PATH" ]; then
      NM_CONN_EXISTED="yes"
      NM_CONN_BACKUP="/var/lib/vpnd/backups/99-vpnd-connectivity.conf.pre-vpnd.${TS}.bak"
      cp -a "$NM_CONF_PATH" "$NM_CONN_BACKUP"
    fi
  fi

  STATE_TMP="/var/lib/vpnd/.pre-install-state.$$.tmp"
  {
    printf 'NFT_WAS_ENABLED=%q\n' "$NFT_WAS_ENABLED"
    printf 'NFT_WAS_ACTIVE=%q\n' "$NFT_WAS_ACTIVE"
    printf 'NFT_CONF_EXISTED=%q\n' "$NFT_CONF_EXISTED"
    printf 'NFT_CONF_BACKUP=%q\n' "$NFT_CONF_BACKUP"
    printf 'NFT_DROPIN_EXISTED=%q\n' "$NFT_DROPIN_EXISTED"
    printf 'NFT_DROPIN_BACKUP=%q\n' "$NFT_DROPIN_BACKUP"
    printf 'TRAY_UNIT_EXISTED=%q\n' "$TRAY_UNIT_EXISTED"
    printf 'TRAY_UNIT_BACKUP=%q\n' "$TRAY_UNIT_BACKUP"
    printf 'TRAY_LINKS_BACKUP=%q\n' "$TRAY_LINKS_BACKUP"
    printf 'NM_CONN_MANAGED=%q\n' "$NM_CONN_MANAGED"
    printf 'NM_CONN_EXISTED=%q\n' "$NM_CONN_EXISTED"
    printf 'NM_CONN_BACKUP=%q\n' "$NM_CONN_BACKUP"
  } > "$STATE_TMP"
  chmod 600 "$STATE_TMP"
  mv -f "$STATE_TMP" "$STATE_FILE"
else
  # Atomic migration/extension for upgrades from older pre-install-state files
  NM_CONN_MANAGED=""
  NM_CONN_EXISTED=""
  NM_CONN_BACKUP=""
  # shellcheck disable=SC1090
  source "$STATE_FILE"

  NEED_NM_STATE_UPDATE=0
  if [ -z "$NM_CONN_MANAGED" ]; then
    NM_CONN_MANAGED="no"
    NM_CONN_EXISTED="no"
    NM_CONN_BACKUP=""
    NEED_NM_STATE_UPDATE=1
  fi

  if [ "$MANAGE_NM_NOW" -eq 1 ] && [ "$NM_CONN_MANAGED" != "yes" ]; then
    NM_CONN_MANAGED="yes"
    if [ -L "$NM_CONF_PATH" ] || [ -f "$NM_CONF_PATH" ]; then
      NM_CONN_EXISTED="yes"
      NM_CONN_BACKUP="/var/lib/vpnd/backups/99-vpnd-connectivity.conf.pre-vpnd.${TS}.bak"
      cp -a "$NM_CONF_PATH" "$NM_CONN_BACKUP"
    else
      NM_CONN_EXISTED="no"
      NM_CONN_BACKUP=""
    fi
    NEED_NM_STATE_UPDATE=1
  fi

  if [ "$NEED_NM_STATE_UPDATE" -eq 1 ]; then
    STATE_TMP="/var/lib/vpnd/.pre-install-state.$$.tmp"
    {
      grep -v -E '^NM_CONN_(MANAGED|EXISTED|BACKUP)=' "$STATE_FILE" || true
      printf 'NM_CONN_MANAGED=%q\n' "$NM_CONN_MANAGED"
      printf 'NM_CONN_EXISTED=%q\n' "$NM_CONN_EXISTED"
      printf 'NM_CONN_BACKUP=%q\n' "$NM_CONN_BACKUP"
    } > "$STATE_TMP"
    chmod 600 "$STATE_TMP"
    mv -f "$STATE_TMP" "$STATE_FILE"
  fi
fi

install -Dm644 /etc/vpnd/nftables.conf.vpnd /etc/nftables.conf
install -Dm644 "$SCRIPT_DIR/etc/systemd/system/nftables.service.d/vpnd.conf" "$DROPIN_PATH"

if [ "$MANAGE_NM_NOW" -eq 1 ]; then
  rm -f "$NM_CONF_PATH"
  install -Dm644 "$NM_STAGED_PATH" "$NM_CONF_PATH"
  if ! cmp -s "$NM_STAGED_PATH" "$NM_CONF_PATH"; then
    echo "Error: Verification failed after installing $NM_CONF_PATH." >&2
    exit 1
  fi
  if systemctl is-active --quiet NetworkManager.service; then
    if ! reload_nm_conf; then
      echo "Error: Failed to reload NetworkManager configuration after installing $NM_CONF_PATH." >&2
      exit 1
    fi
  fi
fi

# Clear any prior tray links/mask after backup is committed, then install and enable our global tray unit
python3 - << 'PY'
import os
from pathlib import Path

root = Path("/etc/systemd/user")
unit_path = root / "vpn-tray.service"
if root.is_dir():
    for p in sorted(root.rglob("*")):
        if p == unit_path or not p.is_symlink():
            continue
        target = os.readlink(p)
        if p.name == "vpn-tray.service" or Path(target).name == "vpn-tray.service":
            p.unlink(missing_ok=True)
PY
rm -f "$TRAY_UNIT_PATH"
install -Dm644 /etc/vpnd/vpn-tray.service.vpnd "$TRAY_UNIT_PATH"
install -Dm644 "$SCRIPT_DIR/etc/pacman.d/hooks/95-vpnd-desktop-sync.hook" /etc/pacman.d/hooks/95-vpnd-desktop-sync.hook

/usr/local/bin/vpn-sync-all-users

echo "[5/5] Enabling services and verifying default-deny firewall via vpn-master on..."
systemctl daemon-reload
systemctl enable nftables.service vpnd.service
if [ -x /usr/local/bin/vpnd-tray ]; then
  systemctl --global enable vpn-tray.service
  if [ ! -L /etc/systemd/user/default.target.wants/vpn-tray.service ]; then
    echo "Error: Global tray symlink /etc/systemd/user/default.target.wants/vpn-tray.service was not created." >&2
    exit 1
  fi
else
  echo "NOTE: /usr/local/bin/vpnd-tray not installed; skipping global vpn-tray.service enable."
fi
/usr/local/bin/vpn-master on --wait

if [ -x /usr/local/bin/vpnd-tray ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  SUDO_UID="$(id -u "$SUDO_USER")"
  if [ -S "/run/user/${SUDO_UID}/bus" ]; then
    sudo -u "$SUDO_USER" XDG_RUNTIME_DIR="/run/user/${SUDO_UID}" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/${SUDO_UID}/bus" \
      systemctl --user daemon-reload && \
    sudo -u "$SUDO_USER" XDG_RUNTIME_DIR="/run/user/${SUDO_UID}" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/${SUDO_UID}/bus" \
      systemctl --user restart vpn-tray.service || true
  fi
fi

cat << 'DONE_ACT'

ACTIVATION COMPLETE.
- Default-deny firewall and vpnd are active and verified.
- Only local users in the 'wheel' group received wrapped desktop launchers.
- Check status anytime: vpn-ctl status && vpn-ctl details
- Verify full suite (needs >=2 working profiles for Test 3): sudo /usr/local/bin/vpn-selftest
DONE_ACT
