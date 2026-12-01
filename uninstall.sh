#!/usr/bin/env bash
set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
  echo "Run as root via sudo: sudo ./uninstall.sh" >&2
  exit 1
fi

STATE_FILE="/var/lib/vpnd/pre-install-state"
DROPIN_PATH="/etc/systemd/system/nftables.service.d/vpnd.conf"
HOOK_PATH="/etc/pacman.d/hooks/95-vpnd-desktop-sync.hook"
TRAY_UNIT_PATH="/etc/systemd/user/vpn-tray.service"

# Returns: 0 = table present, 1 = table confirmed absent, 2 = inspection failed
check_app_gate_table() {
  if ! command -v nft >/dev/null 2>&1; then
    return 2
  fi
  local out
  if ! out="$(nft list tables 2>/dev/null)"; then
    return 2
  fi
  if printf "%s\n" "$out" | grep -qx "table inet app_gate"; then
    return 0
  fi
  return 1
}

HAS_PRE_STATE=0
NFT_WAS_ENABLED="disabled"
NFT_WAS_ACTIVE="inactive"
NFT_CONF_EXISTED="no"
NFT_CONF_BACKUP=""
NFT_DROPIN_EXISTED="no"
NFT_DROPIN_BACKUP=""
TRAY_UNIT_EXISTED="no"
TRAY_UNIT_BACKUP=""
TRAY_LINKS_BACKUP=""

if [ -f "$STATE_FILE" ]; then
  HAS_PRE_STATE=1
  # shellcheck disable=SC1090
  source "$STATE_FILE"

  if [ "$NFT_CONF_EXISTED" = "yes" ]; then
    if [ -z "$NFT_CONF_BACKUP" ] || [ ! -f "$NFT_CONF_BACKUP" ]; then
      echo "ABORTED: Recorded /etc/nftables.conf backup '$NFT_CONF_BACKUP' is missing. Preserving $STATE_FILE and leaving vpnd installed." >&2
      exit 1
    fi
  fi
  if [ "$NFT_DROPIN_EXISTED" = "yes" ]; then
    if [ -z "$NFT_DROPIN_BACKUP" ] || [ ! -f "$NFT_DROPIN_BACKUP" ]; then
      echo "ABORTED: Recorded drop-in backup '$NFT_DROPIN_BACKUP' is missing. Preserving $STATE_FILE and leaving vpnd installed." >&2
      exit 1
    fi
  fi
  if [ "$TRAY_UNIT_EXISTED" = "yes" ]; then
    if [ -z "$TRAY_UNIT_BACKUP" ] || { [ ! -f "$TRAY_UNIT_BACKUP" ] && [ ! -L "$TRAY_UNIT_BACKUP" ]; }; then
      echo "ABORTED: Recorded tray unit backup '$TRAY_UNIT_BACKUP' is missing. Preserving $STATE_FILE and leaving vpnd installed." >&2
      exit 1
    fi
  fi
  if [ -z "$TRAY_LINKS_BACKUP" ] || [ ! -f "$TRAY_LINKS_BACKUP" ]; then
    echo "ABORTED: Recorded tray symlink manifest '$TRAY_LINKS_BACKUP' is missing. Preserving $STATE_FILE and leaving vpnd installed." >&2
    exit 1
  fi
  if ! python3 - "$TRAY_LINKS_BACKUP" << 'PY'
import json, sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if not isinstance(data, list):
    sys.exit(1)
for item in data:
    if not isinstance(item, dict):
        sys.exit(1)
    rel = item.get("rel")
    target = item.get("target")
    if not isinstance(rel, str) or not rel or rel.startswith("/") or ".." in Path(rel).parts:
        sys.exit(1)
    if not isinstance(target, str) or not target:
        sys.exit(1)
PY
  then
    echo "ABORTED: Recorded tray symlink manifest '$TRAY_LINKS_BACKUP' is invalid. Preserving $STATE_FILE and leaving vpnd installed." >&2
    exit 1
  fi
fi

echo "[1/4] Inspecting firewall state and verifying recovery metadata..."
set +e
check_app_gate_table
TBL_RC=$?
set -e

if [ "$TBL_RC" -eq 2 ]; then
  echo "ABORTED: Unable to inspect nftables state (nft list tables failed). Refusing to delete controller files." >&2
  exit 1
fi

if [ "$HAS_PRE_STATE" -eq 0 ]; then
  LEGACY_REASONS=()
  [ "$TBL_RC" -eq 0 ] && LEGACY_REASONS+=("live nftables table 'inet app_gate' is loaded")
  if systemctl is-active --quiet vpnd.service; then
    LEGACY_REASONS+=("vpnd.service is currently active")
  fi
  if [ "$(systemctl is-enabled vpnd.service 2>/dev/null || true)" = "enabled" ]; then
    LEGACY_REASONS+=("vpnd.service is enabled")
  fi
  if [ -f /etc/nftables.conf ] && grep -q "table inet app_gate" /etc/nftables.conf; then
    LEGACY_REASONS+=("/etc/nftables.conf contains 'table inet app_gate'")
  fi
  if [ -e "$DROPIN_PATH" ] || [ -L "$DROPIN_PATH" ]; then
    LEGACY_REASONS+=("$DROPIN_PATH exists")
  fi
  if [ -e "$HOOK_PATH" ] || [ -L "$HOOK_PATH" ]; then
    LEGACY_REASONS+=("$HOOK_PATH exists")
  fi
  if [ ! -L "$TRAY_UNIT_PATH" ] && [ -f "$TRAY_UNIT_PATH" ] && grep -q "/usr/local/bin/vpn-tray" "$TRAY_UNIT_PATH"; then
    LEGACY_REASONS+=("$TRAY_UNIT_PATH is a vpnd-managed global tray unit")
  fi

  if [ "${#LEGACY_REASONS[@]}" -gt 0 ]; then
    {
      echo "ABORTED: Recovery metadata ($STATE_FILE) is missing, but activated/legacy vpnd system state was detected:"
      for reason in "${LEGACY_REASONS[@]}"; do
        echo "  - $reason"
      done
      echo ""
      echo "Refusing automatic uninstall so controller binaries are not deleted while firewall/service state cannot be safely restored."
      echo "Manual recovery steps:"
      echo "  1. Disable active firewall gate & daemon: sudo /usr/local/bin/vpn-master off --wait"
      echo "  2. Restore user desktop/autostart files:  sudo /usr/local/bin/vpn-sync-all-users --restore"
      echo "  3. Disable vpnd.service:                  sudo systemctl disable --now vpnd.service"
      echo "  4. Manually restore or clean /etc/nftables.conf (removing 'table inet app_gate'), remove $DROPIN_PATH and $HOOK_PATH,"
      echo "     disable/remove $TRAY_UNIT_PATH if vpnd-managed, and adjust nftables.service to your desired state."
      echo "  5. Re-run sudo ./uninstall.sh once those legacy activation artifacts are cleaned up."
    } >&2
    exit 1
  fi
fi

if systemctl is-active --quiet vpnd.service || [ "$TBL_RC" -eq 0 ]; then
  if [ -x /usr/local/bin/vpn-master ]; then
    if ! /usr/local/bin/vpn-master off --wait; then
      echo "ABORTED: vpn-master off failed. Leaving vpnd installed so you are not stranded behind an active firewall." >&2
      exit 1
    fi
  else
    systemctl stop vpnd.service
    if [ "$TBL_RC" -eq 0 ]; then
      nft delete table inet app_gate
    fi
  fi
fi

set +e
check_app_gate_table
POST_RC=$?
set -e

if [ "$POST_RC" -eq 2 ]; then
  echo "ABORTED: Post-disable nftables inspection failed. Refusing to delete controller files." >&2
  exit 1
fi
if [ "$POST_RC" -eq 0 ]; then
  echo "ABORTED: table inet app_gate is still loaded in nftables. Refusing to delete controller files." >&2
  exit 1
fi

echo "[2/4] Restoring and verifying exact pre-activation nftables, drop-in, and global tray symlinks..."
if [ "$HAS_PRE_STATE" -eq 1 ]; then
  if [ "$NFT_CONF_EXISTED" = "yes" ]; then
    if [ -z "$NFT_CONF_BACKUP" ] || [ ! -f "$NFT_CONF_BACKUP" ]; then
      echo "ABORTED: Backup '$NFT_CONF_BACKUP' missing during restoration. Preserving controller and $STATE_FILE." >&2
      exit 1
    fi
    cp -a "$NFT_CONF_BACKUP" /etc/nftables.conf
    if ! cmp -s "$NFT_CONF_BACKUP" /etc/nftables.conf; then
      echo "ABORTED: Verification failed after restoring /etc/nftables.conf. Preserving controller and recovery metadata." >&2
      exit 1
    fi
    echo "Restored and verified /etc/nftables.conf from $NFT_CONF_BACKUP"
  else
    if [ -f /etc/nftables.conf ] && grep -q "table inet app_gate" /etc/nftables.conf; then
      rm -f /etc/nftables.conf
      if [ -e /etc/nftables.conf ]; then
        echo "ABORTED: Failed to remove /etc/nftables.conf. Preserving controller and recovery metadata." >&2
        exit 1
      fi
      echo "Removed /etc/nftables.conf (did not exist prior to vpnd activation)."
    fi
  fi

  if [ "$NFT_DROPIN_EXISTED" = "yes" ]; then
    if [ -z "$NFT_DROPIN_BACKUP" ] || [ ! -f "$NFT_DROPIN_BACKUP" ]; then
      echo "ABORTED: Drop-in backup '$NFT_DROPIN_BACKUP' missing during restoration. Preserving controller and $STATE_FILE." >&2
      exit 1
    fi
    install -d -m755 /etc/systemd/system/nftables.service.d
    cp -a "$NFT_DROPIN_BACKUP" "$DROPIN_PATH"
    if ! cmp -s "$NFT_DROPIN_BACKUP" "$DROPIN_PATH"; then
      echo "ABORTED: Verification failed after restoring $DROPIN_PATH. Preserving controller and recovery metadata." >&2
      exit 1
    fi
    echo "Restored and verified $DROPIN_PATH from $NFT_DROPIN_BACKUP"
  else
    rm -f "$DROPIN_PATH"
    if [ -e "$DROPIN_PATH" ]; then
      echo "ABORTED: Failed to remove $DROPIN_PATH. Preserving controller and recovery metadata." >&2
      exit 1
    fi
    rmdir /etc/systemd/system/nftables.service.d 2>/dev/null || true
  fi

  if [ ! -L "$TRAY_UNIT_PATH" ] && [ -f "$TRAY_UNIT_PATH" ] && grep -q "/usr/local/bin/vpn-tray" "$TRAY_UNIT_PATH"; then
    if ! systemctl --global disable vpn-tray.service; then
      echo "ABORTED: Failed to disable global vpn-tray.service during restoration. Preserving controller and recovery metadata." >&2
      exit 1
    fi
  fi

  if ! python3 - << 'PY'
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
            p.unlink()
PY
  then
    echo "ABORTED: Failed to clear active global tray symlinks. Preserving controller and recovery metadata." >&2
    exit 1
  fi

  rm -f "$TRAY_UNIT_PATH"

  if [ "$TRAY_UNIT_EXISTED" = "yes" ]; then
    if [ -z "$TRAY_UNIT_BACKUP" ] || { [ ! -f "$TRAY_UNIT_BACKUP" ] && [ ! -L "$TRAY_UNIT_BACKUP" ]; }; then
      echo "ABORTED: Tray backup '$TRAY_UNIT_BACKUP' missing during restoration. Preserving controller and $STATE_FILE." >&2
      exit 1
    fi
    install -d -m755 /etc/systemd/user
    cp -a "$TRAY_UNIT_BACKUP" "$TRAY_UNIT_PATH"
    if [ -L "$TRAY_UNIT_BACKUP" ]; then
      if [ ! -L "$TRAY_UNIT_PATH" ] || [ "$(readlink "$TRAY_UNIT_BACKUP")" != "$(readlink "$TRAY_UNIT_PATH")" ]; then
        echo "ABORTED: Symlink verification failed after restoring $TRAY_UNIT_PATH. Preserving controller and recovery metadata." >&2
        exit 1
      fi
    elif ! cmp -s "$TRAY_UNIT_BACKUP" "$TRAY_UNIT_PATH"; then
      echo "ABORTED: Content verification failed after restoring $TRAY_UNIT_PATH. Preserving controller and recovery metadata." >&2
      exit 1
    fi
  elif [ "$TRAY_UNIT_EXISTED" = "masked" ]; then
    install -d -m755 /etc/systemd/user
    ln -snf /dev/null "$TRAY_UNIT_PATH"
    if [ ! -L "$TRAY_UNIT_PATH" ] || [ "$(readlink "$TRAY_UNIT_PATH")" != "/dev/null" ]; then
      echo "ABORTED: Failed to restore /dev/null mask symlink at $TRAY_UNIT_PATH. Preserving controller and recovery metadata." >&2
      exit 1
    fi
  else
    if [ -e "$TRAY_UNIT_PATH" ] || [ -L "$TRAY_UNIT_PATH" ]; then
      echo "ABORTED: Failed to remove $TRAY_UNIT_PATH. Preserving controller and recovery metadata." >&2
      exit 1
    fi
  fi

  if ! python3 - "$TRAY_LINKS_BACKUP" << 'PY'
import json, os, sys
from pathlib import Path

root = Path("/etc/systemd/user")
unit_path = root / "vpn-tray.service"
expected = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))

for item in expected:
    dest = root / item["rel"]
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() or dest.is_symlink():
        dest.unlink()
    os.symlink(item["target"], dest)

default_wants = root / "default.target.wants"
if default_wants.is_dir():
    try:
        default_wants.rmdir()
    except OSError:
        pass

actual = []
if root.is_dir():
    for p in sorted(root.rglob("*")):
        if p == unit_path or not p.is_symlink():
            continue
        target = os.readlink(p)
        if p.name == "vpn-tray.service" or Path(target).name == "vpn-tray.service":
            actual.append({"rel": p.relative_to(root).as_posix(), "target": target})

expected_sorted = sorted(expected, key=lambda x: (x["rel"], x["target"]))
if actual != expected_sorted:
    print(f"Tray symlink verification mismatch: actual={actual} expected={expected_sorted}", file=sys.stderr)
    sys.exit(1)
PY
  then
    echo "ABORTED: Global tray symlink restoration/verification failed. Preserving controller and recovery metadata." >&2
    exit 1
  fi
  echo "Restored and verified global tray state ($TRAY_UNIT_EXISTED) and symlinks directly under /etc/systemd/user/"

  if ! systemctl daemon-reload; then
    echo "ABORTED: systemctl daemon-reload failed. Preserving controller and recovery metadata." >&2
    exit 1
  fi

  case "$NFT_WAS_ENABLED" in
    enabled)
      if ! systemctl enable nftables.service; then
        echo "ABORTED: Failed to re-enable nftables.service. Preserving controller and recovery metadata." >&2
        exit 1
      fi
      CUR_EN="$(systemctl is-enabled nftables.service 2>/dev/null || true)"
      if [ "$CUR_EN" != "enabled" ]; then
        echo "ABORTED: nftables.service enabled-state verification failed (expected 'enabled', got '$CUR_EN'). Preserving controller and recovery metadata." >&2
        exit 1
      fi
      ;;
    disabled)
      if ! systemctl disable nftables.service; then
        echo "ABORTED: Failed to disable nftables.service. Preserving controller and recovery metadata." >&2
        exit 1
      fi
      CUR_EN="$(systemctl is-enabled nftables.service 2>/dev/null || true)"
      if [ "$CUR_EN" != "disabled" ]; then
        echo "ABORTED: nftables.service enabled-state verification failed (expected 'disabled', got '$CUR_EN'). Preserving controller and recovery metadata." >&2
        exit 1
      fi
      ;;
    masked)
      if ! systemctl mask nftables.service; then
        echo "ABORTED: Failed to re-mask nftables.service. Preserving controller and recovery metadata." >&2
        exit 1
      fi
      CUR_EN="$(systemctl is-enabled nftables.service 2>/dev/null || true)"
      if [ "$CUR_EN" != "masked" ]; then
        echo "ABORTED: nftables.service enabled-state verification failed (expected 'masked', got '$CUR_EN'). Preserving controller and recovery metadata." >&2
        exit 1
      fi
      ;;
    *)
      if ! systemctl disable nftables.service; then
        echo "ABORTED: Failed to revert nftables.service from enabled state. Preserving controller and recovery metadata." >&2
        exit 1
      fi
      CUR_EN="$(systemctl is-enabled nftables.service 2>/dev/null || true)"
      if [ "$CUR_EN" = "enabled" ]; then
        echo "ABORTED: nftables.service remained enabled (expected '$NFT_WAS_ENABLED'). Preserving controller and recovery metadata." >&2
        exit 1
      fi
      ;;
  esac

  if [ "$NFT_WAS_ACTIVE" = "active" ]; then
    if ! systemctl restart nftables.service; then
      echo "ABORTED: Failed to restart nftables.service to restore prior active state. Preserving controller and recovery metadata." >&2
      exit 1
    fi
    REMAIN="$(systemctl show -p RemainAfterExit --value nftables.service 2>/dev/null || true)"
    RESULT="$(systemctl show -p Result --value nftables.service 2>/dev/null || true)"
    if [ "$RESULT" != "success" ] || { [ "$REMAIN" = "yes" ] && ! systemctl is-active --quiet nftables.service; }; then
      echo "ABORTED: nftables.service active-state verification failed (Result='$RESULT', RemainAfterExit='$REMAIN'). Preserving controller and recovery metadata." >&2
      exit 1
    fi
  else
    if ! systemctl stop nftables.service; then
      echo "ABORTED: Failed to stop nftables.service to restore prior inactive state. Preserving controller and recovery metadata." >&2
      exit 1
    fi
    if systemctl is-active --quiet nftables.service; then
      echo "ABORTED: nftables.service remained active after stop. Preserving controller and recovery metadata." >&2
      exit 1
    fi
  fi
else
  echo "Install-only mode confirmed (no activation artifacts present); leaving /etc/nftables.conf, drop-ins, global tray units, and nftables.service untouched."
fi

echo "[3/4] Restoring user desktop and autostart entries..."
if [ -x /usr/local/bin/vpn-sync-all-users ] && [ -x /usr/local/bin/vpn-sync-desktop ]; then
  if ! /usr/local/bin/vpn-sync-all-users --restore; then
    echo "ABORTED: Failed to restore user desktop/autostart entries. Preserving controller and recovery metadata." >&2
    exit 1
  fi
fi

echo "[4/4] Disabling vpnd.service and removing controller binaries, units, hooks, and recovery metadata..."
if [ -f /etc/systemd/system/vpnd.service ]; then
  if ! systemctl disable --now vpnd.service; then
    echo "ABORTED: Failed to disable/stop vpnd.service. Preserving controller and recovery metadata." >&2
    exit 1
  fi
fi

rm -rf /usr/local/lib/vpnd
rm -f \
  /usr/local/bin/vpn-run \
  /usr/local/bin/vpn-ctl \
  /usr/local/bin/vpn-master \
  /usr/local/bin/vpn-tray \
  /usr/local/bin/vpn-sync-desktop \
  /usr/local/bin/vpn-sync-all-users \
  /usr/local/bin/vpn-selftest \
  /usr/local/bin/vpn-make-bundle \
  /etc/vpnd/nftables.conf.vpnd \
  /etc/vpnd/vpn-tray.service.vpnd \
  /etc/systemd/system/vpnd.service \
  "$HOOK_PATH" \
  /etc/polkit-1/rules.d/50-vpnd-master.rules

if ! systemctl daemon-reload; then
  echo "ABORTED: Final systemctl daemon-reload failed." >&2
  exit 1
fi

if [ "$HAS_PRE_STATE" -eq 1 ]; then
  rm -f "$STATE_FILE"
  [ -n "$NFT_CONF_BACKUP" ] && rm -f "$NFT_CONF_BACKUP"
  [ -n "$NFT_DROPIN_BACKUP" ] && rm -f "$NFT_DROPIN_BACKUP"
  [ -n "$TRAY_UNIT_BACKUP" ] && rm -f "$TRAY_UNIT_BACKUP"
  [ -n "$TRAY_LINKS_BACKUP" ] && rm -f "$TRAY_LINKS_BACKUP"
  rmdir /var/lib/vpnd/backups 2>/dev/null || true
fi

rm -rf /run/vpnd

if [ "$HAS_PRE_STATE" -eq 1 ]; then
  echo "UNINSTALL COMPLETE. Firewall table verified absent; user desktop entries, global tray unit/symlinks, drop-in, and prior nftables state restored and verified before removing controller files; profiles in /etc/vpnd/profiles/ were left untouched."
else
  echo "UNINSTALL COMPLETE (install-only). Removed staged files and binaries without modifying host firewall or service state; profiles in /etc/vpnd/profiles/ were left untouched."
fi
