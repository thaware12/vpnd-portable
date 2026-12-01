#!/usr/bin/env bash
set -euo pipefail

STOP_APPS=0
for arg in "$@"; do
  case "$arg" in
    --stop-apps) STOP_APPS=1 ;;
    -h|--help)
      echo "Usage: sudo bash uninstall.sh [--stop-apps]"
      echo "  (default)    Refuse to uninstall while vpnd-direct-*, vpnd-vpn-*, or vpnd-offline-* transient app units are running."
      echo "  --stop-apps  Automatically stop running vpnd transient app units before disabling the firewall and uninstalling."
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (use --help)" >&2
      exit 2
      ;;
  esac
done

if [ "${EUID}" -ne 0 ]; then
  echo "Run as root via sudo: sudo bash uninstall.sh" >&2
  exit 1
fi

STATE_FILE="/var/lib/vpnd/pre-install-state"
DROPIN_PATH="/etc/systemd/system/nftables.service.d/vpnd.conf"
HOOK_PATH="/etc/pacman.d/hooks/95-vpnd-desktop-sync.hook"
TRAY_UNIT_PATH="/etc/systemd/user/vpn-tray.service"
NIC_STATE_FILE="/run/vpnd/disabled-nics.json"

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

# Returns: 0 = active/transitioning, 1 = confirmed stopped (inactive/failed/unknown), 2 = inspection failed
check_vpnd_service_state() {
  local st
  st="$(systemctl is-active vpnd.service 2>/dev/null || true)"
  case "$st" in
    active|activating|reloading|deactivating)
      return 0
      ;;
    inactive|failed|unknown)
      return 1
      ;;
    *)
      return 2
      ;;
  esac
}

# Prints active/transitioning vpnd transient routed app unit names, one per line.
# Returns non-zero if systemctl inspection fails.
list_active_routed_units() {
  local out
  if ! out="$(systemctl list-units --type=service --state=active,activating,reloading,deactivating --no-legend --plain --no-pager 'vpnd-direct-*.service' 'vpnd-vpn-*.service' 'vpnd-offline-*.service' 2>/dev/null)"; then
    return 1
  fi
  if [ -n "$out" ]; then
    printf "%s\n" "$out" | awk 'NF {print $1}'
  fi
  return 0
}

# Args: $1 = phase ("initial" or "post-disable")
handle_active_routed_units() {
  local phase="$1"
  local units_raw post_raw
  local -a units=() post_units=()

  if ! units_raw="$(list_active_routed_units)"; then
    echo "ABORTED: Unable to inspect active vpnd routed application units via systemctl ($phase check). Preserving controller files and recovery metadata." >&2
    exit 1
  fi
  if [ -z "$units_raw" ]; then
    return 0
  fi
  mapfile -t units <<< "$units_raw"

  if [ "$STOP_APPS" -eq 0 ]; then
    {
      if [ "$phase" = "post-disable" ]; then
        echo "ABORTED: Late-starting vpnd routed application unit(s) detected after disabling vpnd/firewall:"
      else
        echo "ABORTED: Active vpnd routed application unit(s) are still running:"
      fi
      for u in "${units[@]}"; do
        echo "  - $u"
      done
      echo ""
      echo "Preserving controller files and recovery metadata."
      echo "Close these applications first so they are not left stranded in old network namespaces or with stale DNS mounts,"
      echo "or re-run with --stop-apps to stop them automatically:"
      echo "  sudo bash uninstall.sh --stop-apps"
      if [ "$phase" = "post-disable" ]; then
        echo "To re-enable firewall protection instead of uninstalling, run:"
        echo "  sudo /usr/local/bin/vpn-master on --wait"
      fi
    } >&2
    exit 1
  fi

  if [ "$phase" = "post-disable" ]; then
    echo "Stopping ${#units[@]} late-starting vpnd routed application unit(s)..."
  else
    echo "Stopping ${#units[@]} active vpnd routed application unit(s)..."
  fi
  if ! systemctl stop "${units[@]}"; then
    echo "ABORTED: Failed to stop active vpnd routed application units ($phase check). Preserving controller and recovery metadata." >&2
    exit 1
  fi
  if ! post_raw="$(list_active_routed_units)"; then
    echo "ABORTED: Post-stop inspection of vpnd routed application units failed ($phase check). Preserving controller and recovery metadata." >&2
    exit 1
  fi
  if [ -n "$post_raw" ]; then
    mapfile -t post_units <<< "$post_raw"
    echo "ABORTED: Some vpnd routed application units are still active after stop ($phase check):" >&2
    for u in "${post_units[@]}"; do
      echo "  - $u" >&2
    done
    exit 1
  fi
}

# Returns: 0 = pending disabled NICs present, 1 = confirmed none pending, 2 = inspection failed
check_pending_disabled_nics() {
  if ! command -v python3 >/dev/null 2>&1; then
    return 2
  fi
  python3 - "$NIC_STATE_FILE" << 'PY'
import json, os, stat, sys
from pathlib import Path

path = Path(sys.argv[1])
try:
    st = os.lstat(path)
except FileNotFoundError:
    sys.exit(1)
except OSError as e:
    print(f"Unable to stat {path}: {e}", file=sys.stderr)
    sys.exit(2)

if not stat.S_ISREG(st.st_mode) or st.st_uid != 0:
    print(f"Untrusted or non-regular NIC recovery file: {path}", file=sys.stderr)
    sys.exit(2)

try:
    data = json.loads(path.read_text(encoding="utf-8"))
except Exception as e:
    print(f"Unreadable NIC recovery file {path}: {e}", file=sys.stderr)
    sys.exit(2)

if not isinstance(data, dict) or not isinstance(data.get("interfaces"), list):
    print(f"Malformed NIC recovery file {path}", file=sys.stderr)
    sys.exit(2)

ifaces = [x for x in data["interfaces"] if isinstance(x, str) and x]
if len(ifaces) != len(data["interfaces"]):
    print(f"Malformed interface entries in {path}", file=sys.stderr)
    sys.exit(2)

sys.exit(0 if ifaces else 1)
PY
}

restore_disabled_nics_fallback() {
  python3 - "$NIC_STATE_FILE" << 'PY'
import json, os, stat, subprocess, sys
from pathlib import Path

path = Path(sys.argv[1])
try:
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0:
        print(f"Refusing to process untrusted NIC recovery file: {path}", file=sys.stderr)
        sys.exit(1)
    data = json.loads(path.read_text(encoding="utf-8"))
    recorded = sorted(set(x for x in data.get("interfaces", []) if isinstance(x, str) and x))
except Exception as e:
    print(f"Failed to read {path}: {e}", file=sys.stderr)
    sys.exit(1)

if not recorded:
    path.unlink(missing_ok=True)
    sys.exit(0)

res = subprocess.run(["ip", "-j", "link", "show"], text=True, capture_output=True, check=False)
if res.returncode != 0:
    print(f"ip link show failed: {res.stderr.strip()}", file=sys.stderr)
    sys.exit(1)

try:
    present = {item["ifname"]: item.get("flags", []) for item in json.loads(res.stdout)}
except Exception as e:
    print(f"Failed to parse ip link show output: {e}", file=sys.stderr)
    sys.exit(1)

failed = []
missing = []
to_verify = []
for ifname in recorded:
    if ifname not in present:
        missing.append(ifname)
        continue
    to_verify.append(ifname)
    r = subprocess.run(["ip", "link", "set", "dev", ifname, "up"], text=True, capture_output=True, check=False)
    if r.returncode != 0:
        failed.append({"iface": ifname, "error": r.stderr.strip() or f"rc={r.returncode}"})

if to_verify:
    verify = subprocess.run(["ip", "-j", "link", "show"], text=True, capture_output=True, check=False)
    if verify.returncode != 0:
        print(f"Post-restore ip link show failed: {verify.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    post = {item["ifname"]: item.get("flags", []) for item in json.loads(verify.stdout)}
    failed_names = {x["iface"] for x in failed}
    for ifname in to_verify:
        if "UP" not in post.get(ifname, []) and ifname not in failed_names:
            failed.append({"iface": ifname, "error": "interface still DOWN after link up"})

remaining = sorted(set([x["iface"] for x in failed] + missing))
if remaining:
    tmp = path.parent / f".{path.name}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(json.dumps({"interfaces": remaining}, indent=2) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.chown(tmp, 0, 0)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    print(f"NIC restore incomplete: failed={failed} missing={missing}", file=sys.stderr)
    sys.exit(1)

path.unlink(missing_ok=True)
sys.exit(0)
PY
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
    if [ -z "$NFT_CONF_BACKUP" ] \vert{}\vert{} [ ! -f "$NFT_CONF_BACKUP" ]; then
      echo "ABORTED: Recorded /etc/nftables.conf backup '$NFT_CONF_BACKUP' is missing. Preserving $STATE_FILE and leaving vpnd installed." >&2
      exit 1
    fi
  fi
  if [ "$NFT_DROPIN_EXISTED" = "yes" ]; then
    if [ -z "$NFT_DROPIN_BACKUP" ] \vert{}\vert{} [ ! -f "$NFT_DROPIN_BACKUP" ]; then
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
  if [ -z "$TRAY_LINKS_BACKUP" ] \vert{}\vert{} [ ! -f "$TRAY_LINKS_BACKUP" ]; then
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

echo "[1/4] Inspecting firewall state, running routed apps, and recovery metadata..."
set +e
check_app_gate_table
TBL_RC=$?
check_pending_disabled_nics
NIC_RC=$?
check_vpnd_service_state
VPND_RC=$?
set -e

if [ "$TBL_RC" -eq 2 ]; then
  echo "ABORTED: Unable to inspect nftables state (nft list tables failed). Refusing to delete controller files." >&2
  exit 1
fi

if [ "$NIC_RC" -eq 2 ]; then
  echo "ABORTED: Unable to safely inspect $NIC_STATE_FILE. Refusing to delete controller files or recovery metadata." >&2
  exit 1
fi

if [ "$VPND_RC" -eq 2 ]; then
  echo "ABORTED: Unable to inspect vpnd.service state via systemctl. Refusing to delete controller files." >&2
  exit 1
fi

if [ "$HAS_PRE_STATE" -eq 0 ]; then
  if ! ROUTED_UNITS_RAW="$(list_active_routed_units)"; then
    echo "ABORTED: Unable to inspect active vpnd routed application units via systemctl. Refusing to delete controller files." >&2
    exit 1
  fi
  ACTIVE_ROUTED_UNITS=()
  if [ -n "$ROUTED_UNITS_RAW" ]; then
    mapfile -t ACTIVE_ROUTED_UNITS <<< "$ROUTED_UNITS_RAW"
  fi

  LEGACY_REASONS=()
  [ "$TBL_RC" -eq 0 ] && LEGACY_REASONS+=("live nftables table 'inet app_gate' is loaded")
  [ "$NIC_RC" -eq 0 ] && LEGACY_REASONS+=("$NIC_STATE_FILE lists emergency-disabled network interfaces awaiting restoration")
  [ "${#ACTIVE_ROUTED_UNITS[@]}" -gt 0 ] && LEGACY_REASONS+=("${#ACTIVE_ROUTED_UNITS[@]} active vpnd routed application unit(s) are still running")
  [ "$VPND_RC" -eq 0 ] && LEGACY_REASONS+=("vpnd.service is currently active/transitioning")
  if [ "$(systemctl is-enabled vpnd.service 2>/dev/null || true)" = "enabled" ]; then
    LEGACY_REASONS+=("vpnd.service is enabled")
  fi
  if [ -f /etc/nftables.conf ] && grep -q "table inet app_gate" /etc/nftables.conf; then
    LEGACY_REASONS+=("/etc/nftables.conf contains 'table inet app_gate'")
  fi
  if [ -e "$DROPIN_PATH" ] \vert{}\vert{} [ -L "$DROPIN_PATH" ]; then
    LEGACY_REASONS+=("$DROPIN_PATH exists")
  fi
  if [ -e "$HOOK_PATH" ] \vert{}\vert{} [ -L "$HOOK_PATH" ]; then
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
      echo "Refusing automatic uninstall so controller binaries and NIC recovery records are not deleted while firewall/service state cannot be safely restored."
      echo "Manual recovery steps:"
      echo "  1. Close running vpnd routed apps (or stop vpnd-direct-*, vpnd-vpn-*, vpnd-offline-* units)."
      echo "  2. Disable active firewall gate, daemon, and restore NICs: sudo /usr/local/bin/vpn-master off --wait"
      echo "  3. Restore user desktop/autostart files:                  sudo /usr/local/bin/vpn-sync-all-users --restore"
      echo "  4. Disable vpnd.service:                                  sudo systemctl disable --now vpnd.service"
      echo "  5. Manually restore or clean /etc/nftables.conf (removing 'table inet app_gate'), remove $DROPIN_PATH and$HOOK_PATH,"
      echo "     disable/remove $TRAY_UNIT_PATH if vpnd-managed, and adjust nftables.service to your desired state."
      echo "  6. Re-run sudo bash uninstall.sh once those legacy activation artifacts are cleaned up."
    } >&2
    exit 1
  fi
fi

# Initial routed-app check before disabling daemon/firewall
handle_active_routed_units "initial"

if [ "$VPND_RC" -eq 0 ] || [ "$TBL_RC" -eq 0 ] \vert{}\vert{} [ "$NIC_RC" -eq 0 ]; then
  if [ -x /usr/local/bin/vpn-master ]; then
    if ! /usr/local/bin/vpn-master off --wait; then
      echo "ABORTED: vpn-master off failed. Preserving controller files and $NIC_STATE_FILE so you are not stranded behind an active firewall or disabled NICs." >&2
      exit 1
    fi
  else
    if [ "$VPND_RC" -eq 0 ]; then
      systemctl stop vpnd.service
    fi
    if [ "$TBL_RC" -eq 0 ]; then
      nft delete table inet app_gate
    fi
    if [ "$NIC_RC" -eq 0 ]; then
      if ! restore_disabled_nics_fallback; then
        echo "ABORTED: Failed to restore emergency-disabled NICs from $NIC_STATE_FILE. Preserving controller files and recovery metadata." >&2
        exit 1
      fi
    fi
  fi
fi

set +e
check_vpnd_service_state
POST_VPND_RC=$?
check_app_gate_table
POST_RC=$?
check_pending_disabled_nics
POST_NIC_RC=$?
set -e

if [ "$POST_VPND_RC" -ne 1 ]; then
  echo "ABORTED: vpnd.service is still active/transitioning or could not be verified stopped. Preserving controller files and recovery metadata." >&2
  exit 1
fi
if [ "$POST_RC" -eq 2 ]; then
  echo "ABORTED: Post-disable nftables inspection failed. Refusing to delete controller files." >&2
  exit 1
fi
if [ "$POST_RC" -eq 0 ]; then
  echo "ABORTED: table inet app_gate is still loaded in nftables. Refusing to delete controller files." >&2
  exit 1
fi
if [ "$POST_NIC_RC" -eq 2 ]; then
  echo "ABORTED: Post-disable inspection of $NIC_STATE_FILE failed. Preserving controller files and recovery metadata." >&2
  exit 1
fi
if [ "$POST_NIC_RC" -eq 0 ]; then
  echo "ABORTED: Emergency-disabled network interfaces are still pending in $NIC_STATE_FILE. Preserving controller files and recovery metadata." >&2
  exit 1
fi

# Post-disable routed-app re-check: catches in-flight vpn-run launch RPCs that spawned
# transient units after the initial scan and before vpnd.service stopped.
handle_active_routed_units "post-disable"

echo "[2/4] Restoring and verifying exact pre-activation nftables, drop-in, and global tray symlinks..."
if [ "$HAS_PRE_STATE" -eq 1 ]; then
  if [ "$NFT_CONF_EXISTED" = "yes" ]; then
    if [ -z "$NFT_CONF_BACKUP" ] \vert{}\vert{} [ ! -f "$NFT_CONF_BACKUP" ]; then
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
    if [ -z "$NFT_DROPIN_BACKUP" ] \vert{}\vert{} [ ! -f "$NFT_DROPIN_BACKUP" ]; then
      echo "ABORTED: Drop-in backup '$NFT_DROPIN_BACKUP' missing during restoration. Preserving controller and $STATE_FILE." >&2
      exit 1
    fi
    install -d -m755 /etc/systemd/system/nftables.service.d
    cp -a "$NFT_DROPIN_BACKUP" "$DROPIN_PATH"
    if ! cmp -s "$NFT_DROPIN_BACKUP" "$DROPIN_PATH"; then
      echo "ABORTED: Verification failed after restoring $DROPIN_PATH. Preserving controller and recovery metadata." >&2
      exit 1
    fi
    echo "Restored and verified $DROPIN_PATH from$NFT_DROPIN_BACKUP"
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

root = Path("/
