#!/usr/bin/env bash
set -euo pipefail

STOP_APPS=0
for arg in "$@"; do
  case "$arg" in
    --stop-apps) STOP_APPS=1 ;;
    -h|--help)
      echo "Usage: sudo bash uninstall.sh [--stop-apps]"
      echo "  (default)    Refuse to uninstall while vpnd-direct-*, vpnd-vpn-*, or vpnd-offline-* transient app units are running."
      echo "  --stop-apps  Automatically stop running vpnd transient app units before and after disabling vpnd."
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
NM_CONF_PATH="/etc/NetworkManager/conf.d/99-vpnd-connectivity.conf"
NIC_STATE_FILE="/run/vpnd/disabled-nics.json"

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

# Enforce active routed-app policy at a given uninstall phase.
# Without --stop-apps: abort and preserve controller files and recovery metadata.
# With --stop-apps: stop detected units, verify none remain active, then continue.
handle_active_routed_units() {
  local phase="$1"
  local raw post_raw
  local -a units=() post_units=()

  if ! raw="$(list_active_routed_units)"; then
    echo "ABORTED: Unable to inspect active vpnd routed application units via systemctl ($phase). Preserving controller and recovery metadata." >&2
    exit 1
  fi
  if [ -z "$raw" ]; then
    return 0
  fi
  mapfile -t units <<< "$raw"

  if [ "$STOP_APPS" -eq 0 ]; then
    {
      echo "ABORTED: Active vpnd routed application unit(s) detected $phase:"
      for u in "${units[@]}"; do
        echo "  - $u"
      done
      echo ""
      echo "Preserving controller binaries and recovery metadata so running apps are not left stranded."
      echo "Close these applications first and re-run uninstall, or pass --stop-apps to stop them automatically:"
      echo "  sudo bash uninstall.sh --stop-apps"
    } >&2
    exit 1
  fi

  echo "Stopping ${#units[@]} active vpnd routed application unit(s) ($phase)..."
  if ! systemctl stop "${units[@]}"; then
    echo "ABORTED: Failed to stop active vpnd routed application units ($phase). Preserving controller and recovery metadata." >&2
    exit 1
  fi
  if ! post_raw="$(list_active_routed_units)"; then
    echo "ABORTED: Post-stop inspection of vpnd routed application units failed ($phase). Preserving controller and recovery metadata." >&2
    exit 1
  fi
  if [ -n "$post_raw" ]; then
    mapfile -t post_units <<< "$post_raw"
    echo "ABORTED: Some vpnd routed application units are still active after stop ($phase):" >&2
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
NM_CONN_MANAGED="no"
NM_CONN_EXISTED="no"
NM_CONN_BACKUP=""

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
  if [ "$NM_CONN_MANAGED" = "yes" ] && [ "$NM_CONN_EXISTED" = "yes" ]; then
    if [ -z "$NM_CONN_BACKUP" ] || { [ ! -f "$NM_CONN_BACKUP" ] && [ ! -L "$NM_CONN_BACKUP" ]; }; then
      echo "ABORTED: Recorded NetworkManager connectivity backup '$NM_CONN_BACKUP' is missing. Preserving $STATE_FILE and leaving vpnd installed." >&2
      exit 1
    fi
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
set -e

if [ "$TBL_RC" -eq 2 ]; then
  echo "ABORTED: Unable to inspect nftables state (nft list tables failed). Refusing to delete controller files." >&2
  exit 1
fi

if [ "$NIC_RC" -eq 2 ]; then
  echo "ABORTED: Unable to safely inspect $NIC_STATE_FILE. Refusing to delete controller files or recovery metadata." >&2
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
  if [ ! -L "$TRAY_UNIT_PATH" ] && [ -f "$TRAY_UNIT_PATH" ] && grep -Eq "/usr/local/bin/vpnd?-tray" "$TRAY_UNIT_PATH"; then
    LEGACY_REASONS+=("$TRAY_UNIT_PATH is a vpnd-managed global tray unit")
  fi
  if [ ! -L "$NM_CONF_PATH" ] && [ -f "$NM_CONF_PATH" ] && grep -q "Managed by vpnd-portable" "$NM_CONF_PATH"; then
    LEGACY_REASONS+=("$NM_CONF_PATH is a vpnd-managed NetworkManager connectivity drop-in")
  fi
  if find /etc/systemd/system -maxdepth 2 -type f -name '90-vpnd-route.conf' -exec grep -q "Managed by vpnd-portable" {} + 2>/dev/null; then
    LEGACY_REASONS+=("vpnd-managed service routing drop-ins (90-vpnd-route.conf) exist under /etc/systemd/system")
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
      echo "  5. Manually restore or clean /etc/nftables.conf (removing 'table inet app_gate'), remove $DROPIN_PATH, $HOOK_PATH,"
      echo "     and $NM_CONF_PATH (then run 'sudo nmcli general reload conf' if NetworkManager is active),"
      echo "     disable/remove $TRAY_UNIT_PATH if vpnd-managed, and adjust nftables.service to your desired state."
      echo "  6. Re-run sudo bash uninstall.sh once those legacy activation artifacts are cleaned up."
    } >&2
    exit 1
  fi
fi

handle_active_routed_units "before disabling vpnd"

if systemctl is-active --quiet vpnd.service || [ "$TBL_RC" -eq 0 ] || [ "$NIC_RC" -eq 0 ]; then
  if [ -x /usr/local/bin/vpn-master ]; then
    if ! /usr/local/bin/vpn-master off --wait; then
      echo "ABORTED: vpn-master off failed. Preserving controller files and $NIC_STATE_FILE so you are not stranded behind an active firewall or disabled NICs." >&2
      exit 1
    fi
  else
    if systemctl is-active --quiet vpnd.service; then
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
check_app_gate_table
POST_RC=$?
check_pending_disabled_nics
POST_NIC_RC=$?
set -e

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

# Re-check after vpnd.service is confirmed stopped to catch any transient routed
# units spawned by an in-flight vpn-run launch RPC between the initial scan and Master OFF.
handle_active_routed_units "after disabling vpnd"

echo "[2/4] Restoring and verifying exact pre-activation nftables, drop-in, NetworkManager, and global tray symlinks..."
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

  # Remove any vpnd-managed background service routing drop-ins
  while IFS= read -r svc_dropin; do
    [ -n "$svc_dropin" ] || continue
    if [ ! -L "$svc_dropin" ] && [ -f "$svc_dropin" ] && grep -q "Managed by vpnd-portable" "$svc_dropin"; then
      rm -f "$svc_dropin"
      rmdir "$(dirname "$svc_dropin")" 2>/dev/null || true
      echo "Removed service routing drop-in: $svc_dropin"
    fi
  done < <(find /etc/systemd/system -maxdepth 2 -type f -name '90-vpnd-route.conf' 2>/dev/null | sort)

  if [ "$NM_CONN_MANAGED" = "yes" ]; then
    if [ "$NM_CONN_EXISTED" = "yes" ]; then
      if [ -z "$NM_CONN_BACKUP" ] || { [ ! -f "$NM_CONN_BACKUP" ] && [ ! -L "$NM_CONN_BACKUP" ]; }; then
        echo "ABORTED: NetworkManager backup '$NM_CONN_BACKUP' missing during restoration. Preserving controller and $STATE_FILE." >&2
        exit 1
      fi
      install -d -m755 /etc/NetworkManager/conf.d
      rm -f "$NM_CONF_PATH"
      cp -a "$NM_CONN_BACKUP" "$NM_CONF_PATH"
      if [ -L "$NM_CONN_BACKUP" ]; then
        if [ ! -L "$NM_CONF_PATH" ] || [ "$(readlink "$NM_CONN_BACKUP")" != "$(readlink "$NM_CONF_PATH")" ]; then
          echo "ABORTED: Symlink verification failed after restoring $NM_CONF_PATH. Preserving controller and recovery metadata." >&2
          exit 1
        fi
      elif ! cmp -s "$NM_CONN_BACKUP" "$NM_CONF_PATH"; then
        echo "ABORTED: Content verification failed after restoring $NM_CONF_PATH. Preserving controller and recovery metadata." >&2
        exit 1
      fi
      echo "Restored and verified $NM_CONF_PATH from $NM_CONN_BACKUP"
    else
      rm -f "$NM_CONF_PATH"
      if [ -e "$NM_CONF_PATH" ] || [ -L "$NM_CONF_PATH" ]; then
        echo "ABORTED: Failed to remove $NM_CONF_PATH. Preserving controller and recovery metadata." >&2
        exit 1
      fi
      rmdir /etc/NetworkManager/conf.d 2>/dev/null || true
      echo "Removed $NM_CONF_PATH (did not exist prior to vpnd activation)."
    fi
    if systemctl is-active --quiet NetworkManager.service; then
      if ! reload_nm_conf; then
        echo "ABORTED: Failed to reload NetworkManager configuration after restoring $NM_CONF_PATH. Preserving controller and recovery metadata." >&2
        exit 1
      fi
    fi
  fi

  if [ ! -L "$TRAY_UNIT_PATH" ] && [ -f "$TRAY_UNIT_PATH" ] && grep -Eq "/usr/local/bin/vpnd?-tray" "$TRAY_UNIT_PATH"; then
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
  echo "Install-only mode confirmed (no activation artifacts present); leaving /etc/nftables.conf, drop-ins, NetworkManager, global tray units, and nftables.service untouched."
fi

echo "[3/4] Restoring user desktop and autostart entries..."
if [ -x /usr/local/bin/vpn-sync-all-users ] && [ -x /usr/local/bin/vpn-sync-desktop ]; then
  if ! /usr/local/bin/vpn-sync-all-users --restore; then
    echo "ABORTED: Failed to restore user desktop/autostart entries. Preserving controller and recovery metadata." >&2
    exit 1
  fi
fi

set +e
check_pending_disabled_nics
FINAL_NIC_RC=$?
set -e
if [ "$FINAL_NIC_RC" -ne 1 ]; then
  echo "ABORTED: Pending or unreadable NIC recovery metadata detected at $NIC_STATE_FILE before final removal; preserving controller files and /run/vpnd." >&2
  exit 1
fi

echo "[4/4] Disabling vpnd.service and removing controller binaries, units, hooks, and recovery metadata..."
if [ -f /etc/systemd/system/vpnd.service ]; then
  if ! systemctl disable --now vpnd.service; then
    echo "ABORTED: Failed to disable/stop vpnd.service. Preserving controller and recovery metadata." >&2
    exit 1
  fi
fi

rm -rf /usr/local/lib/vpnd /usr/local/share/vpnd
rm -f \
  /usr/local/bin/vpn-run \
  /usr/local/bin/vpn-ctl \
  /usr/local/bin/vpn-master \
  /usr/local/bin/vpn-admin \
  /usr/local/bin/vpn-setup \
  /usr/local/bin/vpn-tray \
  /usr/local/bin/vpnd-tray \
  /usr/local/bin/vpn-sync-desktop \
  /usr/local/bin/vpn-sync-all-users \
  /usr/local/bin/vpn-selftest \
  /usr/local/bin/vpn-make-bundle \
  /usr/local/bin/vpnd-picker \
  /usr/local/bin/vpnd-manager \
  /usr/local/bin/vpnd-tray-proto \
  /usr/local/share/applications/vpnd-manager.desktop \
  /etc/vpnd/nftables.conf.vpnd \
  /etc/vpnd/vpn-tray.service.vpnd \
  /etc/vpnd/99-vpnd-connectivity.conf.vpnd \
  /etc/systemd/system/vpnd.service \
  "$HOOK_PATH" \
  /etc/polkit-1/rules.d/50-vpnd-master.rules \
  /etc/polkit-1/rules.d/50-vpnd-setup.rules \
  /etc/polkit-1/rules.d/50-vpnd-admin.rules
rmdir /usr/local/share/applications 2>/dev/null || true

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
  [ -n "$NM_CONN_BACKUP" ] && rm -f "$NM_CONN_BACKUP"
  rmdir /var/lib/vpnd/backups 2>/dev/null || true
fi

set +e
check_pending_disabled_nics
PRE_RM_NIC_RC=$?
set -e
if [ "$PRE_RM_NIC_RC" -ne 1 ]; then
  echo "ABORTED: Pending or unreadable NIC recovery metadata detected at $NIC_STATE_FILE; preserving /run/vpnd." >&2
  exit 1
fi

rm -rf /run/vpnd
rm -f /var/lib/vpnd/profiles-meta.json

if [ "$HAS_PRE_STATE" -eq 1 ]; then
  echo "UNINSTALL COMPLETE. Firewall table verified absent; emergency-disabled NIC recovery verified clean; user desktop entries, NetworkManager connectivity config, global tray unit/symlinks, drop-in, and prior nftables state restored and verified before removing controller files; profiles in /etc/vpnd/profiles/ were left untouched."
else
  echo "UNINSTALL COMPLETE (install-only). Removed staged files and binaries without modifying host firewall or service state; profiles in /etc/vpnd/profiles/ were left untouched."
fi
