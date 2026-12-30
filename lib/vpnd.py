#!/usr/bin/env python3
import base64
import grp
import hashlib
import http.client
import ipaddress
import json
import os
import pwd
import re
import select
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from pyroute2 import IPRoute

CFG_DIR = Path("/etc/vpnd")
PROFILES_DIR = CFG_DIR / "profiles"
CFG_FILE = CFG_DIR / "config.json"
AUTOSTART_FILE = CFG_DIR / "autostart.json"
SERVICES_FILE = CFG_DIR / "services.json"
STATE_FILE = Path("/var/lib/vpnd/state.json")
SERVICE_HISTORY_FILE = Path("/var/lib/vpnd/service-history.json")
PROFILES_META_FILE = Path("/var/lib/vpnd/profiles-meta.json")
PRE_INSTALL_STATE_FILE = Path("/var/lib/vpnd/pre-install-state")
NFTABLES_CONF_PATH = Path("/etc/nftables.conf")
RUN_DIR = Path("/run/vpnd")
SOCK_PATH = RUN_DIR / "vpnd.sock"
ADMIN_LOCK_FILE = RUN_DIR / "admin.lock"
MASTER_STATE_FILE = RUN_DIR / "master-state"
BYPASS_FILE = RUN_DIR / "bypass"
NIC_STATE_FILE = RUN_DIR / "disabled-nics.json"
DNS_BASE = RUN_DIR / "dns"
SERVICE_DNS_BASE = RUN_DIR / "service-dns"
SERVICE_NETNS_BASE = RUN_DIR / "service-netns"
MIRROR_BASE = RUN_DIR / "dir-mirror"
DBUS_PROXY_BASE = RUN_DIR / "dbus"
DBUS_PROXY_SCRIPT = Path(__file__).resolve().parent / "vpnd_dbus_proxy.py"
NETNS_META_FILE = RUN_DIR / "netns-meta.json"
NETNS_ETC = Path("/etc/netns")
NM_CONN_FILE = Path("/etc/NetworkManager/conf.d/99-vpnd-connectivity.conf")
SYSTEMD_SYSTEM_DIR = Path("/etc/systemd/system")
SERVICE_DROPIN_NAME = "90-vpnd-route.conf"
SERVICE_DROPIN_HEADER = "# Managed by vpnd-portable"
FWMARK = "0xca6c"

TRUSTED_PREFIXES = ("/usr/local", "/usr")
TRUSTED_BIN_DIRS = ("/usr/local/bin", "/usr/bin")
TRUSTED_LIB_DIRS = ("/usr/local/lib/vpnd", "/usr/lib/vpnd")
TRUSTED_SHARE_DIRS = ("/usr/local/share/vpnd", "/usr/share/vpnd")


def prefix_from_path(path: str | Path | None) -> str | None:
    """Return '/usr/local' or '/usr' if path lives in a trusted vpnd prefix, else None."""
    if not path:
        return None
    rp = os.path.realpath(str(path))
    # Check /usr/local before /usr because /usr/local is lexically beneath /usr.
    if rp.startswith(("/usr/local/bin/", "/usr/local/lib/vpnd/")) or rp in (
        "/usr/local/bin",
        "/usr/local/lib/vpnd",
    ):
        return "/usr/local"
    if rp.startswith(("/usr/bin/", "/usr/lib/vpnd/")) or rp in (
        "/usr/bin",
        "/usr/lib/vpnd",
    ):
        return "/usr"
    return None


def ordered_prefixes(own_prefix: str | None = None) -> tuple[str, str]:
    """Return trusted prefix search order preferring own_prefix first."""
    if own_prefix == "/usr":
        return ("/usr", "/usr/local")
    return ("/usr/local", "/usr")


def _trusted_root_dir_chain(dir_path: str) -> bool:
    cur = os.path.abspath(dir_path)
    while True:
        try:
            st = os.stat(cur)
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022) != 0:
            return False
        if cur == "/":
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent


def is_trusted_root_path(
    path: str | Path,
    *,
    allowed_roots: tuple[str, ...],
    require_exec: bool = False,
    expect_dir: bool = False,
) -> bool:
    """Verify path and its resolved target reside strictly inside root-owned allowed_roots."""
    raw = str(path)
    if not os.path.isabs(raw):
        return False
    norm = os.path.abspath(raw)
    parent = norm if expect_dir else os.path.dirname(norm)
    if parent not in allowed_roots:
        return False
    if not _trusted_root_dir_chain(parent):
        return False
    try:
        st_raw = os.lstat(norm)
    except OSError:
        return False
    if st_raw.st_uid != 0:
        return False

    resolved = os.path.realpath(norm)
    res_parent = resolved if expect_dir else os.path.dirname(resolved)
    if res_parent not in allowed_roots:
        return False
    if not _trusted_root_dir_chain(res_parent):
        return False
    try:
        st_res = os.stat(resolved)
    except OSError:
        return False
    if st_res.st_uid != 0 or (st_res.st_mode & 0o022) != 0:
        return False
    if expect_dir:
        return stat.S_ISDIR(st_res.st_mode)
    if not stat.S_ISREG(st_res.st_mode):
        return False
    if require_exec and not ((st_res.st_mode & 0o111) != 0 and os.access(resolved, os.X_OK)):
        return False
    return True


def _is_single_rel_name(name: str) -> bool:
    return bool(name) and "/" not in name and "\\" not in name and "\x00" not in name and name not in (".", "..")


def resolve_system_bin(
    name: str,
    *,
    own_file: str | Path | None = None,
    require_exists: bool = False,
) -> str | None:
    """Resolve a root-owned helper binary strictly under /usr/local/bin or /usr/bin."""
    if not _is_single_rel_name(name):
        return None
    own = prefix_from_path(own_file if own_file is not None else __file__)
    for pfx in ordered_prefixes(own):
        cand = f"{pfx}/bin/{name}"
        if is_trusted_root_path(cand, allowed_roots=TRUSTED_BIN_DIRS, require_exec=True):
            return cand
    if require_exists:
        return None
    return f"{own or '/usr/local'}/bin/{name}"


def resolve_system_lib_dir(
    *,
    own_file: str | Path | None = None,
    require_exists: bool = False,
) -> str | None:
    """Resolve the root-owned vpnd Python library directory under /usr/local/lib/vpnd or /usr/lib/vpnd."""
    own = prefix_from_path(own_file if own_file is not None else __file__)
    for pfx in ordered_prefixes(own):
        cand = f"{pfx}/lib/vpnd"
        vpnd_py = f"{cand}/vpnd.py"
        if is_trusted_root_path(cand, allowed_roots=TRUSTED_LIB_DIRS, expect_dir=True) and is_trusted_root_path(
            vpnd_py, allowed_roots=TRUSTED_LIB_DIRS, require_exec=False
        ):
            return cand
    if require_exists:
        return None
    return f"{own or '/usr/local'}/lib/vpnd"


def resolve_template_file(
    template_name: str,
    *,
    own_file: str | Path | None = None,
    legacy_etc_name: str | None = None,
) -> Path | None:
    """Resolve a staged template strictly from {prefix}/share/vpnd/templates or legacy /etc/vpnd."""
    if not _is_single_rel_name(template_name):
        return None
    own = prefix_from_path(own_file if own_file is not None else __file__)
    allowed_tpl_dirs = ("/usr/local/share/vpnd/templates", "/usr/share/vpnd/templates")
    for pfx in ordered_prefixes(own):
        cand = Path(f"{pfx}/share/vpnd/templates/{template_name}")
        if is_trusted_root_path(cand, allowed_roots=allowed_tpl_dirs):
            return cand
    if legacy_etc_name and _is_single_rel_name(legacy_etc_name):
        etc_cand = CFG_DIR / legacy_etc_name
        if is_trusted_root_path(etc_cand, allowed_roots=("/etc/vpnd",)):
            return etc_cand
    return None


def detect_other_prefix_artifacts(own_prefix: str) -> list[str]:
    """Detect installed vpnd artifacts belonging to the opposite prefix (/usr vs /usr/local)."""
    if own_prefix == "/usr":
        other_paths = (
            "/usr/local/bin/vpn-admin",
            "/usr/local/bin/vpn-master",
            "/usr/local/bin/vpn-run",
            "/usr/local/bin/vpn-setup",
            "/usr/local/lib/vpnd/vpnd.py",
            "/etc/systemd/system/vpnd.service",
            "/etc/polkit-1/rules.d/50-vpnd-admin.rules",
            "/etc/polkit-1/rules.d/50-vpnd-master.rules",
            "/etc/polkit-1/rules.d/50-vpnd-setup.rules",
        )
    elif own_prefix == "/usr/local":
        other_paths = (
            "/usr/bin/vpn-admin",
            "/usr/bin/vpn-master",
            "/usr/bin/vpn-run",
            "/usr/bin/vpn-setup",
            "/usr/lib/vpnd/vpnd.py",
            "/usr/lib/systemd/system/vpnd.service",
            "/usr/share/polkit-1/rules.d/50-vpnd-admin.rules",
            "/usr/share/polkit-1/rules.d/50-vpnd-master.rules",
            "/usr/share/polkit-1/rules.d/50-vpnd-setup.rules",
        )
    else:
        return []
    return [p for p in other_paths if os.path.lexists(p)]

MAX_WG_CONF_BYTES = 65536
MAX_SERVICE_HISTORY_ENTRIES = 512
SEPARATED_LABEL = "Separated · Not routed by vpnd"
SEPARATED_DIRECT_ONLY_LABEL = "External · Managed outside vpnd"
SYSTEM_CRITICAL_LABEL = "System Critical · Uses network outside vpnd"
VPND_INTERNAL_PREFIXES = (
    "vpnd-direct-",
    "vpnd-vpn-",
    "vpnd-offline-",
    "vpnd-dnsprobe-",
    "vpnd-master-",
)
PROTECTED_SERVICE_EXACT = frozenset({
    "vpnd.service",
    "nftables.service",
    "networkmanager.service",
    "networkmanager-wait-online.service",
    "networkmanager-dispatcher.service",
    "systemd-resolved.service",
    "systemd-networkd.service",
    "systemd-networkd-wait-online.service",
    "dbus.service",
    "dbus-broker.service",
    "dbus-daemon.service",
    "dbus-org.freedesktop.resolve1.service",
    "dbus-org.freedesktop.network1.service",
    "dbus-org.freedesktop.nm-dispatcher.service",
    "polkit.service",
    "wpa_supplicant.service",
    "iwd.service",
    "dhcpcd.service",
    "dhclient.service",
    "connman.service",
    "systemd-udevd.service",
    "systemd-journald.service",
    "systemd-logind.service",
    "systemd-machined.service",
    "systemd-userdbd.service",
    "systemd-homed.service",
    "greetd.service",
    "sddm.service",
    "gdm.service",
    "lightdm.service",
    "display-manager.service",
})
PROTECTED_SERVICE_PREFIXES = (
    "networkmanager",
    "systemd-resolved",
    "systemd-networkd",
    "dbus",
    "wpa_supplicant@",
    "dhcpcd@",
    "dhclient@",
    "user@",
)
CORE_SYSTEM_CRITICAL_UNITS = (
    "vpnd.service",
    "NetworkManager.service",
    "systemd-resolved.service",
    "dbus.service",
)
EXTERNAL_SERVICE_EXACT = frozenset({
    "docker.service",
    "docker.socket",
    "containerd.service",
    "podman.service",
    "podman.socket",
    "crio.service",
    "libvirtd.service",
    "virtqemud.service",
    "lxc.service",
    "incus.service",
    "waydroid-container.service",
    "tailscaled.service",
    "netbird.service",
    "zerotier-one.service",
    "nebula.service",
    "mullvad-daemon.service",
    "nordvpnd.service",
    "cloudflare-warp.service",
})
EXTERNAL_SERVICE_PREFIXES = (
    "wg-quick@",
    "nebula@",
    "openvpn",
    "protonvpn",
)

DOCKER_SOCK_PATH = Path("/run/docker.sock")
PODMAN_SOCK_PATH = Path("/run/podman/podman.sock")

# Known host ecosystem network units eligible for pre-discovery only when actually installed on the host.
ECOSYSTEM_SERVICE_SPECS = (
    {
        "match_exact": "docker.service",
        "match_prefix": None,
        "preset_id": "docker",
        "preset_label": "Docker Engine",
        "preset_summary": "Allow docker pull & registry auth via Direct Internet while Master stays ON",
        "recommended_policy": "direct",
        "lan_tcp": [],
        "lan_udp": [],
    },
    {
        "match_exact": "podman.service",
        "match_prefix": None,
        "preset_id": "podman",
        "preset_label": "Podman Service",
        "preset_summary": "Allow podman pull & remote socket via Direct Internet while Master stays ON",
        "recommended_policy": "direct",
        "lan_tcp": [],
        "lan_udp": [],
    },
    {
        "match_exact": "netbird.service",
        "match_prefix": "netbird@",
        "preset_id": "netbird",
        "preset_label": "NetBird Mesh",
        "preset_summary": "Keep NetBird signaling & WireGuard mesh relays online alongside vpnd",
        "recommended_policy": "direct",
        "lan_tcp": [],
        "lan_udp": [],
    },
    {
        "match_exact": "tailscaled.service",
        "match_prefix": None,
        "preset_id": "tailscale",
        "preset_label": "Tailscale Daemon",
        "preset_summary": "Keep Tailscale control & DERP relays online alongside vpnd",
        "recommended_policy": "direct",
        "lan_tcp": [],
        "lan_udp": [],
    },
    {
        "match_exact": "zerotier-one.service",
        "match_prefix": None,
        "preset_id": "zerotier-one",
        "preset_label": "ZeroTier One",
        "preset_summary": "Keep ZeroTier virtual network daemon online alongside vpnd",
        "recommended_policy": "direct",
        "lan_tcp": [],
        "lan_udp": [],
    },
    {
        "match_exact": "nebula.service",
        "match_prefix": "nebula@",
        "preset_id": "nebula",
        "preset_label": "Nebula Mesh",
        "preset_summary": "Keep Nebula overlay mesh daemon online alongside vpnd",
        "recommended_policy": "direct",
        "lan_tcp": [],
        "lan_udp": [],
    },
    {
        "match_exact": "syncthing.service",
        "match_prefix": "syncthing@",
        "preset_id": "syncthing",
        "preset_label": "Syncthing",
        "preset_summary": "Allow Syncthing daemon outbound via Direct Internet (open LAN ports via Detected Ports or Settings)",
        "recommended_policy": "direct",
        "lan_tcp": [],
        "lan_udp": [],
    },
    {
        "match_exact": "sshd.service",
        "match_prefix": None,
        "preset_id": "sshd",
        "preset_label": "OpenSSH Server",
        "preset_summary": "Allow sshd outbound PAM/checks via Direct Internet (open inbound SSH via Detected Ports or Settings)",
        "recommended_policy": "direct",
        "lan_tcp": [],
        "lan_udp": [],
    },
)

RESERVED_ROUTE_NAMES = frozenset({"global", "direct", "offline"})
WG_QUICK_STRIPPED_KEYS = frozenset({
    "fwmark", "table", "preup", "postup", "predown", "postdown", "saveconfig",
})
WG_ALLOWED_INTERFACE_KEYS = frozenset({"privatekey", "address", "dns", "mtu", "listenport"})
WG_ALLOWED_PEER_KEYS = frozenset({"publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"})
SKIP_AUTOSTART_APP_IDS = frozenset({"vpn-picker", "vpnd-picker", "vpn-tray", "vpnd-tray", "vpnd-manager"})

DEFAULT_MULTI_INSTANCE = [
    "kitty", "alacritty", "foot", "wezterm", "konsole", "gnome-terminal",
    "bash", "zsh", "sh", "python3", "sleep", "yazi", "thunar",
]

CONFIG_DEFAULTS = {
    "direct_dns": ["1.1.1.1", "9.9.9.9"],
    "single_instance_policy": "block",
    "multi_instance_apps": list(DEFAULT_MULTI_INSTANCE),
    "allowed_loopback_tcp_ports": [],
    "allowed_loopback_udp_ports": [],
    "lan_inbound_tcp_ports": [],
    "lan_inbound_udp_ports": [],
    "auto_allow_container_lan_ports": False,
    "auto_allow_external_services": True,
    "notify_blocked_services": True,
    "terminal": "",
    "emergency_nic_scope": "all_non_loopback",
}

TRANSIENT_SELFTEST_PREFIXES = ("vpn-selftest", "vpnd-selftest", "selftest-")
WG_STALE_HANDSHAKE_SECONDS = 180
WG_STALE_GRACE_SECONDS = 45
WG_RECENT_TX_WINDOW_SECONDS = 120
MAX_RECENT_BLOCKED_SERVICES = 16

DEFAULT_STATE = {
    "global_enabled": False,
    "global_route": "offline",
    "follow_global": True,
    "always_open_picker": False,
    "app_defaults": {},
}

SUPPORTED_RESOLV_DIRS = ("/run/systemd/resolve", "/run/NetworkManager")
SUPPORTED_RESOLV_STATIC = ("/etc/resolv.conf", "/usr/lib/systemd/resolv.conf")
RESOLV_MASKED_NAMES = {"resolv.conf", "stub-resolv.conf", "no-stub-resolv.conf"}

ALLOWED_IN_ICMP = {
    "echo-reply", "destination-unreachable", "time-exceeded", "parameter-problem",
}
ALLOWED_IN_ICMPV6 = {
    "destination-unreachable", "packet-too-big", "time-exceeded", "parameter-problem",
    "echo-reply", "nd-router-advert", "nd-neighbor-solicit", "nd-neighbor-advert",
}
ALLOWED_OUT_ICMPV6 = {
    "nd-router-solicit", "nd-neighbor-solicit", "nd-neighbor-advert", "mld2-listener-report",
}
ALLOWED_IN_BRIDGE_MESH_IFACES = frozenset({
    "docker0", "br-*", "podman*", "cni-*", "wt*", "tailscale*", "zt*", "nebula*",
})
ALLOWED_FWD_BRIDGE_IFACES = frozenset({
    "docker0", "br-*", "podman*", "cni-*",
})
ALLOWED_IN_LAN_V4 = frozenset({"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"})
ALLOWED_IN_LAN_V6 = frozenset({"fe80::/10", "fc00::/7"})

EMERGENCY_LOCKDOWN_NFT = """
table inet app_gate {
    set direct_cgroups { type cgroupsv2; }
    set service_direct_cgroups { type cgroupsv2; }
    set service_direct_cgroups_l3 { type cgroupsv2; }
    set wg_endpoints_v4 { type ipv4_addr . inet_service; }
    set wg_endpoints_v6 { type ipv6_addr . inet_service; }
    set lo_tcp_ports { type inet_service; }
    set lo_udp_ports { type inet_service; }
    set lan_inbound_tcp_ports { type inet_service; flags interval; }
    set lan_inbound_udp_ports { type inet_service; flags interval; }
    chain input { type filter hook input priority 0; policy drop; }
    chain forward { type filter hook forward priority 0; policy drop; }
    chain output { type filter hook output priority 0; policy drop; }
}
flush chain inet app_gate input
flush chain inet app_gate forward
flush chain inet app_gate output
flush set inet app_gate direct_cgroups
flush set inet app_gate service_direct_cgroups
flush set inet app_gate service_direct_cgroups_l3
flush set inet app_gate wg_endpoints_v4
flush set inet app_gate wg_endpoints_v6
flush set inet app_gate lo_tcp_ports
flush set inet app_gate lo_udp_ports
flush set inet app_gate lan_inbound_tcp_ports
flush set inet app_gate lan_inbound_udp_ports
table inet app_gate {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
    }
    chain forward {
        type filter hook forward priority 0; policy drop;
    }
    chain output {
        type filter hook output priority 0; policy drop;
        oifname "lo" icmp type destination-unreachable accept
        oifname "lo" icmpv6 type destination-unreachable accept
        counter reject with icmpx type admin-prohibited
    }
}
"""

DNS_PROBE_SCRIPT = (
    "import socket, sys, threading\n"
    "q = b'\\xab\\xcd\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x01'\n"
    "servers = sys.argv[1:]\n"
    "ok = [False] * len(servers)\n"
    "def probe(idx, ip):\n"
    "    fam = socket.AF_INET6 if ':' in ip else socket.AF_INET\n"
    "    try:\n"
    "        with socket.socket(fam, socket.SOCK_DGRAM) as s:\n"
    "            s.settimeout(1.5)\n"
    "            s.sendto(q, (ip, 53))\n"
    "            data, _ = s.recvfrom(512)\n"
    "            if len(data) >= 2 and data[:2] == b'\\xab\\xcd':\n"
    "                ok[idx] = True\n"
    "    except OSError:\n"
    "        pass\n"
    "threads = [threading.Thread(target=probe, args=(i, ip)) for i, ip in enumerate(servers)]\n"
    "for t in threads:\n"
    "    t.start()\n"
    "for t in threads:\n"
    "    t.join()\n"
    "alive = [ip for flag, ip in zip(ok, servers) if flag]\n"
    "for ip in alive:\n"
    "    print(ip, flush=True)\n"
    "sys.exit(0 if alive else 1)\n"
)


def sd_notify(msg: str) -> None:
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        try:
            s.sendto(msg.encode(), addr)
        except OSError:
            pass


def run_cmd(cmd, check=True, input_text=None, timeout=None):
    return subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        check=check,
        timeout=timeout,
    )


def _run_probe(cmd, timeout: float = 2.0):
    try:
        return subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except Exception:
        return None


_SECRET_KV_RE = re.compile(r"(?im)^([ \t]*(?:Private|Preshared)Key[ \t]*=[ \t]*).*$")
_SECRET_INLINE_RE = re.compile(r"(?i)\b((?:Private|Preshared)Key\s*=\s*)([^\s,;]+)")
_SHELL_META_RE = re.compile(r"[;&|`$()<>\n\r\0]")


def redact_secrets(text: str) -> str:
    """Redact WireGuard PrivateKey/PresharedKey values from strings and logs."""
    if not text:
        return ""
    out = _SECRET_KV_RE.sub(r"\1[REDACTED]", str(text))
    return _SECRET_INLINE_RE.sub(r"\1[REDACTED]", out)


def validate_profile_name(name: str) -> str:
    """Validate a WireGuard profile name (1-12 safe chars, non-reserved)."""
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,12}", name):
        raise ValueError("Profile name must be 1-12 chars [a-zA-Z0-9_-]")
    if name.lower() in RESERVED_ROUTE_NAMES:
        raise ValueError(f"Profile name '{name}' is reserved")
    return name


def _is_valid_wg_key(val: str) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip()
    if len(s) != 44 or not s.endswith("="):
        return False
    try:
        raw = base64.b64decode(s.encode("ascii"), validate=True)
    except Exception:
        return False
    return len(raw) == 32 and any(b != 0 for b in raw)


def _derive_wg_pubkey(private_key: str) -> str | None:
    if not _is_valid_wg_key(private_key):
        return None
    try:
        res = subprocess.run(
            ["wg", "pubkey"],
            input=private_key.strip() + "\n",
            text=True,
            capture_output=True,
            check=False,
            timeout=2.0,
        )
    except Exception:
        return None
    if res.returncode != 0:
        return None
    pub = res.stdout.strip()
    return pub if _is_valid_wg_key(pub) else None


def is_system_activated() -> bool:
    """Return True if vpnd firewall / host state has been activated via vpn-setup."""
    if PRE_INSTALL_STATE_FILE.exists() or NIC_STATE_FILE.exists():
        return True
    if NFTABLES_CONF_PATH.is_file():
        try:
            if "table inet app_gate" in NFTABLES_CONF_PATH.read_text(encoding="utf-8", errors="ignore"):
                return True
        except OSError:
            return True
    try:
        res = run_cmd(["nft", "list", "table", "inet", "app_gate"], check=False)
        if res.returncode == 0:
            return True
    except Exception:
        pass
    return False


_RESOLVE_ENDPOINT_SCRIPT = (
    "import json, socket, sys\n"
    "host, port = sys.argv[1], int(sys.argv[2])\n"
    "try:\n"
    "    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)\n"
    "except OSError as exc:\n"
    "    print(f'Failed to resolve endpoint host {host!r}: {exc}', file=sys.stderr)\n"
    "    sys.exit(2)\n"
    "v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]\n"
    "v6 = [i[4][0].split('%', 1)[0] for i in infos if i[0] == socket.AF_INET6]\n"
    "if v4:\n"
    "    print(json.dumps({'ip': v4[0], 'family': 4}), flush=True)\n"
    "elif v6:\n"
    "    print(json.dumps({'ip': v6[0], 'family': 6}), flush=True)\n"
    "else:\n"
    "    print(f'DNS returned no IPv4 or IPv6 address for {host!r}', file=sys.stderr)\n"
    "    sys.exit(2)\n"
)


ORIGIN_HOST_COMMENT_RE = re.compile(r"^#\s*vpnd-origin-host:\s*(\S+)\s*$", re.IGNORECASE)
_HOST_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


def _validate_origin_hostname(host: str) -> str:
    """Validate and normalize a WireGuard endpoint hostname (non-IP, <= 253 chars)."""
    s = (host or "").strip().rstrip(".")
    if not s or len(s) > 253 or any(c.isspace() or ord(c) < 32 for c in s):
        raise ValueError(f"Invalid endpoint hostname '{host}'")
    try:
        ipaddress.ip_address(s)
    except ValueError:
        pass
    else:
        raise ValueError(f"Origin host '{host}' must be a hostname, not an IP address")
    labels = s.split(".")
    if not all(_HOST_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise ValueError(f"Invalid endpoint hostname '{host}'")
    return s.lower()


def parse_wg_endpoint_raw(raw: str) -> tuple[str, int, bool, str]:
    """Parse Endpoint into (host, port, is_numeric_ip, normalized_str)."""
    val = (raw or "").strip()
    bracketed = False
    if val.startswith("["):
        if "]:" not in val:
            raise ValueError(f"Invalid Endpoint '{val}' (expected [host]:port)")
        host, port = val[1:].split("]:", 1)
        bracketed = True
    else:
        if ":" not in val:
            raise ValueError(f"Invalid Endpoint '{val}' (expected host:port)")
        host, port = val.rsplit(":", 1)
    try:
        port_i = int(port)
    except ValueError as exc:
        raise ValueError(f"Invalid Endpoint port '{port}'") from exc
    if port_i < 1 or port_i > 65535:
        raise ValueError(f"Endpoint port out of range (1-65535): {port_i}")
    try:
        ip = ipaddress.ip_address(host)
        norm = f"[{ip}]:{port_i}" if ip.version == 6 else f"{ip}:{port_i}"
        return str(ip), port_i, True, norm
    except ValueError:
        if bracketed:
            host_clean = _validate_origin_hostname(host)
            return host_clean, port_i, False, f"{host_clean}:{port_i}"
        host_clean = _validate_origin_hostname(host)
        return host_clean, port_i, False, f"{host_clean}:{port_i}"


def resolve_hostname_to_ip(host: str, port: int, *, resolver=None) -> tuple[str, int, int, str]:
    """Resolve hostname to a numeric IPv4 (preferred) or IPv6 endpoint tuple."""
    clean_host = _validate_origin_hostname(host)
    port_i = int(port)
    if port_i < 1 or port_i > 65535:
        raise ValueError(f"Endpoint port out of range (1-65535): {port_i}")

    if resolver is not None:
        resolved = resolver(clean_host, port_i)
        if isinstance(resolved, str):
            ip_obj = ipaddress.ip_address(resolved)
        elif isinstance(resolved, tuple):
            ip_obj = ipaddress.ip_address(str(resolved[0]))
        elif isinstance(resolved, dict):
            ip_obj = ipaddress.ip_address(str(resolved["ip"]))
        else:
            raise ValueError(f"Invalid resolver response for '{clean_host}'")
    else:
        try:
            infos = socket.getaddrinfo(clean_host, port_i, 0, socket.SOCK_DGRAM)
        except OSError as exc:
            raise ValueError(f"Failed to resolve endpoint host '{clean_host}': {exc}") from exc
        v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
        v6 = [i[4][0].split("%", 1)[0] for i in infos if i[0] == socket.AF_INET6]
        chosen = v4[0] if v4 else (v6[0] if v6 else None)
        if not chosen:
            raise ValueError(f"DNS returned no IPv4 or IPv6 address for '{clean_host}'")
        ip_obj = ipaddress.ip_address(chosen)

    norm = f"[{ip_obj}]:{port_i}" if ip_obj.version == 6 else f"{ip_obj}:{port_i}"
    return str(ip_obj), port_i, ip_obj.version, norm


def resolve_wg_conf_hostnames(
    text: str,
    *,
    resolver=None,
    reresolve_existing: bool = False,
    path_label: str = "<input>",
) -> tuple[str, list[dict]]:
    """Resolve hostname Endpoints in a WireGuard config and record `# vpnd-origin-host:` comments."""
    if not isinstance(text, str):
        raise ValueError("WireGuard config must be text")
    lines = text.splitlines()
    out_lines: list[str] = []
    resolutions: list[dict] = []
    section = None
    peer_origin_host: str | None = None
    peer_origin_line_idx: int | None = None

    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            sec_l = stripped[1:-1].strip().lower()
            section = sec_l
            peer_origin_host = None
            peer_origin_line_idx = None
            out_lines.append(raw)
            continue

        m_origin = ORIGIN_HOST_COMMENT_RE.match(stripped)
        if m_origin and section == "peer":
            try:
                peer_origin_host = _validate_origin_hostname(m_origin.group(1))
            except ValueError as exc:
                raise ValueError(f"{path_label}:{lineno}: {exc}") from exc
            peer_origin_line_idx = len(out_lines)
            out_lines.append(raw)
            continue

        if section == "peer" and "=" in stripped and not stripped.startswith(("#", ";")):
            k, v = [x.strip() for x in stripped.split("=", 1)]
            if k.lower() == "endpoint":
                host_or_ip, port_i, is_numeric, _norm = parse_wg_endpoint_raw(v)
                target_host = None
                if not is_numeric:
                    target_host = host_or_ip
                elif reresolve_existing and peer_origin_host:
                    target_host = peer_origin_host

                if target_host:
                    ip_s, port_r, ver, norm_ep = resolve_hostname_to_ip(
                        target_host, port_i, resolver=resolver
                    )
                    comment_line = f"# vpnd-origin-host: {target_host}"
                    if peer_origin_line_idx is not None:
                        out_lines[peer_origin_line_idx] = comment_line
                    else:
                        out_lines.append(comment_line)
                        peer_origin_line_idx = len(out_lines) - 1
                    peer_origin_host = target_host
                    out_lines.append(f"Endpoint = {norm_ep}")
                    resolutions.append({
                        "origin_host": target_host,
                        "resolved_ip": ip_s,
                        "port": port_r,
                        "family": ver,
                        "endpoint": norm_ep,
                    })
                    continue

        out_lines.append(raw)

    trailing_nl = "\n" if text.endswith("\n") or out_lines else ""
    return "\n".join(out_lines) + trailing_nl, resolutions


def _parse_wg_endpoint(raw: str) -> tuple[str, int, int, str]:
    host, port_i, is_numeric, norm = parse_wg_endpoint_raw(raw)
    if not is_numeric:
        raise ValueError(
            f"Endpoint host must be a numeric IPv4 or [IPv6]:port address, got '{host}'"
        )
    ver = ipaddress.ip_address(host).version
    return host, port_i, ver, norm


def parse_wg_conf_text(
    name: str,
    text: str,
    *,
    strict: bool = True,
    derive_pubkey: bool = True,
    path_label: str = "<input>",
) -> dict:
    """Parse and validate a WireGuard .conf payload without exposing PrivateKey/PresharedKey."""
    validate_profile_name(name)
    if not isinstance(text, str):
        raise ValueError("WireGuard config must be text")
    raw_bytes = text.encode("utf-8")
    if len(raw_bytes) > MAX_WG_CONF_BYTES:
        raise ValueError(f"{path_label}: WireGuard config exceeds {MAX_WG_CONF_BYTES} bytes")
    if "\x00" in text:
        raise ValueError(f"{path_label}: NUL byte is not allowed in WireGuard config")

    addresses, dns, mtu = [], [], 1280
    mtu_explicit = False
    listen_port = None
    has_private_key = False
    private_key_val = None
    any_psk = False
    endpoints_v4, endpoints_v6 = [], []
    peers = []
    sanitized_peers = []
    cur_peer = {}
    cur_san_peer = {}
    wg_lines = []
    section = None
    interface_count = 0
    has_keepalive = False
    stripped_directives = []
    seen_iface_keys = set()
    seen_peer_keys = set()
    SINGLE_IFACE_KEYS = frozenset({"privatekey", "mtu", "listenport"})
    SINGLE_PEER_KEYS = frozenset({"publickey", "presharedkey", "endpoint", "persistentkeepalive"})

    def _finalize_peer():
        if section != "peer":
            return
        if not has_keepalive:
            wg_lines.append("PersistentKeepalive = 25")
        if strict:
            if not cur_peer.get("pubkey"):
                raise ValueError(f"{path_label}: [Peer] missing PublicKey")
            if not cur_san_peer.get("allowed_ips"):
                raise ValueError(f"{path_label}: [Peer] missing AllowedIPs")
            if not cur_peer.get("endpoint"):
                raise ValueError(f"{path_label}: [Peer] missing numeric Endpoint IP:port")
        if cur_peer.get("pubkey") and cur_peer.get("endpoint"):
            peers.append({
                "pubkey": cur_peer["pubkey"],
                "endpoint": cur_peer["endpoint"],
                "origin_host": cur_peer.get("origin_host", ""),
                "allowed_ips": list(cur_san_peer.get("allowed_ips", [])),
                "persistent_keepalive": cur_san_peer.get("persistent_keepalive"),
                "has_preshared_key": bool(cur_san_peer.get("has_preshared_key", False)),
            })
        sanitized_peers.append(dict(cur_san_peer))

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        m_origin = ORIGIN_HOST_COMMENT_RE.match(line)
        if m_origin and section == "peer":
            try:
                cur_san_peer["origin_host"] = _validate_origin_hostname(m_origin.group(1))
                cur_peer["origin_host"] = cur_san_peer["origin_host"]
            except ValueError as exc:
                if strict:
                    raise ValueError(f"{path_label}:{lineno}: {exc}") from exc
            continue
        if line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            _finalize_peer()
            cur_peer = {}
            cur_san_peer = {}
            seen_peer_keys = set()
            sec_raw = line[1:-1].strip()
            sec_l = sec_raw.lower()
            if sec_l == "interface":
                interface_count += 1
                if strict and interface_count > 1:
                    raise ValueError(f"{path_label}:{lineno}: duplicate [Interface] section")
                section = "interface"
                wg_lines.append("[Interface]")
                wg_lines.append(f"FwMark = {FWMARK}")
            elif sec_l == "peer":
                section = "peer"
                has_keepalive = False
                wg_lines.append("[Peer]")
            else:
                if strict:
                    raise ValueError(f"{path_label}:{lineno}: unsupported section '[{sec_raw}]'")
                section = sec_l
                wg_lines.append(line)
            continue

        if section is None:
            raise ValueError(f"{path_label}:{lineno}: directive outside [Interface] or [Peer]")
        if "=" not in line:
            if strict:
                raise ValueError(f"{path_label}:{lineno}: malformed line (missing '=')")
            continue

        k, v = [x.strip() for x in line.split("=", 1)]
        kl = k.lower()

        if kl in WG_QUICK_STRIPPED_KEYS:
            if k not in stripped_directives:
                stripped_directives.append(k)
            continue

        if section == "interface":
            if strict and kl not in WG_ALLOWED_INTERFACE_KEYS:
                raise ValueError(f"{path_label}:{lineno}: unsupported [Interface] directive '{k}'")
            if strict and kl in SINGLE_IFACE_KEYS:
                if kl in seen_iface_keys:
                    raise ValueError(f"{path_label}:{lineno}: duplicate [Interface] directive '{k}'")
                seen_iface_keys.add(kl)
            if kl == "address":
                items = [x.strip() for x in v.split(",") if x.strip()]
                if not items:
                    raise ValueError(f"{path_label}:{lineno}: empty Interface Address")
                for item in items:
                    ipaddress.ip_interface(item)
                addresses.extend(items)
                continue
            if kl == "dns":
                items = [x.strip() for x in v.split(",") if x.strip()]
                for item in items:
                    if strict:
                        ipaddress.ip_address(item)
                    else:
                        try:
                            ipaddress.ip_address(item)
                        except ValueError as exc:
                            raise ValueError(f"{path_label}:{lineno}: invalid DNS IP '{item}'") from exc
                dns.extend(items)
                continue
            if kl == "mtu":
                try:
                    mtu = int(v)
                except ValueError as exc:
                    raise ValueError(f"{path_label}:{lineno}: invalid MTU '{v}'") from exc
                if strict and (mtu < 576 or mtu > 9000):
                    raise ValueError(f"{path_label}:{lineno}: MTU must be 576-9000, got {mtu}")
                mtu_explicit = True
                continue
            if kl == "listenport":
                try:
                    lp = int(v)
                except ValueError as exc:
                    raise ValueError(f"{path_label}:{lineno}: invalid ListenPort '{v}'") from exc
                if lp < 1 or lp > 65535:
                    raise ValueError(f"{path_label}:{lineno}: ListenPort out of range (1-65535): {lp}")
                listen_port = lp
                wg_lines.append(f"ListenPort = {lp}")
                continue
            if kl == "privatekey":
                if strict and not _is_valid_wg_key(v):
                    raise ValueError(f"{path_label}:{lineno}: invalid Interface PrivateKey format")
                has_private_key = bool(v)
                private_key_val = v
                wg_lines.append(f"PrivateKey = {v}")
                continue
            wg_lines.append(f"{k} = {v}")

        elif section == "peer":
            if strict and kl not in WG_ALLOWED_PEER_KEYS:
                raise ValueError(f"{path_label}:{lineno}: unsupported [Peer] directive '{k}'")
            if strict and kl in SINGLE_PEER_KEYS:
                if kl in seen_peer_keys:
                    raise ValueError(f"{path_label}:{lineno}: duplicate [Peer] directive '{k}'")
                seen_peer_keys.add(kl)
            if kl == "publickey":
                if strict and not _is_valid_wg_key(v):
                    raise ValueError(f"{path_label}:{lineno}: invalid [Peer] PublicKey format")
                cur_peer["pubkey"] = v
                cur_san_peer["public_key"] = v
                wg_lines.append(f"PublicKey = {v}")
                continue
            if kl == "presharedkey":
                if strict and not _is_valid_wg_key(v):
                    raise ValueError(f"{path_label}:{lineno}: invalid [Peer] PresharedKey format")
                any_psk = True
                cur_san_peer["has_preshared_key"] = True
                cur_san_peer["_psk"] = v
                wg_lines.append(f"PresharedKey = {v}")
                continue
            if kl == "allowedips":
                cidrs = [x.strip() for x in v.split(",") if x.strip()]
                if strict and not cidrs:
                    raise ValueError(f"{path_label}:{lineno}: empty [Peer] AllowedIPs")
                for cidr in cidrs:
                    ipaddress.ip_network(cidr, strict=False)
                cur_san_peer.setdefault("allowed_ips", []).extend(cidrs)
                wg_lines.append(f"AllowedIPs = {', '.join(cidrs)}")
                continue
            if kl == "endpoint":
                ip_s, port_i, ver, norm = _parse_wg_endpoint(v)
                cur_peer["endpoint"] = norm if strict else v
                cur_san_peer["endpoint"] = norm
                if ver == 4:
                    endpoints_v4.append((ip_s, port_i))
                else:
                    endpoints_v6.append((ip_s, port_i))
                wg_lines.append(f"Endpoint = {cur_peer['endpoint']}")
                continue
            if kl == "persistentkeepalive":
                try:
                    ka = int(v)
                except ValueError as exc:
                    raise ValueError(f"{path_label}:{lineno}: invalid PersistentKeepalive '{v}'") from exc
                if ka < 0 or ka > 65535:
                    raise ValueError(f"{path_label}:{lineno}: PersistentKeepalive out of range (0-65535)")
                has_keepalive = True
                cur_san_peer["persistent_keepalive"] = ka
                wg_lines.append(f"PersistentKeepalive = {ka}")
                continue
            wg_lines.append(f"{k} = {v}")

    _finalize_peer()

    if interface_count != 1:
        raise ValueError(f"{path_label}: expected exactly one [Interface] section")
    if strict and not has_private_key:
        raise ValueError(f"{path_label}: missing Interface PrivateKey")
    if not addresses:
        raise ValueError(f"{path_label}: missing Interface Address")
    if strict and not sanitized_peers:
        raise ValueError(f"{path_label}: missing [Peer] section")
    if not endpoints_v4 and not endpoints_v6:
        raise ValueError(f"{path_label}: missing numeric Endpoint IP:port")

    iface_pubkey = _derive_wg_pubkey(private_key_val) if (private_key_val and derive_pubkey) else None
    if strict and iface_pubkey is None:
        raise ValueError(f"{path_label}: PrivateKey failed WireGuard key validation")

    san_lines = [
        "[Interface]",
        f"PrivateKey = {private_key_val or ''}",
        f"Address = {', '.join(addresses)}",
    ]
    if dns:
        san_lines.append(f"DNS = {', '.join(dns)}")
    if mtu_explicit:
        san_lines.append(f"MTU = {mtu}")
    if listen_port is not None:
        san_lines.append(f"ListenPort = {listen_port}")
    for sp in sanitized_peers:
        san_lines.append("")
        san_lines.append("[Peer]")
        if sp.get("public_key"):
            san_lines.append(f"PublicKey = {sp['public_key']}")
        if sp.get("_psk"):
            san_lines.append(f"PresharedKey = {sp['_psk']}")
        if sp.get("allowed_ips"):
            san_lines.append(f"AllowedIPs = {', '.join(sp['allowed_ips'])}")
        if sp.get("origin_host"):
            san_lines.append(f"# vpnd-origin-host: {sp['origin_host']}")
        if sp.get("endpoint"):
            san_lines.append(f"Endpoint = {sp['endpoint']}")
        if sp.get("persistent_keepalive") is not None:
            san_lines.append(f"PersistentKeepalive = {sp['persistent_keepalive']}")
        sp.pop("_psk", None)

    stripped = "\n".join(wg_lines) + "\n"
    sanitized_import_text = "\n".join(san_lines) + "\n"
    eff_dns = dns or ["1.1.1.1"]
    canonical = json.dumps({
        "addresses": addresses,
        "dns": eff_dns,
        "mtu": mtu,
        "stripped": stripped,
    }, sort_keys=True)
    cfg_hash = hashlib.sha256(canonical.encode()).hexdigest()[:12]

    warnings = []
    if stripped_directives:
        warnings.append(
            f"Stripped unsupported wg-quick directive(s): {', '.join(stripped_directives)}"
        )
    if not dns:
        warnings.append("No DNS specified in [Interface]; vpnd defaults to 1.1.1.1")

    return {
        "name": name,
        "path": path_label,
        "addresses": addresses,
        "dns": eff_dns,
        "mtu": mtu,
        "listen_port": listen_port,
        "has_private_key": has_private_key,
        "has_preshared_key": any_psk,
        "interface_public_key": iface_pubkey,
        "endpoints_v4": endpoints_v4,
        "endpoints_v6": endpoints_v6,
        "peers": peers,
        "sanitized_peers": sanitized_peers,
        "stripped": stripped,
        "sanitized_import_text": sanitized_import_text,
        "stripped_directives": stripped_directives,
        "warnings": warnings,
        "hash": cfg_hash,
    }


def sanitize_profile_meta(
    prof: dict,
    *,
    active_ns: str | None = None,
    is_global_route: bool = False,
    tunnel: dict | None = None,
    file_mode: str | None = None,
    file_uid_ok: bool | None = None,
    endpoint_stale: bool = False,
    stale_reason: str = "",
) -> dict:
    """Return strictly allowlisted profile metadata with PrivateKey/PresharedKey omitted."""
    peers_source = prof.get("sanitized_peers") or [
        {
            "public_key": p.get("pubkey"),
            "endpoint": p.get("endpoint"),
            "origin_host": p.get("origin_host", ""),
            "allowed_ips": p.get("allowed_ips", []),
            "persistent_keepalive": p.get("persistent_keepalive"),
            "has_preshared_key": bool(p.get("has_preshared_key", False)),
        }
        for p in prof.get("peers", [])
    ]
    safe_peers = [
        {
            "public_key": p.get("public_key"),
            "endpoint": p.get("endpoint"),
            "origin_host": str(p.get("origin_host") or ""),
            "allowed_ips": list(p.get("allowed_ips", [])),
            "persistent_keepalive": p.get("persistent_keepalive"),
            "has_preshared_key": bool(p.get("has_preshared_key", False)),
        }
        for p in peers_source
    ]
    primary_origin = next((p["origin_host"] for p in safe_peers if p.get("origin_host")), "")
    return {
        "name": prof["name"],
        "hash": prof["hash"],
        "addresses": list(prof.get("addresses", [])),
        "dns": list(prof.get("dns", [])),
        "mtu": int(prof.get("mtu", 1280)),
        "listen_port": prof.get("listen_port"),
        "has_private_key": bool(prof.get("has_private_key", False)),
        "interface_public_key": prof.get("interface_public_key"),
        "has_preshared_key": bool(prof.get("has_preshared_key", False)),
        "origin_host": primary_origin,
        "endpoints_v4": [{"ip": ip, "port": int(port)} for ip, port in prof.get("endpoints_v4", [])],
        "endpoints_v6": [{"ip": ip, "port": int(port)} for ip, port in prof.get("endpoints_v6", [])],
        "peers": safe_peers,
        "active_namespace": active_ns,
        "is_global_route": bool(is_global_route),
        "tunnel": tunnel,
        "file_mode": file_mode,
        "file_uid_ok": file_uid_ok,
        "endpoint_stale": bool(endpoint_stale),
        "stale_reason": str(stale_reason or ""),
    }


def evaluate_endpoint_staleness(
    *,
    origin_host: str,
    master_on: bool,
    uplink_up: bool,
    ns_active: bool,
    wg_ok: bool,
    grace_elapsed: bool,
    has_active_units: bool,
    recent_tx_activity: bool,
    handshake_age_s: int | None,
    stale_threshold_s: int = WG_STALE_HANDSHAKE_SECONDS,
) -> tuple[bool, str]:
    """Return (endpoint_stale, stale_reason) using pure telemetry without background DNS."""
    if not origin_host:
        return False, ""
    if not master_on or not uplink_up or not ns_active or not wg_ok:
        return False, ""
    if not grace_elapsed:
        return False, ""
    if not (has_active_units or recent_tx_activity):
        return False, ""
    if handshake_age_s is None:
        return (
            True,
            f"No WireGuard handshake for {origin_host} while traffic is active — endpoint IP may have rotated",
        )
    if handshake_age_s > stale_threshold_s:
        return (
            True,
            f"Last WireGuard handshake was {handshake_age_s}s ago for {origin_host} — endpoint IP may have rotated",
        )
    return False, ""


def sync_profiles_meta_cache(
    *,
    profiles_dir: Path | None = None,
    meta_file: Path | None = None,
    global_route: str | None = None,
) -> list[dict]:
    """Write a non-secret, world-readable metadata snapshot of /etc/vpnd/profiles/*.conf."""
    pdir = profiles_dir or PROFILES_DIR
    mfile = meta_file or PROFILES_META_FILE
    items: list[dict] = []
    errors: list[str] = []

    if pdir.is_dir():
        for conf in sorted(pdir.glob("*.conf")):
            try:
                text = conf.read_text(encoding="utf-8")
                parsed = parse_wg_conf_text(conf.stem, text, strict=False, derive_pubkey=True, path_label=str(conf))
                st = os.lstat(conf)
                items.append(
                    sanitize_profile_meta(
                        parsed,
                        active_ns=None,
                        is_global_route=(global_route == conf.stem),
                        tunnel=None,
                        file_mode=f"{stat.S_IMODE(st.st_mode):04o}",
                        file_uid_ok=(st.st_uid == 0 and stat.S_ISREG(st.st_mode)),
                    )
                )
            except Exception as exc:
                errors.append(redact_secrets(f"{conf.name}: {exc}"))

    payload = {
        "version": 1,
        "updated_ts": int(time.time()),
        "profiles": items,
        "profile_errors": errors,
    }
    raw_bytes = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    mfile.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(mfile.parent, 0o755)
    tmp = mfile.with_name(f".{mfile.name}.{os.getpid()}.tmp")
    with open(tmp, "wb") as f:
        f.write(raw_bytes)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o644)
    tmp.replace(mfile)
    return items


def _parse_port_spec(raw, field_name: str) -> tuple[int, int]:
    """Parse an integer port or 'start-end' port range string into (lo, hi)."""
    if isinstance(raw, bool):
        raise ValueError(f"'{field_name}' entries must be ports (1-65535) or 'start-end' ranges")
    if isinstance(raw, int):
        if raw < 1 or raw > 65535:
            raise ValueError(f"'{field_name}' port out of range (1-65535): {raw}")
        return raw, raw
    if isinstance(raw, str):
        s = raw.strip()
        if re.fullmatch(r"\d{1,5}", s):
            p = int(s)
            if p < 1 or p > 65535:
                raise ValueError(f"'{field_name}' port out of range (1-65535): {p}")
            return p, p
        m = re.fullmatch(r"(\d{1,5})-(\d{1,5})", s)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            if lo < 1 or hi > 65535 or lo > hi:
                raise ValueError(f"'{field_name}' invalid port range '{s}' (must satisfy 1 <= lo <= hi <= 65535)")
            return lo, hi
    raise ValueError(f"'{field_name}' entry {raw!r} must be an integer (1-65535) or 'start-end' string")


def _normalize_port_intervals(intervals: list[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    """Merge overlapping or adjacent [lo, hi] port intervals into canonical sorted form."""
    if not intervals:
        return ()
    ordered = sorted(intervals)
    merged: list[tuple[int, int]] = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi + 1:
            merged[-1] = (prev_lo, max(prev_hi, hi))
        else:
            merged.append((lo, hi))
    return tuple(merged)


def _validate_port_spec_list(raw, field_name: str) -> list[int | str]:
    """Validate and canonically format a list of ports / 'start-end' ranges."""
    if not isinstance(raw, list):
        raise ValueError(f"'{field_name}' must be a list of port integers or 'start-end' strings")
    if len(raw) > 256:
        raise ValueError(f"'{field_name}' exceeds maximum of 256 entries")
    intervals = [_parse_port_spec(item, field_name) for item in raw]
    merged = _normalize_port_intervals(intervals)
    out: list[int | str] = []
    for lo, hi in merged:
        out.append(lo if lo == hi else f"{lo}-{hi}")
    return out


def _validate_port_list(raw, field_name: str) -> list[int]:
    if not isinstance(raw, list):
        raise ValueError(f"'{field_name}' must be a list of TCP/UDP port integers")
    if len(raw) > 256:
        raise ValueError(f"'{field_name}' exceeds maximum of 256 ports")
    out = set()
    for item in raw:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ValueError(f"'{field_name}' entries must be integers (1-65535)")
        if item < 1 or item > 65535:
            raise ValueError(f"'{field_name}' port out of range (1-65535): {item}")
        out.add(item)
    return sorted(out)


def validate_config_payload(data: dict, *, allow_unknown: bool = False) -> dict:
    """Validate and normalize structured /etc/vpnd/config.json payload."""
    if not isinstance(data, dict):
        raise ValueError("Config payload must be a JSON object")
    if not allow_unknown:
        unknown = sorted(set(data.keys()) - set(CONFIG_DEFAULTS.keys()))
        if unknown:
            raise ValueError(f"Unknown config key(s): {', '.join(unknown)}")

    merged = {
        **CONFIG_DEFAULTS,
        **{k: data[k] for k in CONFIG_DEFAULTS if k in data},
    }

    raw_dns = merged["direct_dns"]
    if not isinstance(raw_dns, list) or not raw_dns:
        raise ValueError("'direct_dns' must be a non-empty list of IP addresses")
    if len(raw_dns) > 8:
        raise ValueError("'direct_dns' cannot exceed 8 servers")
    dns_out = []
    seen_dns = set()
    for entry in raw_dns:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError("'direct_dns' entries must be non-empty IP strings")
        s = entry.strip()
        try:
            ip = ipaddress.ip_address(s)
        except ValueError as exc:
            raise ValueError(f"Invalid direct_dns IP '{s}'") from exc
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            raise ValueError(f"Forbidden direct_dns IP '{s}'")
        norm_ip = str(ip)
        if norm_ip not in seen_dns:
            seen_dns.add(norm_ip)
            dns_out.append(norm_ip)

    policy = merged["single_instance_policy"]
    if policy not in ("block", "allow"):
        raise ValueError("'single_instance_policy' must be 'block' or 'allow'")

    raw_multi = merged["multi_instance_apps"]
    if not isinstance(raw_multi, list):
        raise ValueError("'multi_instance_apps' must be a list of app names")
    if len(raw_multi) > 256:
        raise ValueError("'multi_instance_apps' exceeds maximum of 256 entries")
    multi_out = []
    seen_multi = set()
    for item in raw_multi:
        if not isinstance(item, str) or not re.fullmatch(r"[a-zA-Z0-9._+-]{1,64}", item):
            raise ValueError(f"Invalid multi_instance_apps entry: {item!r}")
        if item not in seen_multi:
            seen_multi.add(item)
            multi_out.append(item)

    lo_tcp = _validate_port_list(merged["allowed_loopback_tcp_ports"], "allowed_loopback_tcp_ports")
    lo_udp = _validate_port_list(merged["allowed_loopback_udp_ports"], "allowed_loopback_udp_ports")
    lan_tcp = _validate_port_spec_list(merged.get("lan_inbound_tcp_ports", []), "lan_inbound_tcp_ports")
    lan_udp = _validate_port_spec_list(merged.get("lan_inbound_udp_ports", []), "lan_inbound_udp_ports")
    auto_allow_container_lan = merged.get("auto_allow_container_lan_ports", False)
    if not isinstance(auto_allow_container_lan, bool):
        raise ValueError("auto_allow_container_lan_ports must be a boolean")

    auto_allow_external = merged.get("auto_allow_external_services", True)
    if not isinstance(auto_allow_external, bool):
        raise ValueError("auto_allow_external_services must be a boolean")

    notify_blocked = merged.get("notify_blocked_services", True)
    if not isinstance(notify_blocked, bool):
        raise ValueError("notify_blocked_services must be a boolean")

    raw_term = merged["terminal"]
    if raw_term is None:
        term_out = ""
    elif isinstance(raw_term, str):
        term_out = raw_term.strip()
        if len(term_out) > 128:
            raise ValueError("'terminal' exceeds maximum length of 128 characters")
        if term_out:
            if _SHELL_META_RE.search(term_out):
                raise ValueError("'terminal' contains forbidden shell metacharacters")
            try:
                parts = shlex.split(term_out)
            except ValueError as exc:
                raise ValueError(f"Invalid 'terminal' command syntax: {exc}") from exc
            if not parts or ".." in Path(parts[0]).parts:
                raise ValueError("Invalid 'terminal' executable")
    else:
        raise ValueError("'terminal' must be a string or null")

    nic_scope = merged["emergency_nic_scope"]
    if nic_scope not in ("all_non_loopback", "physical_only"):
        raise ValueError("'emergency_nic_scope' must be 'all_non_loopback' or 'physical_only'")

    return {
        "direct_dns": dns_out,
        "single_instance_policy": policy,
        "multi_instance_apps": multi_out,
        "allowed_loopback_tcp_ports": lo_tcp,
        "allowed_loopback_udp_ports": lo_udp,
        "lan_inbound_tcp_ports": lan_tcp,
        "lan_inbound_udp_ports": lan_udp,
        "auto_allow_container_lan_ports": auto_allow_container_lan,
        "auto_allow_external_services": auto_allow_external,
        "notify_blocked_services": notify_blocked,
        "terminal": term_out,
        "emergency_nic_scope": nic_scope,
    }


def validate_autostart_payload(data: dict, available_profiles) -> dict:
    """Validate structured /etc/vpnd/autostart.json mapping (app_id -> route)."""
    if not isinstance(data, dict):
        raise ValueError("Autostart payload must be a JSON object")
    if len(data) > 256:
        raise ValueError("Autostart payload exceeds maximum of 256 entries")
    allowed_routes = {"global", "direct", "offline", *set(available_profiles)}
    out = {}
    for app_id, route in sorted(data.items(), key=lambda kv: str(kv[0])):
        if not isinstance(app_id, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", app_id):
            raise ValueError(f"Invalid autostart app_id: {app_id!r}")
        if app_id in SKIP_AUTOSTART_APP_IDS:
            raise ValueError(f"Autostart app_id '{app_id}' is managed by vpnd and cannot be set")
        if not isinstance(route, str) or route not in allowed_routes:
            raise ValueError(f"Invalid autostart route '{route}' for '{app_id}'")
        out[app_id] = route
    return out


def validate_service_unit_name(name: str) -> str:
    """Validate a systemd system service unit name (<name>.service)."""
    if not isinstance(name, str):
        raise ValueError("Service unit name must be a string")
    unit = name.strip()
    if not unit:
        raise ValueError("Service unit name cannot be empty")
    if not unit.endswith(".service") and "@" not in unit and "." not in unit:
        unit = f"{unit}.service"
    if len(unit) > 128:
        raise ValueError("Service unit name exceeds maximum length of 128 characters")
    if "/" in unit or ".." in unit or any(c.isspace() or ord(c) < 32 for c in unit):
        raise ValueError(f"Invalid service unit name: {name!r}")
    if not re.fullmatch(r"[a-zA-Z0-9:_.@-]{1,120}\.service", unit):
        raise ValueError(f"Invalid systemd .service unit name: {name!r}")
    return unit


def _query_unit_aliases(unit: str) -> list[str]:
    """Query canonical Id and Names aliases from systemd for a unit."""
    aliases = [unit]
    res = _run_probe(["systemctl", "show", "-p", "Id", "-p", "Names", unit], timeout=1.5)
    if res is not None and res.returncode == 0:
        for ln in res.stdout.splitlines():
            if ln.startswith("Id="):
                val = ln[3:].strip()
                if val and val not in aliases:
                    aliases.append(val)
            elif ln.startswith("Names="):
                for tok in ln[6:].split():
                    if tok and tok not in aliases:
                        aliases.append(tok)
    return aliases


def _classify_single_unit_name(unit_l: str) -> str:
    if unit_l.startswith(VPND_INTERNAL_PREFIXES):
        return "vpnd_internal"
    if unit_l in EXTERNAL_SERVICE_EXACT or unit_l.startswith(EXTERNAL_SERVICE_PREFIXES):
        return "external_separated"
    if unit_l in PROTECTED_SERVICE_EXACT or unit_l.startswith(PROTECTED_SERVICE_PREFIXES):
        return "system_critical"
    return "controllable"


def classify_service_unit(unit: str, *, resolve_systemd: bool = True) -> str:
    """Classify a systemd unit into vpnd_internal | external_separated | system_critical | controllable."""
    norm = validate_service_unit_name(unit)
    candidates = _query_unit_aliases(norm) if resolve_systemd else [norm]
    classes = {_classify_single_unit_name(c.lower()) for c in candidates}
    for prio in ("vpnd_internal", "external_separated", "system_critical"):
        if prio in classes:
            return prio
    return "controllable"


def classify_service_unit_safe(unit: str, *, resolve_systemd: bool = False) -> str | None:
    """Classify a systemd unit without raising ValueError on escaped or invalid unit names."""
    try:
        return classify_service_unit(unit, resolve_systemd=resolve_systemd)
    except ValueError:
        return None


def is_transient_selftest_unit(unit: str) -> bool:
    """Return True for transient selftest units that must never trigger desktop alerts."""
    return str(unit or "").strip().lower().startswith(TRANSIENT_SELFTEST_PREFIXES)


def is_selftest_svc_unit(unit: str) -> bool:
    """Return True for transient selftest service units eligible for dead-history pruning."""
    return str(unit or "").strip().lower().startswith(("selftest-svc-", "vpnd-selftest-"))


def is_external_selftest_unit(unit: str) -> bool:
    """Return True for transient or synthetic selftest units excluded from external auto-allow."""
    low = str(unit or "").strip().lower()
    return is_transient_selftest_unit(low) or "selftest-" in low


def _systemd_unit_exists(unit: str) -> bool:
    """Return False when systemd confirms unit no longer exists; fail-safe True if systemd unreachable."""
    res = _run_probe(
        ["systemctl", "show", "-p", "LoadState", "-p", "FragmentPath", unit],
        timeout=2.0,
    )
    if res is None or res.returncode != 0:
        return True
    props = {}
    for ln in res.stdout.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            props[k.strip()] = v.strip()
    load_state = props.get("LoadState", "").lower()
    if load_state in ("not-found", ""):
        return False
    frag = props.get("FragmentPath", "")
    if frag and not os.path.exists(frag):
        return False
    return True


def is_alertable_blocked_service(
    unit: str,
    *,
    category: str | None = None,
    configured_policies: dict | None = None,
) -> bool:
    """Return True only for unconfigured, non-critical, non-selftest controllable services."""
    if not unit or is_transient_selftest_unit(unit):
        return False
    cls = category or classify_service_unit_safe(unit, resolve_systemd=False)
    if cls != "controllable":
        return False
    if configured_policies and unit in configured_policies:
        return False
    return True


def extract_system_service_from_cgroup(cg_rel: str) -> tuple[str, str, int] | None:
    """Extract (unit_name, service_cgroup_rel, depth) from a cgroup v2 relative path.

    Only returns system-level .service cgroups (excluding user.slice, .scope, and
    vpnd transient app/probe/master units).
    """
    clean = (cg_rel or "").strip().lstrip("/")
    if not clean:
        return None
    parts = [p for p in clean.split("/") if p]
    if not parts or parts[0] == "user.slice":
        return None
    for idx, seg in enumerate(parts):
        if seg.endswith(".service"):
            if seg.startswith(VPND_INTERNAL_PREFIXES):
                return None
            svc_cg = "/".join(parts[: idx + 1])
            return seg, svc_cg, idx + 1
    return None


def validate_service_policy_for_class(
    unit: str,
    cls: str,
    policy: str,
    allowed_policies,
) -> str:
    """Enforce allowed policy options for controllable vs external vs critical services."""
    if cls == "system_critical":
        raise ValueError(f"Service '{unit}' is {SYSTEM_CRITICAL_LABEL} and cannot be routed")
    if cls == "vpnd_internal":
        raise ValueError(f"Service '{unit}' is managed internally by vpnd")
    if not isinstance(policy, str) or policy not in allowed_policies:
        raise ValueError(f"Invalid service policy '{policy}' for '{unit}'")
    if cls == "external_separated" and policy not in ("block", "direct"):
        raise ValueError(
            f"External service '{unit}' ({SEPARATED_LABEL}) only supports 'direct' or 'block'; "
            "VPN namespace routing is not permitted"
        )
    if cls not in ("controllable", "external_separated"):
        raise ValueError(f"Service '{unit}' has unsupported classification '{cls}'")
    return policy


def validate_services_payload(
    data: dict,
    available_profiles,
    *,
    resolve_systemd: bool = True,
) -> dict:
    """Validate structured /etc/vpnd/services.json mapping (unit.service -> policy)."""
    if not isinstance(data, dict):
        raise ValueError("Services payload must be a JSON object")
    if len(data) > 256:
        raise ValueError("Services payload exceeds maximum of 256 entries")
    allowed_policies = {"block", "direct", "global", *set(available_profiles)}
    out = {}
    for raw_unit, raw_policy in sorted(data.items(), key=lambda kv: str(kv[0])):
        unit = validate_service_unit_name(raw_unit)
        cls = classify_service_unit(unit, resolve_systemd=resolve_systemd)
        out[unit] = validate_service_policy_for_class(unit, cls, raw_policy, allowed_policies)
    return out


def render_service_dropin(unit: str, policy: str, cgroup_depth: int = 2) -> str | None:
    """Render systemd drop-in 90-vpnd-route.conf content, or None to remove drop-in."""
    validate_service_unit_name(unit)
    if policy == "block":
        return None

    lines = [
        SERVICE_DROPIN_HEADER,
        "[Unit]",
        "After=vpnd.service",
        "",
        "[Service]",
    ]
    if policy == "direct":
        if cgroup_depth > 3:
            lines.append("Slice=vpndsvc.slice")
            set_name = "service_direct_cgroups"
        elif cgroup_depth == 3:
            set_name = "service_direct_cgroups_l3"
        else:
            set_name = "service_direct_cgroups"
        lines.append(f"NFTSet=cgroup:inet:app_gate:{set_name}")
        lines.append(f"BindReadOnlyPaths=-{SERVICE_DNS_BASE}/direct/resolv.conf:/etc/resolv.conf")
        lines.append(f"BindReadOnlyPaths=-{SERVICE_DNS_BASE}/direct/nsswitch.conf:/etc/nsswitch.conf")
    elif policy == "global":
        lines.append(f"NetworkNamespacePath={SERVICE_NETNS_BASE}/global")
        lines.append(f"BindReadOnlyPaths=-{SERVICE_DNS_BASE}/global/resolv.conf:/etc/resolv.conf")
        lines.append(f"BindReadOnlyPaths=-{SERVICE_DNS_BASE}/global/nsswitch.conf:/etc/nsswitch.conf")
    else:
        validate_profile_name(policy)
        lines.append(f"NetworkNamespacePath={SERVICE_NETNS_BASE}/{policy}")
        lines.append(f"BindReadOnlyPaths=-{SERVICE_DNS_BASE}/{policy}/resolv.conf:/etc/resolv.conf")
        lines.append(f"BindReadOnlyPaths=-{SERVICE_DNS_BASE}/{policy}/nsswitch.conf:/etc/nsswitch.conf")
    return "\n".join(lines) + "\n"


def _read_root_json_file(path: Path):
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0:
        raise RuntimeError(f"Untrusted or non-regular file: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def read_master_state_snapshot() -> dict:
    """Read /run/vpnd/master-state, bypass marker, and disabled NICs safely."""
    bypass_exists = False
    try:
        st_b = os.lstat(BYPASS_FILE)
        bypass_exists = stat.S_ISREG(st_b.st_mode) and st_b.st_uid == 0
    except OSError:
        bypass_exists = False

    activated = is_system_activated()
    master = {"state": "on", "reason": "boot-default"} if activated else {"state": "off", "reason": "not-activated"}
    try:
        data = _read_root_json_file(MASTER_STATE_FILE)
        if isinstance(data, dict) and data.get("state") in ("on", "off", "transitioning", "degraded"):
            master = data
        else:
            master = {"state": "degraded", "reason": "malformed master-state"}
    except FileNotFoundError:
        if BYPASS_FILE.exists():
            master = {"state": "degraded", "reason": "bypass marker present without master-state"}
    except Exception as exc:
        master = {"state": "degraded", "reason": f"unreadable master-state: {exc}"}

    pending_nics = []
    try:
        nic_data = _read_root_json_file(NIC_STATE_FILE)
        if isinstance(nic_data, dict) and isinstance(nic_data.get("interfaces"), list):
            pending_nics = sorted(set(str(x) for x in nic_data["interfaces"] if isinstance(x, str) and x))
    except FileNotFoundError:
        pass
    except Exception:
        pass

    return {
        "master_state": master,
        "system_activated": activated,
        "bypass_exists": bypass_exists,
        "pending_disabled_nics": pending_nics,
    }


def check_systemd_version() -> int:
    out = run_cmd(["systemctl", "--version"]).stdout.splitlines()[0]
    m = re.search(r"systemd\s+(\d+)", out)
    if not m:
        raise RuntimeError(f"Cannot parse systemd version: {out}")
    ver = int(m.group(1))
    if ver < 255:
        raise RuntimeError(f"systemd >= 255 required for NFTSet=, found {ver}")
    return ver


def _norm_nft_rule(rule: str) -> str:
    s = re.sub(r"\bcounter\s+packets\s+\d+\s+bytes\s+\d+\s*", "", rule.strip())
    return re.sub(r"\s+", " ", s).strip()


def _parse_braced_set(raw_inner: str):
    return {x.strip() for x in raw_inner.split(",") if x.strip()}


def _parse_nft_endpoint_set(s_obj: dict, version: int):
    out = set()
    for e in s_obj.get("elem", []):
        val = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
        if not isinstance(val, dict) or "concat" not in val or len(val["concat"]) != 2:
            raise RuntimeError(f"Unauthorized element format in '{s_obj.get('name')}': {val}")
        raw_ip, raw_port = val["concat"]
        ip_obj = ipaddress.ip_address(str(raw_ip))
        if ip_obj.version != version or not isinstance(raw_port, int):
            raise RuntimeError(f"Invalid endpoint element in '{s_obj.get('name')}': {val}")
        out.add((str(ip_obj), int(raw_port)))
    return out


def _parse_nft_port_set(s_obj: dict):
    out = set()
    for e in s_obj.get("elem", []):
        val = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
        if not isinstance(val, int):
            raise RuntimeError(f"Unauthorized port element in '{s_obj.get('name')}': {val}")
        out.add(val)
    return out


def _parse_nft_port_interval_set(s_obj: dict) -> tuple[tuple[int, int], ...]:
    """Parse nftables interval port set JSON elements (ints or {range:[lo,hi]}) canonically."""
    intervals: list[tuple[int, int]] = []
    for e in s_obj.get("elem", []):
        val = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
        if isinstance(val, int) and 1 <= val <= 65535:
            intervals.append((val, val))
        elif (
            isinstance(val, dict)
            and isinstance(val.get("range"), list)
            and len(val["range"]) == 2
            and all(isinstance(p, int) and 1 <= p <= 65535 for p in val["range"])
            and val["range"][0] <= val["range"][1]
        ):
            intervals.append((val["range"][0], val["range"][1]))
        else:
            raise RuntimeError(f"Unauthorized interval element in '{s_obj.get('name')}': {val}")
    return _normalize_port_intervals(intervals)


class VPNDaemon:
    def __init__(self):
        self.lock = threading.RLock()
        self.started_monotonic = time.monotonic()
        self.systemd_version = None
        self.config = self._load_config()
        self.state = self._load_state()
        self.profiles = {}
        self.profile_errors = []
        self.netns_meta = self._load_netns_meta()
        self.current_profile_ns = {}
        self.active_units = {}
        self.service_policies = self._load_service_policies()
        self._service_history_dirty = False
        self._service_history_new = False
        self.service_history = self._load_service_history()
        self._last_history_flush = 0.0
        self._stop_r = None
        self._stop_w = None
        self._ebpf_last_counts = {}
        self._ebpf_ringbuf_counts = {}
        self._ebpf_last_rb_synced = {}
        self._cgroup_inode_cache = {}
        self._unit_alias_cache = {}
        self._ebpf_monitor = None
        self._ebpf_active = False
        self._ebpf_error = None
        self._blocked_alert_seq = 0
        self._session_blocked_alerts = {}
        self._ns_created_monotonic = {}
        self._wg_tx_tracker = {}
        self._last_wg_dump_ok = {}
        self._last_netlink_refresh_monotonic = 0.0
        self.external_services_observed = set()
        self.dns_gen = self._init_dns_gen_counter()
        self.direct_cgroup_level = None
        self.resolv_mode = None
        self.resolv_target = None
        self.dns_probe_cache = (None, 0.0)
        self.dns_probe_order_cache = (None, [])
        self._pinned_dns_gens = {}
        self.dbus_proxies = {}
        self.sets_initialized = False
        self.last_tamper_event = None
        self.running = True

    def _load_config(self):
        defaults = {
            **CONFIG_DEFAULTS,
            "multi_instance_apps": list(DEFAULT_MULTI_INSTANCE),
            "direct_dns": list(CONFIG_DEFAULTS["direct_dns"]),
            "allowed_loopback_tcp_ports": [],
            "allowed_loopback_udp_ports": [],
        }
        if CFG_FILE.exists():
            data = json.loads(CFG_FILE.read_text())
            return {**defaults, **data}
        return defaults

    def _load_state(self):
        if STATE_FILE.exists():
            data = json.loads(STATE_FILE.read_text())
            st = {**DEFAULT_STATE, **data}
            if st["follow_global"]:
                st["always_open_picker"] = False
            return st
        return dict(DEFAULT_STATE)

    def _save_state(self):
        if self.state["follow_global"]:
            self.state["always_open_picker"] = False
        tmp = STATE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=2))
        os.chmod(tmp, 0o640)
        tmp.replace(STATE_FILE)

    def _load_service_policies(self) -> dict:
        if SERVICES_FILE.exists():
            try:
                raw = json.loads(SERVICES_FILE.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    out = {}
                    for k, v in raw.items():
                        try:
                            unit = validate_service_unit_name(str(k))
                            cls = classify_service_unit(unit, resolve_systemd=False)
                            if cls == "controllable" and isinstance(v, str):
                                out[unit] = v
                            elif cls == "external_separated" and isinstance(v, str) and v in ("block", "direct"):
                                out[unit] = v
                        except Exception:
                            continue
                    return out
            except Exception:
                pass
        return {}

    def _load_service_history(self) -> dict:
        if SERVICE_HISTORY_FILE.exists():
            try:
                raw = json.loads(SERVICE_HISTORY_FILE.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("services"), dict):
                    out = {}
                    pruned = False
                    for unit, entry in raw["services"].items():
                        if isinstance(unit, str) and isinstance(entry, dict):
                            if is_selftest_svc_unit(unit) and not _systemd_unit_exists(unit):
                                pruned = True
                                continue
                            out[unit] = dict(entry)
                    if pruned:
                        self._service_history_dirty = True
                    return out
            except Exception as exc:
                print(
                    f"[vpnd] Failed to load service history from {SERVICE_HISTORY_FILE}: {exc}",
                    flush=True,
                )
        return {}

    def _prune_dead_selftest_services(self) -> list[str]:
        pruned: list[str] = []
        with self.lock:
            for unit in list(self.service_history.keys()):
                if is_selftest_svc_unit(unit) and not _systemd_unit_exists(unit):
                    self.service_history.pop(unit, None)
                    pruned.append(unit)
            alerts = getattr(self, "_session_blocked_alerts", None)
            if isinstance(alerts, dict):
                for unit in pruned:
                    alerts.pop(unit, None)
            if pruned:
                self._service_history_dirty = True
        return pruned

    def _save_service_history(self, force: bool = False) -> None:
        with self.lock:
            if not force and not self._service_history_dirty:
                return
            if len(self.service_history) > MAX_SERVICE_HISTORY_ENTRIES:
                # Keep configured services and System Critical entries first, then most recently seen
                ranked = sorted(
                    self.service_history.items(),
                    key=lambda kv: (
                        kv[0] in self.service_policies or kv[1].get("category") == "system_critical",
                        int(kv[1].get("last_seen", 0)),
                        int(kv[1].get("allowed_attempts", 0)) + int(kv[1].get("blocked_attempts", 0)),
                    ),
                    reverse=True,
                )[:MAX_SERVICE_HISTORY_ENTRIES]
                self.service_history = dict(ranked)
            payload = json.dumps({"version": 1, "services": self.service_history}, indent=2, sort_keys=True) + "\n"
            self._service_history_dirty = False
            self._service_history_new = False
            self._last_history_flush = time.monotonic()

        try:
            SERVICE_HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(SERVICE_HISTORY_FILE.parent, 0o755)
            if SERVICE_HISTORY_FILE.exists():
                try:
                    if SERVICE_HISTORY_FILE.read_text(encoding="utf-8") == payload:
                        return
                except OSError:
                    pass
            tmp = SERVICE_HISTORY_FILE.with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o640)
            tmp.replace(SERVICE_HISTORY_FILE)
            try:
                dfd = os.open(str(SERVICE_HISTORY_FILE.parent), os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            except OSError:
                pass
        except OSError as exc:
            with self.lock:
                self._service_history_dirty = True
            print(
                f"[vpnd] Failed to persist service history to {SERVICE_HISTORY_FILE}: {exc}",
                flush=True,
            )

    def _load_netns_meta(self):
        if NETNS_META_FILE.exists():
            try:
                return json.loads(NETNS_META_FILE.read_text())
            except Exception:
                return {}
        return {}

    def _save_netns_meta(self):
        RUN_DIR.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.netns_meta, indent=2)
        if NETNS_META_FILE.exists():
            try:
                if NETNS_META_FILE.read_text(encoding="utf-8") == payload:
                    return
            except OSError:
                pass
        tmp = NETNS_META_FILE.with_suffix(".tmp")
        tmp.write_text(payload)
        os.chmod(tmp, 0o600)
        tmp.replace(NETNS_META_FILE)

    def _init_dns_gen_counter(self) -> int:
        mx = 0
        if DNS_BASE.exists():
            for d in DNS_BASE.glob("gen-*"):
                m = re.match(r"^gen-(\d+)$", d.name)
                if m:
                    mx = max(mx, int(m.group(1)))
        return mx

    def _extract_chain_rules(self, chain_name: str):
        res = run_cmd(["nft", "list", "chain", "inet", "app_gate", chain_name], check=False)
        if res.returncode != 0:
            raise RuntimeError(f"Cannot read chain '{chain_name}'")
        rules = []
        in_chain = False
        for raw in res.stdout.splitlines():
            s = raw.strip()
            if s == f"chain {chain_name} {{":
                in_chain = True
                continue
            if not in_chain:
                continue
            if s == "}":
                break
            if s.startswith("type filter hook "):
                continue
            if s:
                rules.append(s)
        return rules

    def _compute_expected_sets(self):
        v4 = set()
        v6 = set()
        existing = self._list_netns()
        for prof in self.profiles.values():
            for ip, port in prof.get("endpoints_v4", []):
                v4.add((str(ipaddress.ip_address(ip)), int(port)))
            for ip, port in prof.get("endpoints_v6", []):
                v6.add((str(ipaddress.ip_address(ip)), int(port)))
        for ns, meta in self.netns_meta.items():
            if ns not in existing:
                continue
            for ip, port in meta.get("endpoints_v4", []):
                v4.add((str(ipaddress.ip_address(ip)), int(port)))
            for ip, port in meta.get("endpoints_v6", []):
                v6.add((str(ipaddress.ip_address(ip)), int(port)))
        lo_tcp = {int(x) for x in self.config.get("allowed_loopback_tcp_ports", [])}
        lo_udp = {int(x) for x in self.config.get("allowed_loopback_udp_ports", [])}
        return v4, v6, lo_tcp, lo_udp

    def _compute_expected_lan_sets(self) -> tuple[tuple[tuple[int, int], ...], tuple[tuple[int, int], ...]]:
        """Compute canonical merged port intervals expected in @lan_inbound_tcp/udp_ports."""
        lan_tcp_raw = list(self.config.get("lan_inbound_tcp_ports", []))
        lan_udp_raw = list(self.config.get("lan_inbound_udp_ports", []))
        if self.config.get("auto_allow_container_lan_ports"):
            ct_tcp, ct_udp = self._get_running_container_lan_ports()
            lan_tcp_raw.extend(ct_tcp)
            lan_udp_raw.extend(ct_udp)
        tcp_iv = _normalize_port_intervals([_parse_port_spec(x, "lan_inbound_tcp_ports") for x in lan_tcp_raw])
        udp_iv = _normalize_port_intervals([_parse_port_spec(x, "lan_inbound_udp_ports") for x in lan_udp_raw])
        return tcp_iv, udp_iv

    def _sync_lan_inbound_sets(self):
        """Reconcile only @lan_inbound_tcp_ports and @lan_inbound_udp_ports in app_gate."""
        lan_tcp, lan_udp = self._compute_expected_lan_sets()
        script = [
            "flush set inet app_gate lan_inbound_tcp_ports",
            "flush set inet app_gate lan_inbound_udp_ports",
        ]
        if lan_tcp:
            elems = ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in lan_tcp)
            script.append(f"add element inet app_gate lan_inbound_tcp_ports {{ {elems} }}")
        if lan_udp:
            elems = ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in lan_udp)
            script.append(f"add element inet app_gate lan_inbound_udp_ports {{ {elems} }}")
        run_cmd(["nft", "-f", "-"], input_text="\n".join(script) + "\n")

    def verify_firewall_integrity(self, check_sets: bool = True) -> int:
        if check_sets and not self.sets_initialized:
            raise RuntimeError("Firewall sets not initialized (daemon in startup/recovery)")
        res = run_cmd(["nft", "-n", "-j", "list", "table", "inet", "app_gate"], check=False)
        if res.returncode != 0:
            raise RuntimeError("Firewall table 'inet app_gate' is missing")
        data = json.loads(res.stdout)
        chains = {}
        sets = {}
        for item in data.get("nftables", []):
            if "chain" in item:
                c = item["chain"]
                chains[c["name"]] = c
            elif "set" in item:
                s = item["set"]
                sets[s["name"]] = s

        for cname in ("input", "forward", "output"):
            c = chains.get(cname)
            if not c or c.get("hook") != cname or c.get("policy") != "drop":
                raise RuntimeError(f"Chain '{cname}' missing or does not have policy drop")

        if "direct_cgroups" not in sets or sets["direct_cgroups"].get("type") != "cgroupsv2":
            raise RuntimeError("Set 'direct_cgroups' (type cgroupsv2) missing")
        for cg_set in ("service_direct_cgroups", "service_direct_cgroups_l3"):
            if cg_set not in sets or sets[cg_set].get("type") != "cgroupsv2":
                raise RuntimeError(f"Set '{cg_set}' (type cgroupsv2) missing")
        for sname in (
            "wg_endpoints_v4",
            "wg_endpoints_v6",
            "lo_tcp_ports",
            "lo_udp_ports",
            "lan_inbound_tcp_ports",
            "lan_inbound_udp_ports",
        ):
            if sname not in sets:
                raise RuntimeError(f"Set '{sname}' missing")

        allowed_fwd_rules = {
            "ct state established,related accept",
            *(f'iifname "{ifn}" accept' for ifn in ALLOWED_FWD_BRIDGE_IFACES),
            *(f'oifname "{ifn}" accept' for ifn in ALLOWED_FWD_BRIDGE_IFACES),
        }
        fwd_seen = set()
        for raw in self._extract_chain_rules("forward"):
            norm = _norm_nft_rule(raw)
            if norm not in allowed_fwd_rules:
                raise RuntimeError(f"Unauthorized rule(s) in forward chain: {raw}")
            if norm in fwd_seen:
                raise RuntimeError(f"Duplicate rule in forward chain: {raw}")
            fwd_seen.add(norm)

        in_seen = set()
        for raw in self._extract_chain_rules("input"):
            norm = _norm_nft_rule(raw)
            if norm in (
                'iifname "lo" accept',
                "ct state established,related accept",
                "udp sport 67 udp dport 68 accept",
                "udp sport 547 udp dport 546 accept",
                *(f'iifname "{ifn}" accept' for ifn in ALLOWED_IN_BRIDGE_MESH_IFACES),
            ):
                key = norm
            else:
                m_i4 = re.fullmatch(r"ip protocol icmp icmp type \{([^}]+)\} accept", norm)
                m_i6 = re.fullmatch(r"ip6 nexthdr ipv6-icmp icmpv6 type \{([^}]+)\} accept", norm)
                m_lan4 = re.fullmatch(
                    r"ip saddr \{([^}]+)\} (tcp|udp) dport @lan_inbound_(tcp|udp)_ports accept",
                    norm,
                )
                m_lan6 = re.fullmatch(
                    r"ip6 saddr \{([^}]+)\} (tcp|udp) dport @lan_inbound_(tcp|udp)_ports accept",
                    norm,
                )
                if m_i4 and _parse_braced_set(m_i4.group(1)).issubset(ALLOWED_IN_ICMP):
                    key = "in_icmp4"
                elif m_i6 and _parse_braced_set(m_i6.group(1)).issubset(ALLOWED_IN_ICMPV6):
                    key = "in_icmp6"
                elif (
                    m_lan4
                    and m_lan4.group(2) == m_lan4.group(3)
                    and _parse_braced_set(m_lan4.group(1))
                    and _parse_braced_set(m_lan4.group(1)).issubset(ALLOWED_IN_LAN_V4)
                ):
                    key = f"in_lan4_{m_lan4.group(2)}"
                elif (
                    m_lan6
                    and m_lan6.group(2) == m_lan6.group(3)
                    and _parse_braced_set(m_lan6.group(1))
                    and _parse_braced_set(m_lan6.group(1)).issubset(ALLOWED_IN_LAN_V6)
                ):
                    key = f"in_lan6_{m_lan6.group(2)}"
                else:
                    raise RuntimeError(f"Unauthorized rule in input chain: {raw}")
            if key in in_seen:
                raise RuntimeError(f"Duplicate rule in input chain: {raw}")
            in_seen.add(key)

        out_rules = self._extract_chain_rules("output")
        if not out_rules:
            raise RuntimeError("Output chain has no rules")

        out_seen = set()
        level = None
        reject_idx = None

        for idx, raw in enumerate(out_rules):
            norm = _norm_nft_rule(raw)
            if norm in (
                "udp sport 68 udp dport 67 accept",
                "udp sport 546 udp dport 547 accept",
            ):
                key = norm
            elif norm == 'oifname "lo" tcp dport @lo_tcp_ports accept':
                key = "lo_tcp"
            elif norm == 'oifname "lo" udp dport @lo_udp_ports accept':
                key = "lo_udp"
            elif re.fullmatch(r'oifname "lo" (?:ip protocol icmp )?icmp type destination-unreachable accept', norm):
                key = "lo_icmp4"
            elif re.fullmatch(r'oifname "lo" (?:ip6 nexthdr ipv6-icmp )?icmpv6 type destination-unreachable accept', norm):
                key = "lo_icmp6"
            elif re.fullmatch(r"ip6 nexthdr ipv6-icmp icmpv6 type \{([^}]+)\} accept", norm):
                m = re.fullmatch(r"ip6 nexthdr ipv6-icmp icmpv6 type \{([^}]+)\} accept", norm)
                types = _parse_braced_set(m.group(1))
                if not types or not types.issubset(ALLOWED_OUT_ICMPV6):
                    raise RuntimeError(f"Unauthorized ICMPv6 types in output chain: {raw}")
                key = "out_icmp6"
            elif re.fullmatch(r"meta mark 0x0*ca6c ip daddr \. udp dport @wg_endpoints_v4 accept", norm):
                key = "wg_v4"
            elif re.fullmatch(r"meta mark 0x0*ca6c ip6 daddr \. udp dport @wg_endpoints_v6 accept", norm):
                key = "wg_v6"
            elif re.fullmatch(r"socket cgroupv2 level (\d+) @direct_cgroups accept", norm):
                m = re.fullmatch(r"socket cgroupv2 level (\d+) @direct_cgroups accept", norm)
                level = int(m.group(1))
                key = "direct_cgroup"
            elif re.fullmatch(r"socket cgroupv2 level 2 @service_direct_cgroups accept", norm):
                key = "service_direct_l2"
            elif re.fullmatch(r"socket cgroupv2 level 3 @service_direct_cgroups_l3 accept", norm):
                key = "service_direct_l3"
            elif re.fullmatch(r"reject with icmpx(?: type)? admin-prohibited", norm):
                reject_idx = idx
                key = "reject_tail"
            else:
                raise RuntimeError(f"Unauthorized rule in output chain: {raw}")

            if key in out_seen:
                raise RuntimeError(f"Duplicate rule in output chain: {raw}")
            out_seen.add(key)

        for req_key in (
            "lo_tcp",
            "lo_udp",
            "wg_v4",
            "wg_v6",
            "direct_cgroup",
            "service_direct_l2",
            "service_direct_l3",
            "reject_tail",
        ):
            if req_key not in out_seen:
                raise RuntimeError(f"Required rule '{req_key}' missing in output chain")

        if reject_idx != len(out_rules) - 1:
            raise RuntimeError("Output chain reject rule must be the final rule")

        if check_sets:
            exp_v4, exp_v6, exp_lo_tcp, exp_lo_udp = self._compute_expected_sets()
            exp_lan_tcp, exp_lan_udp = self._compute_expected_lan_sets()
            act_v4 = _parse_nft_endpoint_set(sets["wg_endpoints_v4"], 4)
            act_v6 = _parse_nft_endpoint_set(sets["wg_endpoints_v6"], 6)
            act_lo_tcp = _parse_nft_port_set(sets["lo_tcp_ports"])
            act_lo_udp = _parse_nft_port_set(sets["lo_udp_ports"])
            act_lan_tcp = _parse_nft_port_interval_set(sets["lan_inbound_tcp_ports"])
            act_lan_udp = _parse_nft_port_interval_set(sets["lan_inbound_udp_ports"])
            if act_v4 != exp_v4:
                raise RuntimeError(f"Set 'wg_endpoints_v4' mismatch: actual={sorted(act_v4)} expected={sorted(exp_v4)}")
            if act_v6 != exp_v6:
                raise RuntimeError(f"Set 'wg_endpoints_v6' mismatch: actual={sorted(act_v6)} expected={sorted(exp_v6)}")
            if act_lo_tcp != exp_lo_tcp:
                raise RuntimeError(f"Set 'lo_tcp_ports' mismatch: actual={sorted(act_lo_tcp)} expected={sorted(exp_lo_tcp)}")
            if act_lo_udp != exp_lo_udp:
                raise RuntimeError(f"Set 'lo_udp_ports' mismatch: actual={sorted(act_lo_udp)} expected={sorted(exp_lo_udp)}")
            if act_lan_tcp != exp_lan_tcp:
                raise RuntimeError(
                    f"Set 'lan_inbound_tcp_ports' mismatch: actual={sorted(act_lan_tcp)} expected={sorted(exp_lan_tcp)}"
                )
            if act_lan_udp != exp_lan_udp:
                raise RuntimeError(
                    f"Set 'lan_inbound_udp_ports' mismatch: actual={sorted(act_lan_udp)} expected={sorted(exp_lan_udp)}"
                )
            auth_paths, auth_inos = self._get_authorized_direct_cgroups()
            unauth_cg = []
            for e in sets["direct_cgroups"].get("elem", []):
                val = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
                val_str = str(val).lstrip("/")
                if val_str not in auth_paths and val_str not in auth_inos:
                    unauth_cg.append(val_str)
            if unauth_cg:
                raise RuntimeError(f"Unauthorized @direct_cgroups entry detected: {sorted(unauth_cg)}")

            auth_l2_p, auth_l2_i, auth_l3_p, auth_l3_i = self._get_authorized_service_direct_cgroups()
            for set_name, apaths, ainos in (
                ("service_direct_cgroups", auth_l2_p, auth_l2_i),
                ("service_direct_cgroups_l3", auth_l3_p, auth_l3_i),
            ):
                unauth_svc = []
                for e in sets[set_name].get("elem", []):
                    val = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
                    val_str = str(val).lstrip("/")
                    if val_str not in apaths and val_str not in ainos:
                        unauth_svc.append(val_str)
                if unauth_svc:
                    raise RuntimeError(f"Unauthorized @{set_name} entry detected: {sorted(unauth_svc)}")

        self.direct_cgroup_level = level
        return level

    def inspect_resolv_target(self):
        p = Path("/etc/resolv.conf")
        if not p.exists() and not p.is_symlink():
            self.resolv_mode = "unsupported"
            self.resolv_target = None
            return
        try:
            real = os.path.realpath(str(p))
        except OSError:
            self.resolv_mode = "unsupported"
            self.resolv_target = None
            return
        if not os.path.exists(real):
            self.resolv_mode = "unsupported"
            self.resolv_target = real
            return
        for d in SUPPORTED_RESOLV_DIRS:
            if real == d or real.startswith(d + "/"):
                self.resolv_mode = "dir"
                self.resolv_target = real
                return
        if real in SUPPORTED_RESOLV_STATIC:
            self.resolv_mode = "file"
            self.resolv_target = real
            return
        self.resolv_mode = "unsupported"
        self.resolv_target = real

    def _ensure_dir_mirror(self, real_dir: str) -> Path:
        MIRROR_BASE.mkdir(parents=True, exist_ok=True)
        os.chmod(MIRROR_BASE, 0o755)
        mirror_name = real_dir.strip("/").replace("/", "_")
        mirror_dir = MIRROR_BASE / mirror_name
        mirror_dir.mkdir(parents=True, exist_ok=True)
        need_mount = True
        if os.path.ismount(mirror_dir):
            try:
                s_src = os.stat(real_dir)
                s_dst = os.stat(mirror_dir)
                if (s_src.st_dev, s_src.st_ino) == (s_dst.st_dev, s_dst.st_ino):
                    need_mount = False
                else:
                    run_cmd(["umount", "-l", str(mirror_dir)], check=False)
            except OSError:
                run_cmd(["umount", "-l", str(mirror_dir)], check=False)
        if need_mount:
            run_cmd(["mount", "--bind", real_dir, str(mirror_dir)])
            run_cmd(["mount", "--make-private", str(mirror_dir)], check=False)
        return mirror_dir

    def _cleanup_unused_dir_mirrors(self, has_active_direct: bool):
        if not MIRROR_BASE.exists():
            return
        keep_name = None
        if has_active_direct and self.resolv_mode == "dir" and self.resolv_target:
            keep_name = os.path.dirname(self.resolv_target).strip("/").replace("/", "_")
        for m in list(MIRROR_BASE.iterdir()):
            if m.name == keep_name:
                continue
            if os.path.ismount(m):
                run_cmd(["umount", "-l", str(m)], check=False)
            try:
                m.rmdir()
            except OSError:
                pass

    def _check_direct_dns_reachability(self, servers):
        key = tuple(servers)
        now = time.time()
        cached_key, ok_until = self.dns_probe_cache
        if cached_key == key and now < ok_until:
            ord_key, cached_ordered = self.dns_probe_order_cache
            if ord_key == key and cached_ordered:
                return list(cached_ordered)
            return list(servers)

        routable = []
        for s in servers:
            r = run_cmd(["ip", "route", "get", s], check=False)
            if r.returncode == 0:
                routable.append(s)
        if not routable:
            raise RuntimeError(f"No kernel route to any configured direct_dns server: {servers}")

        tag = uuid.uuid4().hex[:8]
        probe = run_cmd([
            "systemd-run", "--system", "--wait", "--pipe", "--collect", "--quiet",
            "--slice=vpnddirect.slice",
            f"--unit=vpnd-dnsprobe-{tag}.service",
            "-p", "Type=exec",
            "-p", "NFTSet=cgroup:inet:app_gate:direct_cgroups",
            "--", "/usr/bin/python3", "-c", DNS_PROBE_SCRIPT, *routable,
        ], check=False, input_text="", timeout=10)
        if probe.returncode != 0:
            self.dns_probe_cache = (None, 0.0)
            self.dns_probe_order_cache = (None, [])
            raise RuntimeError(f"Direct DNS reachability check failed for {routable}")
        responsive = {ln.strip() for ln in (probe.stdout or "").splitlines() if ln.strip()}
        if responsive:
            ordered = [s for s in servers if s in responsive] + [s for s in servers if s not in responsive]
        else:
            ordered = list(servers)
        self.dns_probe_cache = (key, now + 60.0)
        self.dns_probe_order_cache = (key, ordered)
        return ordered

    def prepare_direct_dns_generation(self):
        self.inspect_resolv_target()
        if self.resolv_mode == "unsupported":
            raise RuntimeError(
                f"Unsupported /etc/resolv.conf target ({self.resolv_target}); refusing Direct launch (fail-closed)."
            )
        servers = [s.strip() for s in self.config.get("direct_dns", []) if s.strip()]
        if not servers:
            raise RuntimeError("No direct_dns servers configured in /etc/vpnd/config.json")
        for s in servers:
            ip = ipaddress.ip_address(s)
            if ip.is_loopback:
                raise RuntimeError(f"Loopback DNS {s} forbidden for Direct units")

        ordered_servers = self._check_direct_dns_reachability(servers) or servers

        DNS_BASE.mkdir(parents=True, exist_ok=True)
        os.chmod(DNS_BASE, 0o755)
        self.dns_gen = max(self.dns_gen, self._init_dns_gen_counter()) + 1
        gen_name = f"gen-{self.dns_gen}"
        gen_dir = DNS_BASE / gen_name
        tmp_dir = Path(tempfile.mkdtemp(prefix="gen-tmp-", dir=DNS_BASE))

        resolv_body = "".join(f"nameserver {s}\n" for s in ordered_servers)
        orig_nss = Path("/etc/nsswitch.conf")
        if orig_nss.exists():
            nss_lines = []
            replaced_hosts = False
            for line in orig_nss.read_text(errors="ignore").splitlines():
                if re.match(r"^\s*hosts\s*:", line):
                    nss_lines.append("hosts: files dns")
                    replaced_hosts = True
                else:
                    nss_lines.append(line)
            if not replaced_hosts:
                nss_lines.append("hosts: files dns")
            nss_body = "\n".join(nss_lines) + "\n"
        else:
            nss_body = "passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\nshadow: files systemd\nhosts: files dns\n"

        target_name = os.path.basename(self.resolv_target)
        r_file = tmp_dir / target_name
        r_file.write_text(resolv_body)
        os.chmod(r_file, 0o644)
        if target_name != "resolv.conf":
            r_std = tmp_dir / "resolv.conf"
            r_std.write_text(resolv_body)
            os.chmod(r_std, 0o644)

        n_file = tmp_dir / "nsswitch.conf"
        n_file.write_text(nss_body)
        os.chmod(n_file, 0o644)

        dns_binds = []
        if self.resolv_mode == "dir":
            real_dir = os.path.dirname(self.resolv_target)
            mirror_dir = self._ensure_dir_mirror(real_dir)
            dns_binds.append(f"{gen_dir}:{real_dir}")
            masked = RESOLV_MASKED_NAMES | {target_name, "nsswitch.conf"}
            try:
                for entry in sorted(Path(real_dir).iterdir(), key=lambda x: x.name):
                    if entry.name in masked or entry.name.startswith(".") or entry.name.startswith("io.systemd.Resolve"):
                        continue
                    placeholder = tmp_dir / entry.name
                    if entry.is_symlink():
                        try:
                            os.symlink(os.readlink(entry), placeholder)
                        except OSError:
                            pass
                    elif entry.is_dir():
                        placeholder.mkdir(exist_ok=True)
                        dns_binds.append(f"{mirror_dir / entry.name}:{real_dir}/{entry.name}")
                    else:
                        placeholder.touch()
                        dns_binds.append(f"{mirror_dir / entry.name}:{real_dir}/{entry.name}")
            except OSError:
                pass
        else:
            dns_binds.append(f"{gen_dir / target_name}:{self.resolv_target}")

        os.chmod(tmp_dir, 0o755)
        tmp_dir.replace(gen_dir)

        if not (gen_dir / target_name).read_text().strip():
            raise RuntimeError("DNS generation validation failed")

        nss_bind = f"{gen_dir / 'nsswitch.conf'}:/etc/nsswitch.conf"
        return gen_name, gen_dir, dns_binds, nss_bind

    def _parse_wg_conf(self, path: Path):
        try:
            text = path.read_text(encoding="utf-8")
        except Exception as exc:
            raise ValueError(redact_secrets(f"{path}: cannot read profile: {exc}")) from exc
        return parse_wg_conf_text(path.stem, text, strict=False, path_label=str(path))

    def _list_netns(self):
        out = run_cmd(["ip", "netns", "list"], check=False).stdout
        return {line.split()[0] for line in out.splitlines() if line.strip()}

    def _netns_has_pids(self, ns: str) -> bool:
        out = run_cmd(["ip", "netns", "pids", ns], check=False).stdout.strip()
        return bool(out)

    def _ensure_offline_netns(self):
        ns = "ns-offline"
        if ns not in self._list_netns():
            run_cmd(["ip", "netns", "add", ns])
        run_cmd(["ip", "-n", ns, "link", "set", "lo", "up"])
        d = NETNS_ETC / ns
        d.mkdir(parents=True, exist_ok=True)
        (d / "resolv.conf").write_text("# No Internet\n")
        (d / "nsswitch.conf").write_text("hosts: files\n")

    def _create_profile_netns_gen(self, prof, gen: int) -> str:
        name = prof["name"]
        ns = f"ns-{name}-g{gen}"
        if ns in self._list_netns():
            run_cmd(["ip", "netns", "del", ns], check=False)
        run_cmd(["ip", "netns", "add", ns])
        run_cmd(["ip", "-n", ns, "link", "set", "lo", "up"])

        tmp_if = f"wgt{uuid.uuid4().hex[:6]}"
        run_cmd(["ip", "link", "add", tmp_if, "type", "wireguard"])
        run_cmd(["ip", "link", "set", tmp_if, "netns", ns])
        run_cmd(["ip", "-n", ns, "link", "set", tmp_if, "name", "wg0"])

        with tempfile.NamedTemporaryFile("w", delete=False, dir=RUN_DIR) as tf:
            tf.write(prof["stripped"])
            os.chmod(tf.name, 0o600)
            tmp_cfg = tf.name
        try:
            run_cmd(["ip", "netns", "exec", ns, "wg", "setconf", "wg0", tmp_cfg])
        finally:
            os.unlink(tmp_cfg)

        has_v4 = False
        has_v6 = False
        for addr in prof["addresses"]:
            net = ipaddress.ip_interface(addr)
            run_cmd(["ip", "-n", ns, "addr", "add", addr, "dev", "wg0"])
            if net.version == 4:
                has_v4 = True
            else:
                has_v6 = True

        run_cmd(["ip", "-n", ns, "link", "set", "wg0", "mtu", str(prof["mtu"]), "up"])
        if has_v4:
            run_cmd(["ip", "-n", ns, "route", "replace", "default", "dev", "wg0"])
        if has_v6:
            run_cmd(["ip", "-n", ns, "-6", "route", "replace", "default", "dev", "wg0"])
        else:
            run_cmd(["ip", "-n", ns, "-6", "route", "replace", "blackhole", "default"], check=False)

        d = NETNS_ETC / ns
        d.mkdir(parents=True, exist_ok=True)
        (d / "resolv.conf").write_text("".join(f"nameserver {x}\n" for x in prof["dns"]))
        (d / "nsswitch.conf").write_text(
            "passwd: files systemd\ngroup: files systemd\nhosts: files dns\n"
        )

        self.netns_meta[ns] = {
            "profile": name,
            "gen": gen,
            "hash": prof["hash"],
            "created_ts": int(time.time()),
            "addresses": prof["addresses"],
            "dns": prof["dns"],
            "endpoints_v4": prof["endpoints_v4"],
            "endpoints_v6": prof["endpoints_v6"],
            "peers": prof["peers"],
        }
        ns_created_map = getattr(self, "_ns_created_monotonic", None)
        if ns_created_map is None:
            ns_created_map = {}
            self._ns_created_monotonic = ns_created_map
        ns_created_map[ns] = time.monotonic()
        tx_tracker = getattr(self, "_wg_tx_tracker", None)
        if tx_tracker is not None:
            tx_tracker.pop(ns, None)
        self._save_netns_meta()
        return ns

    def _ensure_nft_endpoints(self):
        v4, v6, lo_tcp, lo_udp = self._compute_expected_sets()
        lan_tcp, lan_udp = self._compute_expected_lan_sets()
        script = [
            "flush set inet app_gate wg_endpoints_v4",
            "flush set inet app_gate wg_endpoints_v6",
            "flush set inet app_gate lo_tcp_ports",
            "flush set inet app_gate lo_udp_ports",
            "flush set inet app_gate lan_inbound_tcp_ports",
            "flush set inet app_gate lan_inbound_udp_ports",
        ]
        if v4:
            elems = ", ".join(f"{ip} . {port}" for ip, port in sorted(v4))
            script.append(f"add element inet app_gate wg_endpoints_v4 {{ {elems} }}")
        if v6:
            elems = ", ".join(f"{ip} . {port}" for ip, port in sorted(v6))
            script.append(f"add element inet app_gate wg_endpoints_v6 {{ {elems} }}")
        if lo_tcp:
            elems = ", ".join(str(p) for p in sorted(lo_tcp))
            script.append(f"add element inet app_gate lo_tcp_ports {{ {elems} }}")
        if lo_udp:
            elems = ", ".join(str(p) for p in sorted(lo_udp))
            script.append(f"add element inet app_gate lo_udp_ports {{ {elems} }}")
        if lan_tcp:
            elems = ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in lan_tcp)
            script.append(f"add element inet app_gate lan_inbound_tcp_ports {{ {elems} }}")
        if lan_udp:
            elems = ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in lan_udp)
            script.append(f"add element inet app_gate lan_inbound_udp_ports {{ {elems} }}")
        run_cmd(["nft", "-f", "-"], input_text="\n".join(script) + "\n")

    def _cleanup_unused_vpn_netns(self) -> bool:
        existing = self._list_netns()
        active_unit_ns = {m.get("ns") for m in self.active_units.values() if m.get("ns")}
        current_ns_set = set(self.current_profile_ns.values())
        deleted_any = False

        for ns in list(existing):
            if ns == "ns-offline" or not re.match(r"^ns-[a-zA-Z0-9_-]+-g\d+$", ns):
                continue
            if ns in current_ns_set or ns in active_unit_ns:
                continue
            if self._netns_has_pids(ns):
                continue
            run_cmd(["ip", "netns", "del", ns], check=False)
            shutil.rmtree(NETNS_ETC / ns, ignore_errors=True)
            self.netns_meta.pop(ns, None)
            deleted_any = True

        removed_meta = False
        for ns in list(self.netns_meta.keys()):
            if ns not in self._list_netns():
                self.netns_meta.pop(ns, None)
                removed_meta = True
        if deleted_any or removed_meta:
            self._save_netns_meta()
        return deleted_any

    def reconstruct_active_units(self):
        res = run_cmd([
            "systemctl", "list-units", "--type=service",
            "--state=active,activating", "--no-legend", "--plain", "vpnd-*.service",
        ], check=False)
        rebuilt = {}
        for line in res.stdout.splitlines():
            parts = line.split()
            if not parts:
                continue
            unit = parts[0]
            if unit.startswith("vpnd-dnsprobe-"):
                continue
            show = run_cmd([
                "systemctl", "show",
                "-p", "Description",
                "-p", "ControlGroup",
                "-p", "BindReadOnlyPaths",
                "-p", "NetworkNamespacePath",
                unit,
            ], check=False)
            props = {}
            for pl in show.stdout.splitlines():
                if "=" in pl:
                    k, v = pl.split("=", 1)
                    props[k] = v

            meta = {"app_id": unit, "route": "unknown", "ns": None, "dns_gen": None}
            desc = props.get("Description", "")
            if desc.startswith("vpnd|"):
                for token in desc.split("|")[1:]:
                    if "=" in token:
                        tk, tv = token.split("=", 1)
                        if tk == "app":
                            meta["app_id"] = tv
                        elif tk == "route":
                            meta["route"] = tv
                        elif tk == "ns" and tv != "none":
                            meta["ns"] = tv
                        elif tk == "dns" and tv != "none":
                            meta["dns_gen"] = tv

            if not meta["ns"]:
                nsp = props.get("NetworkNamespacePath", "")
                if nsp.startswith("/run/netns/"):
                    meta["ns"] = os.path.basename(nsp)
            if not meta["dns_gen"]:
                bp = props.get("BindReadOnlyPaths", "")
                m = re.search(r"/run/vpnd/dns/(gen-\d+)", bp)
                if m:
                    meta["dns_gen"] = m.group(1)
            meta["cgroup"] = props.get("ControlGroup", "").lstrip("/")
            rebuilt[unit] = meta

        self.active_units = rebuilt
        return rebuilt

    def _cleanup_unused_dns_gens(self):
        in_use = set(getattr(self, "_pinned_dns_gens", {}).keys())
        res = run_cmd([
            "systemctl", "list-units", "--type=service",
            "--state=active,activating", "--no-legend", "--plain",
            "vpnd-direct-*.service", "vpnd-dnsprobe-*.service",
        ], check=False)
        for line in res.stdout.splitlines():
            parts = line.split()
            if not parts:
                continue
            bp = run_cmd(
                ["systemctl", "show", "-p", "BindReadOnlyPaths", "--value", parts[0]],
                check=False,
            ).stdout
            for g in re.findall(r"/run/vpnd/dns/(gen-\d+)", bp):
                in_use.add(g)

        if DNS_BASE.exists():
            for d in DNS_BASE.glob("gen-*"):
                if d.name not in in_use:
                    shutil.rmtree(d, ignore_errors=True)
        self._cleanup_unused_dir_mirrors(bool(in_use))

    def _get_nft_set_elems(self, set_name: str):
        elems = set()
        parsed_any = False
        for cmd in (
            ["nft", "-j", "list", "set", "inet", "app_gate", set_name],
            ["nft", "-n", "-j", "list", "set", "inet", "app_gate", set_name],
        ):
            res = run_cmd(cmd, check=False)
            if res.returncode != 0:
                raise RuntimeError(f"Failed to read @{set_name}: {res.stderr.strip()}")
            try:
                data = json.loads(res.stdout)
            except Exception as e:
                raise RuntimeError(f"Failed to parse @{set_name} JSON: {e}") from e
            parsed_any = True
            for item in data.get("nftables", []):
                s = item.get("set")
                if s and s.get("name") == set_name:
                    for e in s.get("elem", []):
                        val = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
                        elems.add(str(val).lstrip("/"))
        if not parsed_any:
            raise RuntimeError(f"Could not inspect @{set_name}")
        return elems

    def _get_nft_direct_elems(self):
        return self._get_nft_set_elems("direct_cgroups")

    def _verify_direct_unit(self, unit_name: str, allow_resync: bool = False):
        level = self.verify_firewall_integrity()
        cg_raw = run_cmd(
            ["systemctl", "show", "-p", "ControlGroup", "--value", unit_name], check=False
        ).stdout.strip()
        if not cg_raw:
            return False, "Missing ControlGroup"
        cg_rel = cg_raw.lstrip("/")
        depth = len([p for p in cg_rel.split("/") if p])
        if depth != level:
            return False, f"Cgroup depth {depth} != live nftables rule level {level} ({cg_rel})"
        cg_fs = Path("/sys/fs/cgroup") / cg_rel
        if not cg_fs.exists():
            return False, f"Cgroup path does not exist: {cg_fs}"
        ino = str(cg_fs.stat().st_ino)
        elems = self._get_nft_direct_elems()
        if cg_rel in elems or ino in elems:
            return True, cg_rel

        if allow_resync:
            run_cmd(
                ["nft", "add", "element", "inet", "app_gate", "direct_cgroups", f'{{ "{cg_rel}" }}'],
                check=False,
            )
            elems = self._get_nft_direct_elems()
            if cg_rel in elems or ino in elems:
                return True, cg_rel

        return False, f"Unit cgroup ({cg_rel} / id {ino}) absent from @direct_cgroups"

    def _check_unmanaged_instance(self, uid: int, app_id: str, argv: list):
        multi = set(self.config.get("multi_instance_apps", DEFAULT_MULTI_INSTANCE))
        bin_name = os.path.basename(argv[0])
        if app_id in multi or bin_name in multi:
            return
        candidates = {bin_name, app_id}
        for c in list(candidates):
            if c.endswith("-browser"):
                candidates.add(c[:-8])
        candidates = {c.lower() for c in candidates if len(c) >= 3}

        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                if entry.stat().st_uid != uid:
                    continue
                cg_txt = (entry / "cgroup").read_text(errors="ignore")
                if any(s in cg_txt for s in ("/vpnddirect.slice/", "/vpndvpn.slice/", "/vpndoffline.slice/")):
                    continue
                comm = (entry / "comm").read_text(errors="ignore").strip().lower()
                raw_cmd = (entry / "cmdline").read_bytes().split(b"\x00")
                cmd0 = os.path.basename(raw_cmd[0].decode(errors="ignore")).lower() if raw_cmd and raw_cmd[0] else ""
                exe_name = ""
                try:
                    exe_name = os.path.basename(os.readlink(entry / "exe")).lower()
                except OSError:
                    pass
                if comm in candidates or cmd0 in candidates or exe_name in candidates:
                    raise RuntimeError(
                        f"Unmanaged instance of '{app_id}' (PID {entry.name}) is already running outside vpnd "
                        f"and could hijack single-instance IPC. Close it first or launch with --force."
                    )
            except OSError:
                continue

    @staticmethod
    def _is_managed_direct_service_cgroup(val_str: str) -> bool:
        return bool(
            re.fullmatch(r"vpnddirect\.slice/(?:vpnd-direct-|vpnd-dnsprobe-).+\.service", val_str)
        )

    def _get_authorized_direct_cgroups(self):
        authorized_paths = set()
        authorized_inos = set()
        res = run_cmd([
            "systemctl", "list-units", "--type=service",
            "--state=active,activating,deactivating", "--no-legend", "--plain",
            "vpnd-direct-*.service", "vpnd-dnsprobe-*.service",
        ], check=False)
        if res.returncode != 0:
            raise RuntimeError(f"Failed to list active direct units: {res.stderr.strip()}")
        for line in res.stdout.splitlines():
            parts = line.split()
            if not parts:
                continue
            cg_raw = run_cmd(
                ["systemctl", "show", "-p", "ControlGroup", "--value", parts[0]], check=False
            ).stdout.strip().lstrip("/")
            if not cg_raw:
                continue
            authorized_paths.add(cg_raw)
            cg_fs = Path("/sys/fs/cgroup") / cg_raw
            if cg_fs.exists():
                try:
                    authorized_inos.add(str(cg_fs.stat().st_ino))
                except OSError:
                    pass
        return authorized_paths, authorized_inos

    def _purge_stale_direct_cgroups(self, managed_service_only: bool = False):
        authorized_paths, authorized_inos = self._get_authorized_direct_cgroups()

        nft_res = run_cmd(["nft", "-j", "list", "set", "inet", "app_gate", "direct_cgroups"], check=False)
        if nft_res.returncode != 0:
            raise RuntimeError(f"Failed to inspect @direct_cgroups: {nft_res.stderr.strip()}")
        try:
            data = json.loads(nft_res.stdout)
        except Exception as e:
            raise RuntimeError(f"Failed to parse @direct_cgroups JSON: {e}") from e

        purged = []
        to_verify_absent = []
        for item in data.get("nftables", []):
            s = item.get("set")
            if not s or s.get("name") != "direct_cgroups":
                continue
            for e in s.get("elem", []):
                val = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
                val_str = str(val).lstrip("/")
                if val_str in authorized_paths or val_str in authorized_inos:
                    continue
                if managed_service_only:
                    if isinstance(val, str) and not self._is_managed_direct_service_cgroup(val_str):
                        continue
                    if not isinstance(val, str) and not isinstance(val, int):
                        continue
                elem_expr = f"{{ {val} }}" if (isinstance(val, int) or val_str.isdigit()) else f'{{ "{val}" }}'
                del_res = run_cmd(
                    ["nft", "delete", "element", "inet", "app_gate", "direct_cgroups", elem_expr],
                    check=False,
                )
                if del_res.returncode != 0:
                    # Systemd may have finished removing the element or its cgroup dir concurrently
                    remaining_now = self._get_nft_direct_elems()
                    if val_str not in remaining_now:
                        purged.append(f"cleared concurrently removed @direct_cgroups entry: {val}")
                        continue
                    raise RuntimeError(
                        f"Failed to evict stale @direct_cgroups entry '{val}': {del_res.stderr.strip()}"
                    )
                purged.append(f"purged stale @direct_cgroups entry: {val}")
                to_verify_absent.append(val_str)

        if to_verify_absent:
            remaining = self._get_nft_direct_elems()
            leftovers = [v for v in to_verify_absent if v in remaining]
            if leftovers:
                raise RuntimeError(f"Stale @direct_cgroups entries persisted after eviction: {leftovers}")
        return purged

    @staticmethod
    def _netns_id_for_path(path_str: str):
        try:
            st = os.stat(path_str)
            return (st.st_dev, st.st_ino)
        except OSError:
            return None

    def _detect_pid_netns_name(self, pid: int) -> tuple[bool, str | None]:
        """Return (is_host_netns, vpnd_netns_name_or_None) for a running MainPID."""
        if not pid or pid <= 0:
            return True, None
        pid_id = self._netns_id_for_path(f"/proc/{pid}/ns/net")
        if pid_id is None:
            return True, None
        host_id = self._netns_id_for_path("/proc/1/ns/net")
        if host_id is not None and pid_id == host_id:
            return True, None
        off_id = self._netns_id_for_path("/run/netns/ns-offline")
        if off_id is not None and pid_id == off_id:
            return False, "ns-offline"
        for ns in set(self.current_profile_ns.values()) | set(self.netns_meta.keys()):
            ns_id = self._netns_id_for_path(f"/run/netns/{ns}")
            if ns_id is not None and pid_id == ns_id:
                return False, ns
        for p in Path("/run/netns").glob("ns-*") if Path("/run/netns").is_dir() else []:
            ns_id = self._netns_id_for_path(str(p))
            if ns_id is not None and pid_id == ns_id:
                return False, p.name
        return False, "external-netns"

    def _inspect_unit_runtime(self, unit: str) -> dict:
        res = _run_probe([
            "systemctl", "show",
            "-p", "Id",
            "-p", "LoadState",
            "-p", "ActiveState",
            "-p", "SubState",
            "-p", "MainPID",
            "-p", "ControlGroup",
            "-p", "BindReadOnlyPaths",
            "-p", "NetworkNamespacePath",
            unit,
        ], timeout=2.0)
        props = {}
        if res is not None and res.returncode == 0:
            for ln in res.stdout.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    props[k] = v
        active_state = props.get("ActiveState", "unknown") or "unknown"
        sub_state = props.get("SubState", "") or ""
        try:
            main_pid = int(props.get("MainPID", "0") or "0")
        except ValueError:
            main_pid = 0
        cg_raw = (props.get("ControlGroup", "") or "").lstrip("/")
        svc_info = extract_system_service_from_cgroup(cg_raw)
        if svc_info is not None:
            _u, svc_cg, cg_depth = svc_info
        else:
            svc_cg = cg_raw
            cg_depth = len([p for p in cg_raw.split("/") if p]) if cg_raw else 0

        is_host_ns, live_ns = self._detect_pid_netns_name(main_pid) if main_pid > 0 else (True, None)
        bp = props.get("BindReadOnlyPaths", "")
        has_dns_bind = "/run/vpnd/service-dns/" in bp
        dropin_path = SYSTEMD_SYSTEM_DIR / f"{unit}.d" / SERVICE_DROPIN_NAME
        dropin_present = False
        try:
            if dropin_path.is_file():
                dropin_present = SERVICE_DROPIN_HEADER in dropin_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            dropin_present = False

        return {
            "id": props.get("Id") or unit,
            "load_state": props.get("LoadState", "unknown") or "unknown",
            "active_state": active_state,
            "sub_state": sub_state,
            "main_pid": main_pid,
            "cgroup": svc_cg,
            "cgroup_depth": cg_depth,
            "is_host_netns": is_host_ns,
            "live_netns": live_ns,
            "has_dns_bind": has_dns_bind,
            "dropin_present": dropin_present,
        }

    def _is_external_unit_auto_allowed_locked(
        self,
        unit: str,
        *,
        policies: dict | None = None,
        config: dict | None = None,
        resolve_systemd: bool = False,
    ) -> bool:
        cfg = self.config if config is None else config
        if not bool(cfg.get("auto_allow_external_services", True)):
            return False
        if not unit or is_external_selftest_unit(unit):
            return False
        cls = classify_service_unit_safe(unit, resolve_systemd=False)
        if cls != "external_separated" and resolve_systemd:
            cls = classify_service_unit_safe(unit, resolve_systemd=True)
        if cls != "external_separated":
            return False
        pol_map = self.service_policies if policies is None else policies
        return pol_map.get(unit) != "block"

    def _discover_active_external_units(self) -> set[str]:
        found: set[str] = set()
        res = _run_probe(
            [
                "systemctl", "list-units", "--type=service",
                "--state=active,activating,deactivating,reloading",
                "--no-legend", "--plain",
            ],
            timeout=1.5,
        )
        if res is None or res.returncode != 0:
            return found
        for ln in res.stdout.splitlines():
            parts = ln.split()
            if not parts:
                continue
            tok = parts[0].strip()
            if not tok.endswith(".service") and len(parts) > 1 and parts[1].endswith(".service"):
                tok = parts[1].strip()
            if not tok.endswith(".service") or "@." in tok or is_external_selftest_unit(tok):
                continue
            # Match known external names/prefixes before unit validation so escaped or
            # unrelated host units (e.g. systemd-fsck@dev-disk-by\x2duuid-*.service)
            # are skipped without raising ValueError.
            if _classify_single_unit_name(tok.lower()) != "external_separated":
                continue
            try:
                found.add(validate_service_unit_name(tok))
            except ValueError:
                continue
        return found

    def _add_direct_service_cgroup_paths(self, unit: str, l2_paths, l2_inos, l3_paths, l3_inos) -> None:
        rt = self._inspect_unit_runtime(unit)
        if rt["active_state"] not in ("active", "activating", "deactivating", "reloading"):
            return
        if rt["main_pid"] > 0 and not rt["is_host_netns"]:
            return
        cg_rel = rt["cgroup"]
        depth = rt["cgroup_depth"]
        if not cg_rel or depth not in (2, 3):
            return
        cg_fs = Path("/sys/fs/cgroup") / cg_rel
        ino_s = None
        if cg_fs.exists():
            try:
                ino_s = str(cg_fs.stat().st_ino)
            except OSError:
                ino_s = None
        if depth == 2:
            l2_paths.add(cg_rel)
            if ino_s:
                l2_inos.add(ino_s)
        else:
            l3_paths.add(cg_rel)
            if ino_s:
                l3_inos.add(ino_s)

    def _get_authorized_service_direct_cgroups(self):
        l2_paths, l2_inos = set(), set()
        l3_paths, l3_inos = set(), set()
        for unit, policy in list(self.service_policies.items()):
            cls = classify_service_unit_safe(unit, resolve_systemd=False)
            if cls not in ("controllable", "external_separated"):
                continue
            eff = self.resolve_effective_route(policy)
            if cls == "external_separated" and policy != "direct":
                continue
            if eff != "direct":
                continue
            self._add_direct_service_cgroup_paths(unit, l2_paths, l2_inos, l3_paths, l3_inos)
        if bool(self.config.get("auto_allow_external_services", True)):
            auto_candidates = self._discover_active_external_units() | set(
                getattr(self, "external_services_observed", set())
            )
            for unit in sorted(auto_candidates):
                if unit in self.service_policies:
                    continue
                if not self._is_external_unit_auto_allowed_locked(unit):
                    continue
                self._add_direct_service_cgroup_paths(unit, l2_paths, l2_inos, l3_paths, l3_inos)
        return l2_paths, l2_inos, l3_paths, l3_inos

    def _is_configured_service_cgroup(self, val_str: str) -> bool:
        info = extract_system_service_from_cgroup(val_str)
        if info is None:
            return False
        unit, _cg, _depth = info
        return unit in self.service_policies or self._is_external_unit_auto_allowed_locked(unit)

    def _purge_stale_service_direct_cgroups(self, configured_only: bool = False, authorized=None):
        l2_p, l2_i, l3_p, l3_i = (
            self._get_authorized_service_direct_cgroups()
            if authorized is None
            else authorized
        )
        purged = []
        for set_name, apaths, ainos in (
            ("service_direct_cgroups", l2_p, l2_i),
            ("service_direct_cgroups_l3", l3_p, l3_i),
        ):
            nft_res = run_cmd(["nft", "-j", "list", "set", "inet", "app_gate", set_name], check=False)
            if nft_res.returncode != 0:
                raise RuntimeError(f"Failed to inspect @{set_name}: {nft_res.stderr.strip()}")
            data = json.loads(nft_res.stdout)
            to_verify_absent = []
            for item in data.get("nftables", []):
                s = item.get("set")
                if not s or s.get("name") != set_name:
                    continue
                for e in s.get("elem", []):
                    val = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
                    val_str = str(val).lstrip("/")
                    if val_str in apaths or val_str in ainos:
                        continue
                    if configured_only:
                        if isinstance(val, str) and not self._is_configured_service_cgroup(val_str):
                            continue
                        if not isinstance(val, (str, int)):
                            continue
                    elem_expr = f"{{ {val} }}" if (isinstance(val, int) or val_str.isdigit()) else f'{{ "{val}" }}'
                    del_res = run_cmd(
                        ["nft", "delete", "element", "inet", "app_gate", set_name, elem_expr],
                        check=False,
                    )
                    if del_res.returncode != 0:
                        rem = self._get_nft_set_elems(set_name)
                        if val_str not in rem:
                            continue
                        raise RuntimeError(
                            f"Failed to evict stale @{set_name} entry '{val}': {del_res.stderr.strip()}"
                        )
                    purged.append(f"purged stale @{set_name} entry: {val}")
                    to_verify_absent.append(val_str)
            if to_verify_absent:
                rem = self._get_nft_set_elems(set_name)
                left = [v for v in to_verify_absent if v in rem]
                if left:
                    raise RuntimeError(f"Stale @{set_name} entries persisted: {left}")
        return purged

    def _reconcile_service_cgroups(self):
        authorized = self._get_authorized_service_direct_cgroups()
        l2_p, l2_i, l3_p, l3_i = authorized
        changes = []
        changes.extend(
            self._purge_stale_service_direct_cgroups(
                configured_only=False, authorized=authorized
            )
        )
        for set_name, apaths, ainos in (
            ("service_direct_cgroups", l2_p, l2_i),
            ("service_direct_cgroups_l3", l3_p, l3_i),
        ):
            cur_elems = self._get_nft_set_elems(set_name)
            for cg_rel in sorted(apaths):
                cg_fs = Path("/sys/fs/cgroup") / cg_rel
                ino_s = None
                if cg_fs.exists():
                    try:
                        ino_s = str(cg_fs.stat().st_ino)
                    except OSError:
                        pass
                if cg_rel not in cur_elems and (ino_s is None or ino_s not in cur_elems):
                    add_res = run_cmd(
                        ["nft", "add", "element", "inet", "app_gate", set_name, f'{{ "{cg_rel}" }}'],
                        check=False,
                    )
                    if add_res.returncode == 0:
                        changes.append(f"added @{set_name} entry: {cg_rel}")
        return changes

    @staticmethod
    def _write_file_if_changed(path: Path, text: str, mode: int = 0o644):
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            try:
                if path.read_text(encoding="utf-8") == text:
                    os.chmod(path, mode)
                    return
            except OSError:
                pass
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, mode)
        tmp.replace(path)

    @staticmethod
    def _update_symlink_atomic(link_path: Path, target: str):
        link_path.parent.mkdir(parents=True, exist_ok=True)
        if link_path.is_symlink():
            try:
                if os.readlink(link_path) == target:
                    return
            except OSError:
                pass
        tmp = link_path.with_name(f".{link_path.name}.{os.getpid()}.tmp")
        if tmp.exists() or tmp.is_symlink():
            tmp.unlink(missing_ok=True)
        os.symlink(target, tmp)
        tmp.replace(link_path)

    def _write_service_dns_dir(self, dir_path: Path, servers: list[str] | None):
        dir_path.mkdir(parents=True, exist_ok=True)
        os.chmod(dir_path, 0o755)
        if servers:
            resolv_body = "".join(f"nameserver {s}\n" for s in servers)
            nss_body = "passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\nshadow: files systemd\nhosts: files dns\n"
            orig_nss = Path("/etc/nsswitch.conf")
            if orig_nss.exists():
                nss_lines = []
                replaced = False
                for ln in orig_nss.read_text(errors="ignore").splitlines():
                    if re.match(r"^\s*hosts\s*:", ln):
                        nss_lines.append("hosts: files dns")
                        replaced = True
                    else:
                        nss_lines.append(ln)
                if not replaced:
                    nss_lines.append("hosts: files dns")
                nss_body = "\n".join(nss_lines) + "\n"
        else:
            resolv_body = "# No Internet\n"
            nss_body = "hosts: files\n"
        self._write_file_if_changed(dir_path / "resolv.conf", resolv_body, 0o644)
        self._write_file_if_changed(dir_path / "nsswitch.conf", nss_body, 0o644)

    def _sync_service_runtime_links(self):
        SERVICE_DNS_BASE.mkdir(parents=True, exist_ok=True)
        os.chmod(SERVICE_DNS_BASE, 0o755)
        SERVICE_NETNS_BASE.mkdir(parents=True, exist_ok=True)
        os.chmod(SERVICE_NETNS_BASE, 0o755)

        direct_servers = [s.strip() for s in self.config.get("direct_dns", []) if s.strip()]
        if direct_servers:
            try:
                direct_servers = self._check_direct_dns_reachability(direct_servers) or direct_servers
            except Exception:
                pass
        self._write_service_dns_dir(SERVICE_DNS_BASE / "direct", direct_servers or ["1.1.1.1"])
        self._write_service_dns_dir(SERVICE_DNS_BASE / "offline", None)
        self._update_symlink_atomic(SERVICE_NETNS_BASE / "offline", "/run/netns/ns-offline")

        for name, prof in self.profiles.items():
            ns = self.current_profile_ns.get(name)
            if ns:
                self._update_symlink_atomic(SERVICE_NETNS_BASE / name, f"/run/netns/{ns}")
            self._write_service_dns_dir(SERVICE_DNS_BASE / name, list(prof.get("dns", ["1.1.1.1"])))

        # Fail closed to ns-offline for any policy referencing a deleted/missing profile
        for policy in set(self.service_policies.values()):
            if policy not in ("block", "direct", "global") and policy not in self.profiles:
                self._update_symlink_atomic(SERVICE_NETNS_BASE / policy, "/run/netns/ns-offline")
                self._write_service_dns_dir(SERVICE_DNS_BASE / policy, None)

        eff_global = self.resolve_effective_route("global")
        if eff_global == "direct":
            self._update_symlink_atomic(SERVICE_NETNS_BASE / "global", "/proc/1/ns/net")
            self._write_service_dns_dir(SERVICE_DNS_BASE / "global", direct_servers or ["1.1.1.1"])
        elif eff_global in self.current_profile_ns:
            self._update_symlink_atomic(
                SERVICE_NETNS_BASE / "global", f"/run/netns/{self.current_profile_ns[eff_global]}"
            )
            self._write_service_dns_dir(
                SERVICE_DNS_BASE / "global", list(self.profiles[eff_global].get("dns", ["1.1.1.1"]))
            )
        else:
            self._update_symlink_atomic(SERVICE_NETNS_BASE / "global", "/run/netns/ns-offline")
            self._write_service_dns_dir(SERVICE_DNS_BASE / "global", None)

    def _verify_emergency_lockdown_active(self) -> bool:
        res = run_cmd(["nft", "-n", "-j", "list", "table", "inet", "app_gate"], check=False)
        if res.returncode != 0:
            return False
        try:
            data = json.loads(res.stdout)
        except Exception:
            return False
        chains = {
            item["chain"]["name"]: item["chain"]
            for item in data.get("nftables", [])
            if "chain" in item
        }
        for cname in ("input", "forward", "output"):
            c = chains.get(cname)
            if not c or c.get("hook") != cname or c.get("policy") != "drop":
                return False
        try:
            if self._extract_chain_rules("forward"):
                return False
            in_rules = [_norm_nft_rule(r) for r in self._extract_chain_rules("input")]
            out_rules = [_norm_nft_rule(r) for r in self._extract_chain_rules("output")]
        except Exception:
            return False
        allowed_emg_in = {'iifname "lo" accept'}
        if len(in_rules) > 1 or not all(r in allowed_emg_in for r in in_rules):
            return False
        allowed_emg_out = {
            'oifname "lo" icmp type destination-unreachable accept',
            'oifname "lo" ip protocol icmp icmp type destination-unreachable accept',
            'oifname "lo" icmpv6 type destination-unreachable accept',
            'oifname "lo" ip6 nexthdr ipv6-icmp icmpv6 type destination-unreachable accept',
            "reject with icmpx admin-prohibited",
            "reject with icmpx type admin-prohibited",
        }
        if not out_rules or not out_rules[-1].startswith("reject with icmpx"):
            return False
        return all(r in allowed_emg_out for r in out_rules)

    def _emergency_disable_external_interfaces(self, ifaces=None):
        res = run_cmd(["ip", "-j", "link", "show"], check=False)
        if res.returncode != 0:
            return {
                "all_disabled": False,
                "disabled": [],
                "failed": [{"iface": "*", "error": f"ip link show failed: {res.stderr.strip()}"}],
            }
        try:
            links = json.loads(res.stdout)
        except Exception as e:
            return {
                "all_disabled": False,
                "disabled": [],
                "failed": [{"iface": "*", "error": f"ip link JSON parse failed: {e}"}],
            }

        if ifaces is None:
            targets = sorted(
                item["ifname"]
                for item in links
                if item.get("ifname")
                and item["ifname"] != "lo"
                and "LOOPBACK" not in item.get("flags", [])
            )
        else:
            targets = sorted(x for x in ifaces if x != "lo")

        disabled = []
        failed = []
        for iface in targets:
            down_res = run_cmd(["ip", "link", "set", "dev", iface, "down"], check=False)
            chk = run_cmd(["ip", "-j", "link", "show", "dev", iface], check=False)
            if chk.returncode != 0:
                failed.append({"iface": iface, "error": f"verify link failed: {chk.stderr.strip()}"})
                continue
            try:
                info = json.loads(chk.stdout)
                flags = info[0].get("flags", []) if info else []
            except Exception as e:
                failed.append({"iface": iface, "error": f"verify JSON parse failed: {e}"})
                continue
            if "UP" in flags:
                err_msg = down_res.stderr.strip() or "interface remained UP after ip link set down"
                failed.append({"iface": iface, "error": err_msg})
            else:
                disabled.append(iface)

        return {
            "all_disabled": len(failed) == 0,
            "disabled": disabled,
            "failed": failed,
        }

    def restore_trusted_firewall(self, reason: str):
        ev = {
            "ts": int(time.time()),
            "reason": reason,
            "restored": False,
            "lockdown": False,
            "lockdown_partial": False,
            "emergency_nft_applied": False,
            "interfaces_disabled": [],
            "interfaces_failed": [],
        }
        try:
            load_res = run_cmd(["nft", "-f", "/etc/nftables.conf"], check=False)
            if load_res.returncode != 0:
                raise RuntimeError(f"nft -f /etc/nftables.conf failed: {load_res.stderr.strip()}")
            if not self.sets_initialized:
                self.reload_profiles()
            else:
                self._ensure_nft_endpoints()
                self.reconcile_runtime(resync_direct=True)
            ev["restored"] = True
            self.last_tamper_event = ev
            return ev
        except Exception as exc:
            self.reconstruct_active_units()
            for unit, meta in list(self.active_units.items()):
                if meta.get("route") == "direct":
                    run_cmd(["systemctl", "stop", unit], check=False)
                    self.active_units.pop(unit, None)
            emg_res = run_cmd(["nft", "-f", "-"], input_text=EMERGENCY_LOCKDOWN_NFT, check=False)
            if emg_res.returncode == 0 and self._verify_emergency_lockdown_active():
                ev["emergency_nft_applied"] = True
                ev["lockdown"] = True
            else:
                ev["emergency_nft_error"] = (
                    emg_res.stderr.strip()
                    if emg_res.returncode != 0
                    else "emergency nftables verification failed"
                )
                nic_res = self._emergency_disable_external_interfaces()
                ev["interfaces_disabled"] = nic_res["disabled"]
                ev["interfaces_failed"] = nic_res["failed"]
                if nic_res["all_disabled"]:
                    ev["lockdown"] = True
                else:
                    ev["lockdown"] = False
                    ev["lockdown_partial"] = True
            ev["error"] = str(exc)
            self.last_tamper_event = ev
            raise RuntimeError(
                f"Firewall restore failed (lockdown={ev['lockdown']}, partial={ev['lockdown_partial']}): {exc}"
            ) from exc

    def reconcile_runtime(self, resync_direct: bool = False):
        self.verify_firewall_integrity(check_sets=False)
        self.reconstruct_active_units()
        issues = []
        issues.extend(self._purge_stale_direct_cgroups())
        for unit, meta in list(self.active_units.items()):
            if meta["route"] == "direct":
                ok, info = self._verify_direct_unit(unit, allow_resync=resync_direct)
                if not ok:
                    issues.append(f"{unit}: {info}")
                    if resync_direct:
                        run_cmd(["systemctl", "stop", unit], check=False)
                        self.active_units.pop(unit, None)
        self._cleanup_unused_dns_gens()
        if self._cleanup_unused_vpn_netns():
            self._ensure_nft_endpoints()
        self._sync_service_runtime_links()
        issues.extend(self._reconcile_service_cgroups())
        # Sweep any legitimate vpnd-direct/dnsprobe unit entries that exited during reconcile
        issues.extend(self._purge_stale_direct_cgroups(managed_service_only=True))
        issues.extend(self._purge_stale_service_direct_cgroups(configured_only=True))
        if self.config.get("auto_allow_container_lan_ports"):
            self._sync_lan_inbound_sets()
        self.verify_firewall_integrity(check_sets=True)
        return issues

    def _ensure_direct_dbus_proxy(self, uid: int, gid: int, upstream_bus: str) -> str:
        if not DBUS_PROXY_SCRIPT.exists():
            raise RuntimeError(f"Missing Direct D-Bus filter proxy script: {DBUS_PROXY_SCRIPT}")
        DBUS_PROXY_BASE.mkdir(parents=True, exist_ok=True)
        os.chmod(DBUS_PROXY_BASE, 0o755)
        uid_dir = DBUS_PROXY_BASE / str(uid)
        uid_dir.mkdir(parents=True, exist_ok=True)
        os.chown(uid_dir, uid, gid)
        os.chmod(uid_dir, 0o700)

        listen_path = str(uid_dir / "bus")
        existing = self.dbus_proxies.get(uid)
        if existing:
            proc = existing["proc"]
            if (
                proc.poll() is None
                and existing.get("upstream") == upstream_bus
                and existing.get("listen") == listen_path
                and os.path.exists(listen_path)
            ):
                return listen_path
            try:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=2)
            except Exception:
                pass
            self.dbus_proxies.pop(uid, None)

        proc = subprocess.Popen(
            [sys.executable, str(DBUS_PROXY_SCRIPT), "--listen", listen_path, "--upstream", upstream_bus],
            user=uid,
            group=gid,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"Direct D-Bus filter proxy exited prematurely (rc={proc.returncode})")
            if os.path.exists(listen_path):
                self.dbus_proxies[uid] = {
                    "proc": proc,
                    "listen": listen_path,
                    "upstream": upstream_bus,
                }
                return listen_path
            time.sleep(0.02)
        try:
            proc.terminate()
            proc.wait(timeout=1)
        except Exception:
            pass
        raise RuntimeError(f"Timed out waiting for Direct D-Bus filter proxy socket: {listen_path}")

    def _stop_dbus_proxies(self) -> None:
        for uid, entry in list(self.dbus_proxies.items()):
            proc = entry.get("proc")
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            self.dbus_proxies.pop(uid, None)

    def reload_profiles(self):
        with self.lock:
            self.verify_firewall_integrity(check_sets=False)
            self.inspect_resolv_target()
            self.reconstruct_active_units()
            self.config = self._load_config()
            self.service_policies = self._load_service_policies()
            self.dns_probe_cache = (None, 0.0)
            self._ensure_offline_netns()

            loaded = {}
            errors = []
            if PROFILES_DIR.exists():
                for f in sorted(PROFILES_DIR.glob("*.conf")):
                    try:
                        loaded[f.stem] = self._parse_wg_conf(f)
                    except Exception as e:
                        errors.append(redact_secrets(f"{f.name}: {e}"))
            self.profiles = loaded
            self.profile_errors = list(errors)

            if self.state["global_route"] not in ("direct", "offline", *self.profiles.keys()):
                self.state["global_route"] = (
                    next(iter(self.profiles.keys())) if self.profiles else "offline"
                )
                self._save_state()

            existing = self._list_netns()
            new_current = {}
            for name, prof in self.profiles.items():
                matching = []
                for ns in existing:
                    m = re.match(rf"^ns-{re.escape(name)}-g(\d+)$", ns)
                    if m:
                        matching.append((int(m.group(1)), ns))
                matching.sort()

                reused = None
                if matching:
                    latest_gen, latest_ns = matching[-1]
                    meta = self.netns_meta.get(latest_ns, {})
                    wg_up = run_cmd(["ip", "-n", latest_ns, "link", "show", "wg0"], check=False).returncode == 0
                    if meta.get("hash") == prof["hash"] and wg_up:
                        reused = latest_ns
                    else:
                        next_gen = latest_gen + 1
                else:
                    next_gen = 1

                if reused:
                    new_current[name] = reused
                    ns_created_map = getattr(self, "_ns_created_monotonic", None)
                    if ns_created_map is None:
                        ns_created_map = {}
                        self._ns_created_monotonic = ns_created_map
                    ns_created_map.setdefault(
                        reused, getattr(self, "started_monotonic", time.monotonic())
                    )
                else:
                    self.netns_meta[f"ns-{name}-g{next_gen}"] = {
                        "profile": name,
                        "gen": next_gen,
                        "hash": prof["hash"],
                        "endpoints_v4": prof["endpoints_v4"],
                        "endpoints_v6": prof["endpoints_v6"],
                    }
                    self._ensure_nft_endpoints()
                    new_current[name] = self._create_profile_netns_gen(prof, next_gen)

            self.current_profile_ns = new_current
            self._cleanup_unused_vpn_netns()
            session_alerts = getattr(self, "_session_blocked_alerts", None)
            if isinstance(session_alerts, dict):
                for pol_unit in list(self.service_policies.keys()):
                    session_alerts.pop(pol_unit, None)
            active_ns_vals = set(new_current.values())
            for attr_name in ("_ns_created_monotonic", "_wg_tx_tracker", "_last_wg_dump_ok"):
                m_obj = getattr(self, attr_name, None)
                if isinstance(m_obj, dict):
                    for old_ns in list(m_obj.keys()):
                        if old_ns not in active_ns_vals:
                            m_obj.pop(old_ns, None)
            self._ensure_nft_endpoints()
            self.sets_initialized = True
            self._prune_dead_selftest_services()
            if getattr(self, "_service_history_dirty", False):
                self._save_service_history()
            issues = self.reconcile_runtime(resync_direct=True)
            try:
                sync_profiles_meta_cache(global_route=self.state.get("global_route"))
            except Exception as exc:
                print(f"[vpnd] Warning: failed to refresh profiles metadata cache: {redact_secrets(str(exc))}", flush=True)
            return {
                "profiles": list(self.profiles.keys()),
                "current_namespaces": self.current_profile_ns,
                "errors": errors,
                "reconcile_issues": issues,
                "firewall_level": self.direct_cgroup_level,
            }

    def resolve_effective_route(self, route_spec: str) -> str:
        if route_spec == "global":
            if not self.state["global_enabled"]:
                return "direct"
            return self.state["global_route"]
        return route_spec

    def launch_app(self, uid: int, req: dict):
        self.verify_firewall_integrity()
        self.reconstruct_active_units()

        pw = pwd.getpwuid(uid)
        user = pw.pw_name
        group = grp.getgrgid(pw.pw_gid).gr_name
        app_id = re.sub(r"[^a-zA-Z0-9._-]", "_", req.get("app_id", "app"))[:40]
        argv = req.get("argv", [])
        if not argv:
            raise ValueError("Empty command")
        route = self.resolve_effective_route(req.get("route", "global"))
        env_in = req.get("env", {})
        allowed_env = (
            "WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
            "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_SESSION_TYPE",
            "QT_QPA_PLATFORM", "MOZ_ENABLE_WAYLAND", "PATH", "LANG",
        )

        target_ns = None if route == "direct" else ("ns-offline" if route == "offline" else self.current_profile_ns.get(route))
        if self.config.get("single_instance_policy", "block") == "block" and not req.get("force"):
            for m in self.active_units.values():
                if m["app_id"] == app_id and (m["route"] != route or m.get("ns") != target_ns):
                    raise RuntimeError(
                        f"{app_id} is already running on route '{m['route']}' (ns={m.get('ns')}) "
                        f"vs requested '{route}' (ns={target_ns}). Close it first or launch with --force."
                    )
            self._check_unmanaged_instance(uid, app_id, argv)

        uid_tag = uuid.uuid4().hex[:8]
        proxy_sock = None
        upstream_bus = None
        if route == "direct" and uid != 0 and (env_in.get("DBUS_SESSION_BUS_ADDRESS") or env_in.get("XDG_RUNTIME_DIR")):
            lib_dir = str(Path(__file__).resolve().parent)
            if lib_dir not in sys.path:
                sys.path.insert(0, lib_dir)
            import vpnd_dbus_proxy
            candidate_bus = vpnd_dbus_proxy.resolve_unix_bus_path(
                env_in.get("DBUS_SESSION_BUS_ADDRESS"), uid=uid
            )
            if candidate_bus and os.path.exists(candidate_bus):
                upstream_bus = candidate_bus
                proxy_sock = self._ensure_direct_dbus_proxy(uid, pw.pw_gid, upstream_bus)

        base_cmd = [
            "systemd-run", "--system", "--collect",
            "-p", "Type=exec",
            "-p", "ExitType=cgroup",
            "-p", f"User={user}",
            "-p", f"Group={group}",
            "-p", f"WorkingDirectory={pw.pw_dir}",
            "-p", f"Environment=HOME={pw.pw_dir}",
            "-p", f"Environment=USER={user}",
        ]
        for k in allowed_env:
            if k == "DBUS_SESSION_BUS_ADDRESS" and proxy_sock:
                continue
            if k in env_in and env_in[k]:
                base_cmd += ["-p", f"Environment={k}={env_in[k]}"]

        if route == "direct":
            gen_name, _gen_dir, dns_binds, nss_bind = self.prepare_direct_dns_generation()
            unit = f"vpnd-direct-{app_id}-{uid_tag}.service"
            desc = f"vpnd|app={app_id}|route=direct|ns=none|dns={gen_name}"
            cmd = base_cmd + [
                "--slice=vpnddirect.slice",
                f"--unit={unit}",
                "-p", f"Description={desc}",
                "-p", "NFTSet=cgroup:inet:app_gate:direct_cgroups",
                "-p", f"BindReadOnlyPaths={nss_bind}",
            ]
            if proxy_sock and upstream_bus:
                cmd += ["-p", f"Environment=DBUS_SESSION_BUS_ADDRESS=unix:path={proxy_sock}"]
                if proxy_sock != upstream_bus:
                    cmd += ["-p", f"BindPaths={proxy_sock}:{upstream_bus}"]
            if uid != 0 and (env_in.get("DBUS_SESSION_BUS_ADDRESS") or env_in.get("XDG_RUNTIME_DIR")):
                systemd_dirs = [f"/run/user/{uid}/systemd", "/run/systemd/io.systemd.Manager"]
                xdg_rt = (env_in.get("XDG_RUNTIME_DIR") or "").rstrip("/")
                if xdg_rt and f"{xdg_rt}/systemd" not in systemd_dirs:
                    systemd_dirs.append(f"{xdg_rt}/systemd")
                for sd_path in systemd_dirs:
                    cmd += ["-p", f"InaccessiblePaths=-{sd_path}"]
            for b in dns_binds:
                cmd += ["-p", f"BindReadOnlyPaths={b}"]
            cmd += ["--"] + argv
            run_cmd(cmd)
            ok, info = self._verify_direct_unit(unit, allow_resync=False)
            if not ok:
                run_cmd(["systemctl", "stop", unit], check=False)
                self._cleanup_unused_dns_gens()
                raise RuntimeError(f"Direct cgroup verification failed (fail-closed): {info}")
            ns_used = None
        elif route == "offline":
            ns_used = "ns-offline"
            unit = f"vpnd-offline-{app_id}-{uid_tag}.service"
            desc = f"vpnd|app={app_id}|route=offline|ns={ns_used}|dns=none"
            cmd = base_cmd + [
                "--slice=vpndoffline.slice",
                f"--unit={unit}",
                "-p", f"Description={desc}",
                "-p", f"NetworkNamespacePath=/run/netns/{ns_used}",
                "-p", f"BindReadOnlyPaths=/etc/netns/{ns_used}/resolv.conf:/etc/resolv.conf",
                "-p", f"BindReadOnlyPaths=/etc/netns/{ns_used}/nsswitch.conf:/etc/nsswitch.conf",
                "--",
            ] + argv
            run_cmd(cmd)
        elif route in self.current_profile_ns:
            ns_used = self.current_profile_ns[route]
            unit = f"vpnd-vpn-{route}-{app_id}-{uid_tag}.service"
            desc = f"vpnd|app={app_id}|route={route}|ns={ns_used}|dns=none"
            cmd = base_cmd + [
                "--slice=vpndvpn.slice",
                f"--unit={unit}",
                "-p", f"Description={desc}",
                "-p", f"NetworkNamespacePath=/run/netns/{ns_used}",
                "-p", f"BindReadOnlyPaths=/etc/netns/{ns_used}/resolv.conf:/etc/resolv.conf",
                "-p", f"BindReadOnlyPaths=/etc/netns/{ns_used}/nsswitch.conf:/etc/nsswitch.conf",
                "--",
            ] + argv
            run_cmd(cmd)
        else:
            raise ValueError(f"Unknown route '{route}'")

        self.reconstruct_active_units()
        return {"unit": unit, "route": route, "namespace": ns_used}

    def _find_missing_direct_cgroups(self):
        missing = []
        direct_units = [
            (u, m) for u, m in self.active_units.items() if m.get("route") == "direct"
        ]
        if not direct_units:
            return missing
        try:
            elems = self._get_nft_direct_elems()
        except Exception as e:
            return [
                {"unit": u, "cgroup": m.get("cgroup"), "reason": f"cannot inspect @direct_cgroups: {e}"}
                for u, m in direct_units
            ]
        for unit, meta in direct_units:
            cg_rel = (meta.get("cgroup") or "").lstrip("/")
            if not cg_rel:
                missing.append({"unit": unit, "cgroup": None, "reason": "missing ControlGroup"})
                continue
            cg_fs = Path("/sys/fs/cgroup") / cg_rel
            ino = None
            if cg_fs.exists():
                try:
                    ino = str(cg_fs.stat().st_ino)
                except OSError:
                    pass
            if cg_rel not in elems and (ino is None or ino not in elems):
                missing.append({
                    "unit": unit,
                    "cgroup": cg_rel,
                    "reason": "Direct unit cgroup missing from @direct_cgroups (Direct access blocked)",
                })
        return missing

    def _read_wg_stats(self, ns: str) -> dict:
        dump = _run_probe(["ip", "netns", "exec", ns, "wg", "show", "wg0", "dump"], timeout=2.0)
        dump_ok = bool(dump is not None and dump.returncode == 0)
        dump_map = getattr(self, "_last_wg_dump_ok", None)
        if dump_map is None:
            dump_map = {}
            self._last_wg_dump_ok = dump_map
        dump_map[ns] = dump_ok
        handshake, rx, tx = 0, 0, 0
        if dump_ok:
            for line in dump.stdout.splitlines()[1:]:
                cols = line.split("\t")
                if len(cols) >= 7:
                    try:
                        handshake = max(handshake, int(cols[4]))
                        rx += int(cols[5])
                        tx += int(cols[6])
                    except ValueError:
                        pass
        return {
            "handshake_age_s": (int(time.time()) - handshake) if handshake else None,
            "rx_bytes": rx,
            "tx_bytes": tx,
        }

    def _host_has_active_default_route(self) -> bool:
        for family_flag in ("-4", "-6"):
            res = _run_probe(["ip", "-j", family_flag, "route", "show", "default"], timeout=1.5)
            if res is None or res.returncode != 0:
                continue
            try:
                routes = json.loads(res.stdout)
            except Exception:
                continue
            if not isinstance(routes, list):
                continue
            for rt in routes:
                if not isinstance(rt, dict):
                    continue
                dev = str(rt.get("dev") or "")
                rtype = str(rt.get("type") or "unicast")
                if dev and dev != "lo" and rtype not in ("blackhole", "unreachable", "prohibit"):
                    return True
        return False

    def _update_wg_tx_activity(
        self, ns: str, tx_bytes: int, handshake_age_s: int | None, now_mono: float
    ) -> bool:
        tracker = getattr(self, "_wg_tx_tracker", None)
        if tracker is None:
            tracker = {}
            self._wg_tx_tracker = tracker
        rec = tracker.get(ns)
        if rec is None:
            last_change = now_mono if (handshake_age_s is None and tx_bytes > 0) else None
            tracker[ns] = {"last_tx": tx_bytes, "last_change": last_change}
            return last_change is not None
        if tx_bytes > rec["last_tx"]:
            rec["last_tx"] = tx_bytes
            rec["last_change"] = now_mono
        elif tx_bytes < rec["last_tx"]:
            rec["last_tx"] = tx_bytes
            rec["last_change"] = now_mono if (handshake_age_s is None and tx_bytes > 0) else None
        last_change = rec["last_change"]
        return last_change is not None and (now_mono - last_change) <= WG_RECENT_TX_WINDOW_SECONDS

    def _namespace_grace_elapsed(self, ns: str, now_mono: float, now_wall: float) -> bool:
        started_mono = getattr(self, "started_monotonic", now_mono - WG_STALE_GRACE_SECONDS)
        if (now_mono - started_mono) < WG_STALE_GRACE_SECONDS:
            return False
        last_nl = getattr(self, "_last_netlink_refresh_monotonic", 0.0)
        if last_nl and (now_mono - last_nl) < WG_STALE_GRACE_SECONDS:
            return False
        ns_created = getattr(self, "_ns_created_monotonic", {}).get(ns)
        if ns_created is not None:
            return (now_mono - ns_created) >= WG_STALE_GRACE_SECONDS
        created_ts = (getattr(self, "netns_meta", {}).get(ns) or {}).get("created_ts")
        if isinstance(created_ts, (int, float)) and created_ts > 0:
            return (now_wall - float(created_ts)) >= WG_STALE_GRACE_SECONDS
        return True

    def get_details(self):
        self.reconstruct_active_units()
        try:
            lvl = self.verify_firewall_integrity()
            fw_ok, fw_err = True, None
        except Exception as e:
            lvl, fw_ok, fw_err = None, False, str(e)
        missing_direct = self._find_missing_direct_cgroups()

        tunnels = {}
        for name, ns in self.current_profile_ns.items():
            stats = self._read_wg_stats(ns)
            tunnels[name] = {
                "namespace": ns,
                **stats,
                "addresses": self.profiles[name]["addresses"],
                "dns": self.profiles[name]["dns"],
            }
        return {
            "firewall_active": fw_ok,
            "firewall_error": fw_err,
            "direct_cgroups_ok": len(missing_direct) == 0,
            "missing_direct_cgroups": missing_direct,
            "direct_cgroup_level": lvl,
            "resolv_mode": self.resolv_mode,
            "resolv_target": self.resolv_target,
            "last_tamper_event": self.last_tamper_event,
            "tunnels": tunnels,
        }

    def _profile_file_stat(self, name: str) -> tuple[str | None, bool | None]:
        p = PROFILES_DIR / f"{name}.conf"
        try:
            st = os.lstat(p)
        except OSError:
            return None, None
        return f"{stat.S_IMODE(st.st_mode):04o}", (st.st_uid == 0 and stat.S_ISREG(st.st_mode))

    def _compute_pending_profile_reload(self, loaded_hashes: dict) -> bool:
        if not PROFILES_DIR.exists():
            return bool(loaded_hashes)
        disk_hashes = {}
        for f in sorted(PROFILES_DIR.glob("*.conf")):
            try:
                text = f.read_text(encoding="utf-8")
                parsed = parse_wg_conf_text(
                    f.stem,
                    text,
                    strict=False,
                    derive_pubkey=False,
                    path_label=str(f),
                )
                disk_hashes[f.stem] = parsed["hash"]
            except Exception:
                return True
        return disk_hashes != loaded_hashes

    def get_profiles_snapshot(self) -> dict:
        with self.lock:
            profs = dict(self.profiles)
            cur_ns = dict(self.current_profile_ns)
            prof_errors = list(self.profile_errors)
            global_route = self.state.get("global_route")
            eff_global = self.resolve_effective_route("global")
            sets_init = bool(getattr(self, "sets_initialized", False))
            active_units_snap = dict(getattr(self, "active_units", {}))
        loaded_hashes = {name: prof["hash"] for name, prof in profs.items()}
        pending_reload = self._compute_pending_profile_reload(loaded_hashes)
        now_mono = time.monotonic()
        now_wall = time.time()

        raw_entries = []
        needs_uplink_check = False
        for name in sorted(profs.keys()):
            prof = profs[name]
            ns = cur_ns.get(name)
            tun = self._read_wg_stats(ns) if ns else None
            wg_ok = bool(ns and getattr(self, "_last_wg_dump_ok", {}).get(ns, True))
            recent_tx = (
                self._update_wg_tx_activity(
                    ns,
                    int(tun.get("tx_bytes", 0)),
                    tun.get("handshake_age_s"),
                    now_mono,
                )
                if (ns and tun is not None and wg_ok)
                else False
            )
            fmode, fuid_ok = self._profile_file_stat(name)
            primary_origin = next(
                (str(p.get("origin_host") or "") for p in prof.get("peers", []) if p.get("origin_host")),
                "",
            )
            if (
                primary_origin
                and ns
                and wg_ok
                and tun is not None
                and (tun.get("handshake_age_s") is None or int(tun["handshake_age_s"]) > WG_STALE_HANDSHAKE_SECONDS)
            ):
                needs_uplink_check = True
            raw_entries.append((name, prof, ns, tun, wg_ok, recent_tx, fmode, fuid_ok, primary_origin))

        master_on = False
        uplink_up = False
        if needs_uplink_check and sets_init:
            master_snap = read_master_state_snapshot()
            master_on = (
                bool(master_snap.get("system_activated"))
                and (master_snap.get("master_state") or {}).get("state") == "on"
                and not bool(master_snap.get("bypass_exists"))
            )
            if master_on:
                uplink_up = self._host_has_active_default_route()
                if uplink_up:
                    try:
                        self.reconstruct_active_units()
                        with self.lock:
                            active_units_snap = dict(self.active_units)
                    except Exception:
                        pass

        items = []
        for name, prof, ns, tun, wg_ok, recent_tx, fmode, fuid_ok, primary_origin in raw_entries:
            ep_stale = False
            stale_reason = ""
            if (
                primary_origin
                and ns
                and wg_ok
                and tun is not None
                and master_on
                and uplink_up
            ):
                grace_ok = self._namespace_grace_elapsed(ns, now_mono, now_wall)
                has_units = any(
                    m.get("ns") == ns or m.get("route") == name
                    for m in active_units_snap.values()
                )
                if not has_units:
                    has_units = self._netns_has_pids(ns)
                ep_stale, stale_reason = evaluate_endpoint_staleness(
                    origin_host=primary_origin,
                    master_on=master_on,
                    uplink_up=uplink_up,
                    ns_active=True,
                    wg_ok=wg_ok,
                    grace_elapsed=grace_ok,
                    has_active_units=has_units,
                    recent_tx_activity=recent_tx,
                    handshake_age_s=tun.get("handshake_age_s"),
                )
            items.append(
                sanitize_profile_meta(
                    prof,
                    active_ns=ns,
                    is_global_route=(global_route == name),
                    tunnel=tun,
                    file_mode=fmode,
                    file_uid_ok=fuid_ok,
                    endpoint_stale=ep_stale,
                    stale_reason=stale_reason,
                )
            )
        return {
            "ok": True,
            "profiles": items,
            "profile_errors": [redact_secrets(e) for e in prof_errors],
            "pending_reload": pending_reload,
            "global_route": global_route,
            "effective_global": eff_global,
        }

    def get_config_snapshot(self) -> dict:
        with self.lock:
            running_cfg_raw = dict(self.config)
            state_copy = json.loads(json.dumps(self.state))

        config_err = None
        if CFG_FILE.exists():
            try:
                disk_raw = json.loads(CFG_FILE.read_text(encoding="utf-8"))
                disk_cfg = validate_config_payload(disk_raw, allow_unknown=True)
            except Exception as exc:
                config_err = redact_secrets(str(exc))
                disk_cfg = {**CONFIG_DEFAULTS, **running_cfg_raw}
        else:
            disk_cfg = dict(CONFIG_DEFAULTS)

        try:
            running_norm = validate_config_payload(running_cfg_raw, allow_unknown=True)
        except Exception:
            running_norm = {**CONFIG_DEFAULTS, **running_cfg_raw}

        autostart_err = None
        autostart_data = {}
        if AUTOSTART_FILE.exists():
            try:
                raw_auto = json.loads(AUTOSTART_FILE.read_text(encoding="utf-8"))
                if isinstance(raw_auto, dict):
                    autostart_data = {str(k): str(v) for k, v in sorted(raw_auto.items())}
                else:
                    autostart_err = "autostart.json is not a JSON object"
            except Exception as exc:
                autostart_err = redact_secrets(str(exc))

        return {
            "ok": True,
            "config": disk_cfg,
            "autostart": autostart_data,
            "state": state_copy,
            "config_matches_running": (disk_cfg == running_norm) and config_err is None,
            "config_path": str(CFG_FILE),
            "autostart_path": str(AUTOSTART_FILE),
            "config_error": config_err,
            "autostart_error": autostart_err,
        }

    def get_diagnostics_snapshot(self, log_lines: int = 50) -> dict:
        if isinstance(log_lines, bool) or not isinstance(log_lines, int):
            raise ValueError("log_lines must be an integer (0-200)")
        clamped_lines = max(0, min(200, log_lines))

        with self.lock:
            try:
                self.reconstruct_active_units()
            except Exception:
                pass
            try:
                lvl = self.verify_firewall_integrity()
                fw_ok, fw_err = True, None
            except Exception as exc:
                lvl, fw_ok, fw_err = None, False, str(exc)
            missing_direct = self._find_missing_direct_cgroups()
            try:
                exp_v4, exp_v6, exp_lo_tcp, exp_lo_udp = self._compute_expected_sets()
            except Exception:
                exp_v4, exp_v6, exp_lo_tcp, exp_lo_udp = set(), set(), set(), set()
            try:
                direct_elems = sorted(self._get_nft_direct_elems())
            except Exception:
                direct_elems = []
            try:
                svc_direct_l2 = sorted(self._get_nft_set_elems("service_direct_cgroups"))
            except Exception:
                svc_direct_l2 = []
            try:
                svc_direct_l3 = sorted(self._get_nft_set_elems("service_direct_cgroups_l3"))
            except Exception:
                svc_direct_l3 = []
            ebpf_ok = self._ebpf_active
            ebpf_err = self._ebpf_error
            svc_policies_cnt = len(self.service_policies)
            svc_hist_cnt = len(self.service_history)
            try:
                all_netns = self._list_netns()
            except Exception:
                all_netns = set()
            cur_ns = dict(self.current_profile_ns)
            profs = dict(self.profiles)
            active_units = json.loads(json.dumps(self.active_units))
            prof_errors = [redact_secrets(e) for e in self.profile_errors]
            last_tamper = json.loads(json.dumps(self.last_tamper_event)) if self.last_tamper_event else None
            resolv_mode = self.resolv_mode
            resolv_target = self.resolv_target
            direct_dns = list(self.config.get("direct_dns", []))
            emergency_scope = self.config.get("emergency_nic_scope", "all_non_loopback")
            dns_cached_ok = time.time() < self.dns_probe_cache[1]
            sets_init = self.sets_initialized
            uptime_s = int(max(0.0, time.monotonic() - self.started_monotonic))
            sd_ver = self.systemd_version

        if sd_ver is None:
            try:
                sd_ver = check_systemd_version()
                with self.lock:
                    self.systemd_version = sd_ver
            except Exception:
                sd_ver = None

        tunnels = {}
        for name, ns in sorted(cur_ns.items()):
            stats = self._read_wg_stats(ns)
            prof = profs.get(name, {})
            tunnels[name] = {
                "namespace": ns,
                **stats,
                "addresses": list(prof.get("addresses", [])),
                "dns": list(prof.get("dns", [])),
            }

        expected_ns = {"ns-offline", *cur_ns.values()}
        orphan_netns = []
        for ns in sorted(all_netns):
            if ns.startswith("ns-") and ns not in expected_ns:
                try:
                    has_pids = self._netns_has_pids(ns)
                except Exception:
                    has_pids = False
                orphan_netns.append({
                    "namespace": ns,
                    "has_pids": has_pids,
                })

        active_dns_gens = (
            sorted(d.name for d in DNS_BASE.glob("gen-*") if d.is_dir())
            if DNS_BASE.exists()
            else []
        )

        nm_managed = False
        try:
            if NM_CONN_FILE.is_file():
                nm_managed = "Managed by vpnd-portable" in NM_CONN_FILE.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            nm_managed = False

        recent_logs = []
        if clamped_lines > 0:
            jres = _run_probe([
                "journalctl",
                "-u", "vpnd.service",
                "-u", "nftables.service",
                "-n", str(clamped_lines),
                "--no-pager",
                "-o", "short-iso",
            ], timeout=2.0)
            if jres is not None and jres.returncode == 0:
                recent_logs = [redact_secrets(ln) for ln in jres.stdout.splitlines() if ln.strip()]

        master_snap = read_master_state_snapshot()
        return {
            "ok": True,
            "diagnostics": {
                "daemon": {
                    "pid": os.getpid(),
                    "uptime_s": uptime_s,
                    "systemd_version": sd_ver,
                    "cgroup_v2_ok": Path("/sys/fs/cgroup/cgroup.controllers").is_file(),
                    "socket_path": str(SOCK_PATH),
                    "sets_initialized": sets_init,
                },
                "master": {
                    **master_snap,
                    "emergency_nic_scope": emergency_scope,
                },
                "firewall": {
                    "active": fw_ok,
                    "error": fw_err,
                    "direct_cgroup_level": lvl,
                    "direct_cgroups_ok": len(missing_direct) == 0,
                    "missing_direct_cgroups": missing_direct,
                    "sets": {
                        "wg_endpoints_v4_count": len(exp_v4),
                        "wg_endpoints_v6_count": len(exp_v6),
                        "lo_tcp_ports": sorted(exp_lo_tcp),
                        "lo_udp_ports": sorted(exp_lo_udp),
                        "lan_inbound_tcp_ports": [lo if lo == hi else f"{lo}-{hi}" for lo, hi in self._compute_expected_lan_sets()[0]],
                        "lan_inbound_udp_ports": [lo if lo == hi else f"{lo}-{hi}" for lo, hi in self._compute_expected_lan_sets()[1]],
                        "direct_cgroups_count": len(direct_elems),
                        "direct_cgroups": direct_elems,
                        "service_direct_cgroups_count": len(svc_direct_l2),
                        "service_direct_cgroups_l3_count": len(svc_direct_l3),
                    },
                    "last_tamper_event": last_tamper,
                },
                "services": {
                    "ebpf_active": ebpf_ok,
                    "ebpf_error": ebpf_err,
                    "configured_policies_count": svc_policies_cnt,
                    "discovered_history_count": svc_hist_cnt,
                },
                "dns": {
                    "resolv_mode": resolv_mode,
                    "resolv_target": resolv_target,
                    "direct_dns": direct_dns,
                    "dns_probe_cached_ok": dns_cached_ok,
                    "active_dns_generations": active_dns_gens,
                    "nm_connectivity_managed": nm_managed,
                },
                "runtime": {
                    "active_units_count": len(active_units),
                    "active_units": active_units,
                    "tunnels": tunnels,
                    "orphan_netns": orphan_netns,
                    "profile_errors": prof_errors,
                },
                "recent_logs": recent_logs,
            },
        }

    def _is_external_vpn_iface(self, ifname: str, info_kind: str | None) -> bool:
        if not ifname or ifname == "lo":
            return False
        if info_kind in ("wireguard", "tun", "tap"):
            return True
        prefixes = (
            "wg", "tun", "tap", "tailscale", "wt", "nb-",
            "zt", "nebula", "proton", "mullvad", "nordlynx", "ppp",
        )
        return ifname.startswith(prefixes)

    def _is_container_bridge_iface(self, ifname: str, info_kind: str | None) -> bool:
        if not ifname:
            return False
        if ifname == "docker0" or ifname.startswith(("br-", "podman", "cni-", "virbr", "incusbr", "lxcbr")):
            return True
        return info_kind == "bridge" and ifname.startswith(("docker", "podman", "cni", "virbr", "br-", "incus", "lxc"))

    def _parse_host_iface_addrs(self) -> dict[str, dict[str, list[str]]]:
        """Collect bare IPv4 and non-link-local IPv6 addresses keyed by interface name."""
        addr_map: dict[str, dict[str, list[str]]] = {}
        res = _run_probe(["ip", "-j", "addr", "show"], timeout=2.0)
        if res is None or res.returncode != 0:
            return addr_map
        try:
            items = json.loads(res.stdout)
        except Exception:
            return addr_map
        if not isinstance(items, list):
            return addr_map
        for iface in items:
            if not isinstance(iface, dict):
                continue
            ifname = iface.get("ifname")
            if not ifname:
                continue
            v4: list[str] = []
            v6: list[str] = []
            for ainfo in iface.get("addr_info", []):
                if not isinstance(ainfo, dict):
                    continue
                local = ainfo.get("local")
                fam = ainfo.get("family")
                scope = ainfo.get("scope")
                if not local or scope == "host":
                    continue
                if fam == "inet" and local not in v4:
                    v4.append(str(local))
                elif fam == "inet6":
                    if scope == "link" and not ifname.startswith(("wt", "tailscale")):
                        continue
                    if local not in v6:
                        v6.append(str(local))
            addr_map[ifname] = {"ipv4": v4, "ipv6": v6}
        return addr_map

    def _inspect_host_routes_and_links(self) -> dict:
        links_res = _run_probe(["ip", "-d", "-j", "link", "show"], timeout=2.0)
        links = []
        if links_res is not None and links_res.returncode == 0:
            try:
                parsed_links = json.loads(links_res.stdout)
                if isinstance(parsed_links, list):
                    links = parsed_links
            except Exception:
                links = []

        iface_addrs = self._parse_host_iface_addrs()
        iface_kinds = {}
        iface_states = {}
        host_vpn_ifaces = []
        host_lan_ips = []
        bridges = []
        veth_count = 0

        for item in links:
            if not isinstance(item, dict):
                continue
            ifname = item.get("ifname")
            if not ifname:
                continue
            linkinfo = item.get("linkinfo") or {}
            kind = linkinfo.get("info_kind")
            oper = item.get("operstate", "UNKNOWN")
            flags = item.get("flags", [])
            addrs = iface_addrs.get(ifname, {"ipv4": [], "ipv6": []})
            iface_kinds[ifname] = kind
            iface_states[ifname] = {"kind": kind, "operstate": oper, "up": "UP" in flags}
            if kind == "veth" or ifname.startswith("veth"):
                veth_count += 1
            if self._is_external_vpn_iface(ifname, kind):
                host_vpn_ifaces.append({
                    "ifname": ifname,
                    "kind": kind or "tunnel",
                    "operstate": oper,
                    "up": "UP" in flags,
                    "ipv4": list(addrs["ipv4"]),
                    "ipv6": list(addrs["ipv6"]),
                    "label": SEPARATED_LABEL,
                })
            elif self._is_container_bridge_iface(ifname, kind):
                bridges.append({
                    "ifname": ifname,
                    "kind": kind or "bridge",
                    "operstate": oper,
                    "up": "UP" in flags,
                    "ipv4": list(addrs["ipv4"]),
                    "ipv6": list(addrs["ipv6"]),
                    "label": SEPARATED_LABEL,
                })
            elif ifname != "lo" and "LOOPBACK" not in flags and (addrs["ipv4"] or addrs["ipv6"]):
                host_lan_ips.append({
                    "ifname": ifname,
                    "kind": kind or "ether",
                    "operstate": oper,
                    "up": "UP" in flags,
                    "ipv4": list(addrs["ipv4"]),
                    "ipv6": list(addrs["ipv6"]),
                })

        default_routes = []
        vpn_default_routes = []
        vpn_iface_names = {x["ifname"] for x in host_vpn_ifaces}

        for family_flag, fam in (("-4", "ipv4"), ("-6", "ipv6")):
            r_res = _run_probe(["ip", "-j", family_flag, "route", "show"], timeout=2.0)
            if r_res is None or r_res.returncode != 0:
                continue
            try:
                routes = json.loads(r_res.stdout)
            except Exception:
                continue
            if not isinstance(routes, list):
                continue
            for rt in routes:
                if not isinstance(rt, dict):
                    continue
                dst = rt.get("dst")
                dev = rt.get("dev")
                if dst in ("default", "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1") and dev:
                    entry = {
                        "family": fam,
                        "dst": dst,
                        "dev": dev,
                        "table": "main",
                        "metric": rt.get("metric"),
                        "gateway": rt.get("gateway"),
                    }
                    if dst == "default":
                        default_routes.append(entry)
                    if dev in vpn_iface_names:
                        vpn_default_routes.append(entry)

        # Inspect non-main policy tables (e.g. Tailscale table 52, wg-quick fwmark tables)
        seen_tables = set()
        for family_flag, fam in (("-4", "ipv4"), ("-6", "ipv6")):
            rule_res = _run_probe(["ip", "-j", family_flag, "rule", "show"], timeout=2.0)
            if rule_res is None or rule_res.returncode != 0:
                continue
            try:
                rules = json.loads(rule_res.stdout)
            except Exception:
                continue
            if not isinstance(rules, list):
                continue
            for rl in rules:
                if not isinstance(rl, dict):
                    continue
                tbl = rl.get("table")
                if not tbl or tbl in ("local", "main", "default", "unspec"):
                    continue
                if (fam, str(tbl)) in seen_tables:
                    continue
                seen_tables.add((fam, str(tbl)))
                t_res = _run_probe(["ip", "-j", family_flag, "route", "show", "table", str(tbl)], timeout=2.0)
                if t_res is None or t_res.returncode != 0:
                    continue
                try:
                    t_routes = json.loads(t_res.stdout)
                except Exception:
                    continue
                if not isinstance(t_routes, list):
                    continue
                for tr in t_routes:
                    if not isinstance(tr, dict):
                        continue
                    dev = tr.get("dev")
                    if tr.get("dst") == "default" and dev and dev in vpn_iface_names:
                        vpn_default_routes.append({
                            "family": fam,
                            "dst": "default",
                            "dev": dev,
                            "table": str(tbl),
                            "metric": tr.get("metric"),
                            "gateway": tr.get("gateway"),
                        })

        return {
            "host_vpn_ifaces": host_vpn_ifaces,
            "host_lan_ips": host_lan_ips,
            "bridges": bridges,
            "veth_count": veth_count,
            "default_routes": default_routes,
            "vpn_default_routes": vpn_default_routes,
        }

    def _service_unit_active(self, unit: str) -> tuple[bool, str]:
        res = _run_probe(["systemctl", "is-active", unit], timeout=2.0)
        if res is None:
            return False, "unknown"
        st = res.stdout.strip() or "unknown"
        return (res.returncode == 0 and st == "active"), st

    def _detect_external_vpns(self, host_vpn_ifaces: list) -> list:
        items = []
        iface_map = {x["ifname"]: x for x in host_vpn_ifaces}

        def _collect_ips(ifnames: list[str]) -> tuple[list[str], list[str]]:
            v4, v6 = [], []
            for n in ifnames:
                info = iface_map.get(n, {})
                for ip in info.get("ipv4", []):
                    if ip not in v4:
                        v4.append(ip)
                for ip in info.get("ipv6", []):
                    if ip not in v6:
                        v6.append(ip)
            return v4, v6

        # Tailscale
        ts_bin = shutil.which("tailscale") is not None
        ts_active, ts_state = self._service_unit_active("tailscaled.service")
        ts_ifaces = [x["ifname"] for x in host_vpn_ifaces if x["ifname"].startswith("tailscale")]
        if ts_bin or ts_active or ts_ifaces:
            backend_state = None
            exit_node_active = False
            if ts_bin and ts_active:
                res = _run_probe(["tailscale", "status", "--json"], timeout=2.0)
                if res is not None and res.returncode == 0:
                    try:
                        j = json.loads(res.stdout)
                        if isinstance(j, dict):
                            backend_state = j.get("BackendState")
                            exit_node_active = bool(j.get("ExitNodeStatus"))
                    except Exception:
                        pass
            ts_v4, ts_v6 = _collect_ips(ts_ifaces)
            items.append({
                "tool": "tailscale",
                "name": "Tailscale",
                "installed": ts_bin,
                "active": ts_active,
                "service_state": ts_state,
                "backend_state": backend_state,
                "exit_node_active": exit_node_active,
                "interfaces": ts_ifaces,
                "ipv4": ts_v4,
                "ipv6": ts_v6,
                "label": SEPARATED_LABEL,
            })

        # NetBird
        nb_bin = shutil.which("netbird") is not None
        nb_active, nb_state = self._service_unit_active("netbird.service")
        nb_ifaces = [x["ifname"] for x in host_vpn_ifaces if x["ifname"].startswith(("wt", "nb-"))]
        if nb_bin or nb_active or nb_ifaces:
            nb_status = None
            if nb_bin and nb_active:
                res = _run_probe(["netbird", "status", "--json"], timeout=2.0)
                if res is not None and res.returncode == 0:
                    try:
                        j = json.loads(res.stdout)
                        if isinstance(j, dict):
                            mgmt = j.get("management")
                            nb_status = mgmt.get("connected") if isinstance(mgmt, dict) else None
                    except Exception:
                        pass
            nb_v4, nb_v6 = _collect_ips(nb_ifaces)
            items.append({
                "tool": "netbird",
                "name": "NetBird",
                "installed": nb_bin,
                "active": nb_active,
                "service_state": nb_state,
                "management_connected": nb_status,
                "interfaces": nb_ifaces,
                "ipv4": nb_v4,
                "ipv6": nb_v6,
                "label": SEPARATED_LABEL,
            })

        # ZeroTier
        zt_bin = shutil.which("zerotier-cli") is not None
        zt_active, zt_state = self._service_unit_active("zerotier-one.service")
        zt_ifaces = [x["ifname"] for x in host_vpn_ifaces if x["ifname"].startswith("zt")]
        if zt_bin or zt_active or zt_ifaces:
            zt_v4, zt_v6 = _collect_ips(zt_ifaces)
            items.append({
                "tool": "zerotier",
                "name": "ZeroTier",
                "installed": zt_bin,
                "active": zt_active or bool(zt_ifaces),
                "service_state": zt_state,
                "interfaces": zt_ifaces,
                "ipv4": zt_v4,
                "ipv6": zt_v6,
                "label": SEPARATED_LABEL,
            })

        # Nebula
        neb_bin = shutil.which("nebula") is not None
        neb_active, neb_state = self._service_unit_active("nebula.service")
        neb_units = []
        nu_res = _run_probe([
            "systemctl", "list-units", "--type=service", "--state=active,activating",
            "--no-legend", "--plain", "nebula*.service",
        ], timeout=2.0)
        if nu_res is not None and nu_res.returncode == 0:
            neb_units = [ln.split()[0] for ln in nu_res.stdout.splitlines() if ln.strip()]
        neb_ifaces = [x["ifname"] for x in host_vpn_ifaces if x["ifname"].startswith("nebula")]
        if neb_bin or neb_active or neb_units or neb_ifaces:
            neb_v4, neb_v6 = _collect_ips(neb_ifaces)
            items.append({
                "tool": "nebula",
                "name": "Nebula",
                "installed": neb_bin,
                "active": neb_active or bool(neb_units) or bool(neb_ifaces),
                "service_state": neb_state,
                "units": neb_units,
                "interfaces": neb_ifaces,
                "ipv4": neb_v4,
                "ipv6": neb_v6,
                "label": SEPARATED_LABEL,
            })

        # Host-level WireGuard (outside vpnd namespaces)
        host_wg_ifaces = [x["ifname"] for x in host_vpn_ifaces if x.get("kind") == "wireguard"]
        wg_units = []
        u_res = _run_probe([
            "systemctl", "list-units", "--type=service", "--state=active,activating",
            "--no-legend", "--plain", "wg-quick@*.service",
        ], timeout=2.0)
        if u_res is not None and u_res.returncode == 0:
            wg_units = [ln.split()[0] for ln in u_res.stdout.splitlines() if ln.strip()]
        if host_wg_ifaces or wg_units:
            wg_v4, wg_v6 = _collect_ips(host_wg_ifaces)
            items.append({
                "tool": "wireguard-host",
                "name": "Host WireGuard",
                "installed": True,
                "active": bool(host_wg_ifaces or wg_units),
                "units": wg_units,
                "interfaces": host_wg_ifaces,
                "ipv4": wg_v4,
                "ipv6": wg_v6,
                "label": SEPARATED_LABEL,
            })

        # Other external VPN daemons / host TUN/TAP links
        other_units = []
        for pat in (
            "openvpn*.service",
            "mullvad-daemon.service",
            "nordvpnd.service",
            "protonvpn*.service",
            "cloudflare-warp.service",
        ):
            ores = _run_probe([
                "systemctl", "list-units", "--type=service", "--state=active,activating",
                "--no-legend", "--plain", pat,
            ], timeout=2.0)
            if ores is not None and ores.returncode == 0:
                for ln in ores.stdout.splitlines():
                    if ln.strip():
                        other_units.append(ln.split()[0])
        claimed = set(ts_ifaces + nb_ifaces + zt_ifaces + neb_ifaces + host_wg_ifaces)
        other_ifaces = [x["ifname"] for x in host_vpn_ifaces if x["ifname"] not in claimed]
        if other_units or other_ifaces:
            oth_v4, oth_v6 = _collect_ips(other_ifaces)
            items.append({
                "tool": "external-vpn-other",
                "name": "Other External VPN / Tunnel",
                "installed": True,
                "active": bool(other_units or other_ifaces),
                "units": sorted(set(other_units)),
                "interfaces": other_ifaces,
                "ipv4": oth_v4,
                "ipv6": oth_v6,
                "label": SEPARATED_LABEL,
            })

        return items

    @staticmethod
    def _is_loopback_bind(addr: str, zone: str = "") -> bool:
        if zone == "lo":
            return True
        clean = str(addr or "").strip().strip("[]").partition("%")[0]
        if not clean or clean in ("*", "0.0.0.0", "::"):
            return False
        try:
            ip = ipaddress.ip_address(clean)
        except ValueError:
            return False
        if ip.is_loopback:
            return True
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped and ip.ipv4_mapped.is_loopback:
            return True
        return False

    @classmethod
    def _normalize_container_ports(cls, raw_ports) -> tuple[str, list[dict]]:
        """Normalize Engine API `Ports` list into a display string and non-loopback host bindings."""
        if not isinstance(raw_ports, list):
            return "", []
        display: list[str] = []
        published: list[dict] = []
        seen_pub: set[tuple[str, int, str]] = set()
        for entry in raw_ports:
            if not isinstance(entry, dict):
                continue
            proto = str(entry.get("Type") or entry.get("protocol") or "tcp").strip().lower()
            if proto not in ("tcp", "udp"):
                proto = "tcp"
            priv = entry.get("PrivatePort") if entry.get("PrivatePort") is not None else entry.get("containerPort", entry.get("container_port"))
            pub = entry.get("PublicPort") if entry.get("PublicPort") is not None else entry.get("hostPort", entry.get("host_port"))
            ip_s = str(entry.get("IP") if entry.get("IP") is not None else (entry.get("hostIP") or entry.get("host_ip") or "")).strip()
            try:
                priv_i = int(priv) if priv is not None else 0
            except (TypeError, ValueError):
                priv_i = 0
            try:
                pub_i = int(pub) if pub is not None else 0
            except (TypeError, ValueError):
                pub_i = 0

            if pub_i > 0:
                bind = ip_s or "0.0.0.0"
                if ":" in bind and not bind.startswith("["):
                    bind_disp = f"[{bind}]"
                else:
                    bind_disp = bind
                target_s = f"->{priv_i}/{proto}" if priv_i > 0 else f"/{proto}"
                display.append(f"{bind_disp}:{pub_i}{target_s}")
                if not cls._is_loopback_bind(bind):
                    key = (proto, pub_i, bind)
                    if key not in seen_pub:
                        seen_pub.add(key)
                        published.append({
                            "proto": proto,
                            "host_port": pub_i,
                            "container_port": priv_i or pub_i,
                            "host_ip": bind,
                        })
            elif priv_i > 0:
                display.append(f"{priv_i}/{proto}")
        return ", ".join(display), published

    @classmethod
    def _parse_cli_ports_str(cls, ports_str: str) -> list[dict]:
        """Extract non-loopback host bindings from `docker ps`/`podman ps` Ports text."""
        if not ports_str:
            return []
        published: list[dict] = []
        seen: set[tuple[str, int, str]] = set()
        pat = re.compile(
            r"^\s*([\[\]0-9a-fA-F.:*%a-zA-Z0-9_-]*):(\d+)(?:-(\d+))?->\d+(?:-\d+)?/(tcp|udp)\s*$",
            re.IGNORECASE,
        )
        for chunk in str(ports_str).split(","):
            m = pat.match(chunk)
            if not m:
                continue
            bind = (m.group(1) or "0.0.0.0").strip().strip("[]")
            p_start = int(m.group(2))
            p_end = int(m.group(3)) if m.group(3) else p_start
            proto = m.group(4).lower()
            if cls._is_loopback_bind(bind):
                continue
            if p_end < p_start or (p_end - p_start) > 64:
                p_end = p_start
            for p_num in range(p_start, p_end + 1):
                if 1 <= p_num <= 65535 and (proto, p_num, bind) not in seen:
                    seen.add((proto, p_num, bind))
                    published.append({
                        "proto": proto,
                        "host_port": p_num,
                        "container_port": p_num,
                        "host_ip": bind,
                    })
        return published

    @staticmethod
    def _query_container_socket(sock_path: Path, timeout: float = 1.5) -> tuple[list | None, str | None]:
        """Query Docker/Podman compatible HTTP `/containers/json?all=1` over AF_UNIX using stdlib."""
        try:
            if not sock_path.exists() or not sock_path.is_socket():
                return None, "absent"
        except OSError as exc:
            return None, str(exc)

        class _UnixHTTPConnection(http.client.HTTPConnection):
            def __init__(self, path: str, tout: float):
                super().__init__("localhost", timeout=tout)
                self._unix_path = path

            def connect(self):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(self.timeout)
                s.connect(self._unix_path)
                self.sock = s

        conn = None
        try:
            conn = _UnixHTTPConnection(str(sock_path), timeout)
            conn.request("GET", "/containers/json?all=1", headers={"Host": "localhost"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                return None, f"HTTP {resp.status} from {sock_path}"
            data = json.loads(body.decode("utf-8", errors="replace"))
            if not isinstance(data, list):
                return None, f"Unexpected JSON type from {sock_path}"
            return data, None
        except Exception as exc:
            return None, str(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    @classmethod
    def _parse_socket_containers(cls, raw_list: list, runtime: str) -> list[dict]:
        containers: list[dict] = []
        for c in raw_list:
            if not isinstance(c, dict):
                continue
            raw_names = c.get("Names") or []
            if isinstance(raw_names, list):
                names_clean = [str(n).lstrip("/") for n in raw_names if str(n).strip()]
                name = ", ".join(names_clean)
            else:
                name = str(raw_names).lstrip("/")
            image = str(c.get("Image") or "")
            state = str(c.get("State") or "")
            status = str(c.get("Status") or "")
            net_map = ((c.get("NetworkSettings") or {}).get("Networks") or {}) if isinstance(c.get("NetworkSettings"), dict) else {}
            if isinstance(net_map, dict) and net_map:
                networks = ", ".join(sorted(str(k) for k in net_map.keys()))
            elif isinstance(c.get("Networks"), list):
                networks = ", ".join(str(k) for k in c["Networks"])
            else:
                networks = str(c.get("Networks") or "")
            ports_disp, pub_ports = cls._normalize_container_ports(c.get("Ports"))
            is_gluetun = "gluetun" in image.lower() or "gluetun" in name.lower()
            containers.append({
                "runtime": runtime,
                "id": str(c.get("Id") or c.get("ID") or "")[:12],
                "name": name,
                "image": image,
                "state": state,
                "status": status,
                "networks": networks,
                "ports": ports_disp,
                "published_ports": pub_ports if state.strip().lower() == "running" else [],
                "is_gluetun": is_gluetun,
                "label": SEPARATED_LABEL,
            })
        return containers

    def _get_running_container_lan_ports(self) -> tuple[list[int], list[int]]:
        """Collect published non-loopback TCP/UDP host ports of currently running containers via sockets."""
        tcp_ports: list[int] = []
        udp_ports: list[int] = []
        for sock_path, rt_name in ((DOCKER_SOCK_PATH, "docker"), (PODMAN_SOCK_PATH, "podman")):
            raw_list, _err = self._query_container_socket(sock_path, timeout=1.0)
            if raw_list is None:
                continue
            for c in self._parse_socket_containers(raw_list, rt_name):
                if str(c.get("state", "")).strip().lower() != "running":
                    continue
                for pp in c.get("published_ports", []):
                    p = int(pp.get("host_port", 0))
                    if not (1 <= p <= 65535):
                        continue
                    if pp.get("proto") == "udp":
                        udp_ports.append(p)
                    else:
                        tcp_ports.append(p)
        return tcp_ports, udp_ports

    def _detect_containers(self) -> dict:
        runtimes = {}
        containers = []

        docker_bin = shutil.which("docker") is not None
        docker_active, docker_state = self._service_unit_active("docker.service")
        docker_err = None
        docker_sock_data, docker_sock_err = self._query_container_socket(DOCKER_SOCK_PATH, timeout=1.5)
        if docker_sock_data is not None:
            docker_active = True
            containers.extend(self._parse_socket_containers(docker_sock_data, "docker"))
        elif docker_bin and (docker_active or DOCKER_SOCK_PATH.exists()):
            d_res = _run_probe(["docker", "ps", "-a", "--format", "{{json .}}"], timeout=2.0)
            if d_res is None:
                docker_err = "docker ps timed out"
            elif d_res.returncode != 0:
                docker_err = (d_res.stderr or d_res.stdout or f"rc={d_res.returncode}").strip()
            else:
                for ln in d_res.stdout.splitlines():
                    if not ln.strip():
                        continue
                    try:
                        c = json.loads(ln)
                    except Exception:
                        continue
                    if not isinstance(c, dict):
                        continue
                    name = str(c.get("Names") or "")
                    image = str(c.get("Image") or "")
                    state = str(c.get("State") or "")
                    ports_s = str(c.get("Ports") or "")
                    is_gluetun = "gluetun" in image.lower() or "gluetun" in name.lower()
                    containers.append({
                        "runtime": "docker",
                        "id": str(c.get("ID") or "")[:12],
                        "name": name,
                        "image": image,
                        "state": state,
                        "status": str(c.get("Status") or ""),
                        "networks": str(c.get("Networks") or ""),
                        "ports": ports_s,
                        "published_ports": self._parse_cli_ports_str(ports_s) if state.strip().lower() == "running" else [],
                        "is_gluetun": is_gluetun,
                        "label": SEPARATED_LABEL,
                    })
        elif docker_sock_err not in (None, "absent"):
            docker_err = docker_sock_err
        runtimes["docker"] = {
            "installed": docker_bin or DOCKER_SOCK_PATH.exists(),
            "active": docker_active,
            "service_state": docker_state,
            "error": docker_err,
        }

        podman_bin = shutil.which("podman") is not None
        podman_active, podman_state = self._service_unit_active("podman.service")
        if not podman_active:
            podman_sock_active, _ = self._service_unit_active("podman.socket")
            podman_active = podman_sock_active
        podman_err = None
        podman_sock_data, podman_sock_err = self._query_container_socket(PODMAN_SOCK_PATH, timeout=1.5)
        if podman_sock_data is not None:
            podman_active = True
            containers.extend(self._parse_socket_containers(podman_sock_data, "podman"))
        elif podman_bin and (podman_active or PODMAN_SOCK_PATH.exists()):
            p_res = _run_probe(["podman", "ps", "-a", "--format", "json"], timeout=2.0)
            if p_res is None:
                podman_err = "podman ps timed out"
            elif p_res.returncode != 0:
                podman_err = (p_res.stderr or p_res.stdout or f"rc={p_res.returncode}").strip()
            else:
                try:
                    plist = json.loads(p_res.stdout or "[]")
                except Exception:
                    plist = []
                for c in plist if isinstance(plist, list) else []:
                    if not isinstance(c, dict):
                        continue
                    names = c.get("Names") or []
                    name = str(names[0] if isinstance(names, list) and names else names)
                    image = str(c.get("Image") or "")
                    state = str(c.get("State") or "")
                    raw_ports = c.get("Ports")
                    if isinstance(raw_ports, list):
                        ports_s, pub_ports = self._normalize_container_ports(raw_ports)
                    else:
                        ports_s = str(raw_ports or "")
                        pub_ports = self._parse_cli_ports_str(ports_s)
                    is_gluetun = "gluetun" in image.lower() or "gluetun" in name.lower()
                    containers.append({
                        "runtime": "podman",
                        "id": str(c.get("Id") or c.get("ID") or "")[:12],
                        "name": name,
                        "image": image,
                        "state": state,
                        "status": str(c.get("Status") or ""),
                        "networks": ", ".join(c.get("Networks") or []) if isinstance(c.get("Networks"), list) else str(c.get("Networks") or ""),
                        "ports": ports_s,
                        "published_ports": pub_ports if state.strip().lower() == "running" else [],
                        "is_gluetun": is_gluetun,
                        "label": SEPARATED_LABEL,
                    })
        elif podman_sock_err not in (None, "absent"):
            podman_err = podman_sock_err
        runtimes["podman"] = {
            "installed": podman_bin or PODMAN_SOCK_PATH.exists(),
            "active": podman_active,
            "service_state": podman_state,
            "error": podman_err,
        }

        return {"runtimes": runtimes, "containers": containers}

    @staticmethod
    def _read_pid_cgroup_and_unit(pid: int) -> tuple[str, str]:
        """Inspect `/proc/<pid>/cgroup` to determine cgroup path and owning systemd unit."""
        cg_path = Path(f"/proc/{pid}/cgroup")
        try:
            text = cg_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return "", ""
        cg_rel = ""
        for ln in text.splitlines():
            if "::" in ln:
                _, _, sub = ln.partition("::")
                cg_rel = sub.strip().lstrip("/")
                if cg_rel:
                    break
        if not cg_rel:
            for ln in text.splitlines():
                parts = ln.split(":", 2)
                if len(parts) == 3 and parts[2].strip():
                    cg_rel = parts[2].strip().lstrip("/")
                    break
        if not cg_rel:
            return "", ""
        extracted = extract_system_service_from_cgroup(cg_rel)
        if extracted:
            return cg_rel, extracted[0]
        unit = ""
        for seg in reversed(cg_rel.split("/")):
            if seg.endswith(".service"):
                unit = seg
                break
        return cg_rel, unit

    @staticmethod
    def _port_in_intervals(port: int, intervals: tuple[tuple[int, int], ...]) -> bool:
        return any(lo <= port <= hi for lo, hi in intervals)

    def _discover_listening_sockets(
        self,
        container_info: dict,
        exp_lan_tcp: tuple[tuple[int, int], ...],
        exp_lan_udp: tuple[tuple[int, int], ...],
    ) -> list[dict]:
        """Discover non-loopback listening sockets via `ss -tulnpH` and merge container port bindings."""
        ct_port_map: dict[tuple[str, int], dict] = {}
        for c in container_info.get("containers", []):
            if str(c.get("state", "")).strip().lower() != "running":
                continue
            cname = str(c.get("name") or "").strip()
            rt_name = str(c.get("runtime") or "").strip()
            for pp in c.get("published_ports", []):
                proto = str(pp.get("proto") or "tcp").lower()
                hport = int(pp.get("host_port", 0))
                if not (1 <= hport <= 65535):
                    continue
                ct_port_map[(proto, hport)] = {
                    "container_name": cname,
                    "container_runtime": rt_name,
                    "bind_addr": str(pp.get("host_ip") or "0.0.0.0"),
                }

        entries: dict[tuple[str, int], dict] = {}
        pid_cache: dict[int, tuple[str, str]] = {}

        ss_res = _run_probe(["ss", "-tulnpH"], timeout=2.0)
        if ss_res is not None and ss_res.returncode == 0:
            for raw_ln in ss_res.stdout.splitlines():
                ln = raw_ln.strip()
                if not ln:
                    continue
                parts = ln.split(None, 6)
                if len(parts) < 5:
                    continue
                netid = parts[0].strip().lower()
                if netid in ("tcp", "tcp4", "tcp6"):
                    proto = "tcp"
                elif netid in ("udp", "udp4", "udp6"):
                    proto = "udp"
                else:
                    continue
                local_tok = parts[4].strip()
                addr_part, sep, port_str = local_tok.rpartition(":")
                if not sep:
                    continue
                try:
                    port = int(port_str)
                except ValueError:
                    continue
                if port < 1 or port > 65535:
                    continue
                addr_clean = addr_part.strip()
                if addr_clean.startswith("[") and addr_clean.endswith("]"):
                    addr_clean = addr_clean[1:-1]
                addr_no_zone, _, zone = addr_clean.partition("%")
                if self._is_loopback_bind(addr_no_zone, zone):
                    continue
                bind_disp = addr_clean or "*"

                proc_blob = parts[6] if len(parts) > 6 else ""
                proc_matches = re.findall(r'\("([^"]*)",pid=(\d+)', proc_blob)
                proc_name = ""
                pid: int | None = None
                if proc_matches:
                    proc_name = proc_matches[0][0]
                    try:
                        pid = int(proc_matches[0][1])
                    except ValueError:
                        pid = None

                cg_rel, sys_unit = "", ""
                if pid is not None:
                    if pid not in pid_cache:
                        pid_cache[pid] = self._read_pid_cgroup_and_unit(pid)
                    cg_rel, sys_unit = pid_cache[pid]

                ct_meta = ct_port_map.get((proto, port))
                container_name = ct_meta["container_name"] if ct_meta else ""
                container_runtime = ct_meta["container_runtime"] if ct_meta else ""
                source = "container" if container_name else "host"
                allowed = self._port_in_intervals(
                    port, exp_lan_tcp if proto == "tcp" else exp_lan_udp
                )
                is_kde = (
                    "kdeconnect" in proc_name.lower()
                    or "kdeconnect" in sys_unit.lower()
                    or "kdeconnect" in cg_rel.lower()
                )

                key = (proto, port)
                existing = entries.get(key)
                if existing is None:
                    entries[key] = {
                        "proto": proto,
                        "port": port,
                        "bind_addr": bind_disp,
                        "pid": pid,
                        "process": proc_name,
                        "cgroup": cg_rel,
                        "systemd_unit": sys_unit,
                        "container_name": container_name,
                        "container_runtime": container_runtime,
                        "source": source,
                        "is_kdeconnect": is_kde,
                        "allowed_on_lan": allowed,
                    }
                else:
                    if bind_disp != existing["bind_addr"] and bind_disp in ("*", "0.0.0.0", "::"):
                        existing["bind_addr"] = "*"
                    if not existing["process"] and proc_name:
                        existing["process"] = proc_name
                    if existing["pid"] is None and pid is not None:
                        existing["pid"] = pid
                        existing["cgroup"] = cg_rel
                        existing["systemd_unit"] = sys_unit
                    if is_kde:
                        existing["is_kdeconnect"] = True

        # Ensure published ports from running containers appear even without `ss` process visibility
        for (proto, port), ct_meta in ct_port_map.items():
            if (proto, port) in entries:
                continue
            entries[(proto, port)] = {
                "proto": proto,
                "port": port,
                "bind_addr": ct_meta["bind_addr"],
                "pid": None,
                "process": ct_meta["container_runtime"],
                "cgroup": "",
                "systemd_unit": f"{ct_meta['container_runtime']}.service" if ct_meta["container_runtime"] else "",
                "container_name": ct_meta["container_name"],
                "container_runtime": ct_meta["container_runtime"],
                "source": "container",
                "is_kdeconnect": False,
                "allowed_on_lan": self._port_in_intervals(
                    port, exp_lan_tcp if proto == "tcp" else exp_lan_udp
                ),
            }

        return sorted(
            entries.values(),
            key=lambda x: (0 if x["source"] == "container" else 1, x["port"], x["proto"]),
        )

    def get_external_snapshot(self) -> dict:
        net_info = self._inspect_host_routes_and_links()
        external_vpns = self._detect_external_vpns(net_info["host_vpn_ifaces"])
        container_info = self._detect_containers()
        exp_lan_tcp, exp_lan_udp = self._compute_expected_lan_sets()
        detected_ports = self._discover_listening_sockets(container_info, exp_lan_tcp, exp_lan_udp)

        vpn_routes = net_info["vpn_default_routes"]
        owns_default = len(vpn_routes) > 0
        if owns_default:
            devs = sorted({r["dev"] for r in vpn_routes})
            warning = {
                "active": True,
                "severity": "warning",
                "message": (
                    f"External host VPN interface ({', '.join(devs)}) owns the main/policy default route; "
                    "Direct routes and WireGuard endpoints are subject to the host's external routing."
                ),
                "interfaces": devs,
                "routes": vpn_routes,
            }
        else:
            warning = {
                "active": False,
                "severity": "none",
                "message": None,
                "interfaces": [],
                "routes": [],
            }

        return {
            "ok": True,
            "label": SEPARATED_LABEL,
            "external_vpn_owns_default_route": owns_default,
            "warning": warning,
            "default_routes": net_info["default_routes"],
            "host_lan_ips": net_info["host_lan_ips"],
            "host_vpn_interfaces": net_info["host_vpn_ifaces"],
            "external_vpns": external_vpns,
            "runtimes": container_info["runtimes"],
            "containers": container_info["containers"],
            "detected_ports": detected_ports,
            "bridges": net_info["bridges"],
            "veth_count": net_info["veth_count"],
        }

    def _refresh_cgroup_inode_cache(self) -> None:
        cg_root = Path("/sys/fs/cgroup")
        if not cg_root.is_dir():
            return
        cache = {}
        try:
            for top in cg_root.iterdir():
                if not top.is_dir() or top.name == "user.slice":
                    continue
                try:
                    st1 = top.stat()
                    rel1 = top.name
                    cache[st1.st_ino] = rel1
                except OSError:
                    continue
                for sub in top.iterdir():
                    if not sub.is_dir():
                        continue
                    try:
                        st2 = sub.stat()
                        rel2 = f"{rel1}/{sub.name}"
                        cache[st2.st_ino] = rel2
                    except OSError:
                        continue
                    if sub.name.endswith(".slice"):
                        try:
                            for leaf in sub.iterdir():
                                if not leaf.is_dir():
                                    continue
                                try:
                                    st3 = leaf.stat()
                                    cache[st3.st_ino] = f"{rel2}/{leaf.name}"
                                except OSError:
                                    continue
                        except OSError:
                            pass
        except OSError:
            pass
        with self.lock:
            self._cgroup_inode_cache = cache

    def _resolve_cgroup_rel_for_event(self, ev) -> str | None:
        for cid in (ev.cgroup_id, ev.ancestor_l3, ev.ancestor_l2):
            if cid and cid in self._cgroup_inode_cache:
                return self._cgroup_inode_cache[cid]
        if ev.pid and ev.pid > 0:
            try:
                cg_txt = Path(f"/proc/{ev.pid}/cgroup").read_text(encoding="utf-8", errors="ignore")
                for ln in cg_txt.splitlines():
                    if ln.startswith("0::"):
                        rel = ln[3:].strip().lstrip("/")
                        if rel:
                            return rel
            except OSError:
                pass
        self._refresh_cgroup_inode_cache()
        for cid in (ev.cgroup_id, ev.ancestor_l3, ev.ancestor_l2):
            if cid and cid in self._cgroup_inode_cache:
                return self._cgroup_inode_cache[cid]
        return None

    def _evaluate_unit_verdict(self, unit: str, svc_cg: str, depth: int, proto: int, dport: int) -> str:
        if proto == socket.IPPROTO_UDP and dport in (67, 547):
            return "allowed"
        rt = self._inspect_unit_runtime(unit)
        if not rt["is_host_netns"]:
            return "blocked" if rt["live_netns"] == "ns-offline" else "allowed"
        if depth == 2 or depth == 3:
            set_name = "service_direct_cgroups" if depth == 2 else "service_direct_cgroups_l3"
            try:
                elems = self._get_nft_set_elems(set_name)
                cg_fs = Path("/sys/fs/cgroup") / svc_cg
                ino_s = str(cg_fs.stat().st_ino) if cg_fs.exists() else None
                if svc_cg in elems or (ino_s is not None and ino_s in elems):
                    return "allowed"
            except Exception:
                pass
        return "blocked"

    def record_service_attempt(
        self,
        unit: str,
        *,
        cgroup: str = "",
        cgroup_depth: int = 2,
        verdict: str = "blocked",
        dst_ip: str = "",
        dport: int = 0,
        proto: int = 0,
        comm: str = "",
        ts: int | None = None,
        count: int = 1,
        resolve_systemd: bool = True,
    ) -> str:
        try:
            norm_unit = validate_service_unit_name(unit)
        except ValueError:
            return "ignored"
        cls = classify_service_unit(norm_unit, resolve_systemd=resolve_systemd)
        if cls == "vpnd_internal":
            return cls
        if cls == "external_separated":
            with self.lock:
                self.external_services_observed.add(norm_unit)
            return cls

        proto_name = {
            socket.IPPROTO_TCP: "tcp",
            socket.IPPROTO_UDP: "udp",
            socket.IPPROTO_ICMP: "icmp",
            58: "icmpv6",
        }.get(int(proto), str(proto) if proto else "ip")
        dest_str = f"[{dst_ip}]:{dport}" if (":" in dst_ip and dport) else (
            f"{dst_ip}:{dport}" if (dst_ip and dport) else dst_ip
        )
        now_ts = int(time.time()) if ts is None else int(ts)
        inc = max(1, int(count))

        with self.lock:
            entry = self.service_history.get(norm_unit)
            is_new_unit = entry is None
            if entry is None:
                entry = {
                    "unit": norm_unit,
                    "category": cls,
                    "first_seen": now_ts,
                    "last_seen": now_ts,
                    "allowed_attempts": 0,
                    "blocked_attempts": 0,
                    "last_dest": dest_str,
                    "last_proto": proto_name,
                    "last_verdict": verdict,
                    "last_comm": comm,
                    "cgroup": cgroup,
                    "cgroup_depth": int(cgroup_depth),
                }
                self.service_history[norm_unit] = entry
            entry["category"] = cls
            entry["last_seen"] = max(int(entry.get("last_seen", 0)), now_ts)
            if verdict == "allowed":
                entry["allowed_attempts"] = int(entry.get("allowed_attempts", 0)) + inc
            else:
                entry["blocked_attempts"] = int(entry.get("blocked_attempts", 0)) + inc
            if dest_str:
                entry["last_dest"] = dest_str
            entry["last_proto"] = proto_name
            entry["last_verdict"] = verdict
            if comm:
                entry["last_comm"] = comm
            if cgroup:
                entry["cgroup"] = cgroup
                entry["cgroup_depth"] = int(cgroup_depth)
            self._service_history_dirty = True
            if is_new_unit:
                self._service_history_new = True
            if verdict == "blocked":
                self._record_session_blocked_alert_locked(
                    norm_unit, entry, now_ts, category=cls
                )
        return cls

    def _record_session_blocked_alert_locked(
        self,
        unit: str,
        entry: dict,
        now_ts: int,
        *,
        category: str | None = None,
    ) -> None:
        if not is_alertable_blocked_service(
            unit, category=category, configured_policies=self.service_policies
        ):
            return
        seq = int(getattr(self, "_blocked_alert_seq", 0)) + 1
        self._blocked_alert_seq = seq
        alerts = getattr(self, "_session_blocked_alerts", None)
        if alerts is None:
            alerts = {}
            self._session_blocked_alerts = alerts
        existing = alerts.get(unit)
        first_seen = int(existing["first_seen"]) if existing else int(now_ts)
        alerts[unit] = {
            "unit": unit,
            "seq": seq,
            "first_seen": first_seen,
            "last_seen": max(int(entry.get("last_seen", now_ts)), now_ts),
            "count": int(entry.get("blocked_attempts", 1)),
        }

    def _build_recent_blocked_summary(
        self, *, disk_policies: dict | None = None
    ) -> tuple[list[dict], dict | None]:
        with self.lock:
            alerts = dict(getattr(self, "_session_blocked_alerts", {}))
            policies = dict(self.service_policies) if disk_policies is None else dict(disk_policies)
        items = []
        for unit, ev in alerts.items():
            if not is_alertable_blocked_service(unit, configured_policies=policies):
                continue
            items.append({
                "unit": str(ev.get("unit", unit)),
                "seq": int(ev.get("seq", 0)),
                "first_seen": int(ev.get("first_seen", 0)),
                "last_seen": int(ev.get("last_seen", 0)),
                "count": int(ev.get("count", 0)),
            })
        items.sort(key=lambda x: (x["seq"], x["last_seen"], x["unit"]), reverse=True)
        items = items[:MAX_RECENT_BLOCKED_SERVICES]
        return items, (items[0] if items else None)

    def _ensure_service_direct_cgroup_element(
        self,
        unit: str,
        svc_cg: str,
        depth: int,
        *,
        resolve_systemd: bool = False,
    ) -> bool:
        if depth not in (2, 3) or not svc_cg:
            return False
        set_name = "service_direct_cgroups" if depth == 2 else "service_direct_cgroups_l3"
        with self.lock:
            if not getattr(self, "sets_initialized", False):
                return False
            if not self._is_external_unit_auto_allowed_locked(
                unit, resolve_systemd=resolve_systemd
            ):
                return False
            try:
                cur_elems = self._get_nft_set_elems(set_name)
            except Exception:
                return False
            cg_fs = Path("/sys/fs/cgroup") / svc_cg
            ino_s = None
            if cg_fs.exists():
                try:
                    ino_s = str(cg_fs.stat().st_ino)
                except OSError:
                    ino_s = None
            if svc_cg in cur_elems or (ino_s is not None and ino_s in cur_elems):
                return True
            add_res = run_cmd(
                ["nft", "add", "element", "inet", "app_gate", set_name, f'{{ "{svc_cg}" }}'],
                check=False,
            )
            return add_res.returncode == 0

    def _on_ebpf_event(self, ev) -> None:
        cg_rel = self._resolve_cgroup_rel_for_event(ev)
        if not cg_rel:
            return
        extracted = extract_system_service_from_cgroup(cg_rel)
        if extracted is None:
            return
        unit, svc_cg, depth = extracted
        try:
            norm_unit = validate_service_unit_name(unit)
        except ValueError:
            return
        cls_hint = classify_service_unit_safe(norm_unit, resolve_systemd=True)
        if cls_hint is None:
            return
        if cls_hint == "external_separated" and not is_external_selftest_unit(norm_unit):
            with self.lock:
                auto_allow = self._is_external_unit_auto_allowed_locked(
                    norm_unit, resolve_systemd=True
                )
            if auto_allow:
                rt = self._inspect_unit_runtime(norm_unit)
                if (
                    rt["active_state"] in ("active", "activating", "deactivating", "reloading")
                    and rt["is_host_netns"]
                    and depth in (2, 3)
                ):
                    self._ensure_service_direct_cgroup_element(
                        norm_unit, svc_cg, depth, resolve_systemd=True
                    )
        verdict = self._evaluate_unit_verdict(norm_unit, svc_cg, depth, ev.proto, ev.dport)
        cls = self.record_service_attempt(
            norm_unit,
            cgroup=svc_cg,
            cgroup_depth=depth,
            verdict=verdict,
            dst_ip=ev.dst_ip,
            dport=ev.dport,
            proto=ev.proto,
            comm=ev.comm,
            count=1,
            resolve_systemd=True,
        )
        if cls in ("controllable", "system_critical") and getattr(ev, "hook", 0) != 5:
            with self.lock:
                self._ebpf_ringbuf_counts[ev.cgroup_id] = self._ebpf_ringbuf_counts.get(ev.cgroup_id, 0) + 1

    def _sync_ebpf_stats_deltas(self) -> None:
        if self._ebpf_monitor is None or not self._ebpf_active:
            return
        self._ebpf_monitor.drain_once()
        stats = self._ebpf_monitor.read_stats()
        for cid, (attempts, egress, _ln, _ls) in stats.items():
            prev_att, prev_egr = self._ebpf_last_counts.get(cid, (0, 0))
            self._ebpf_last_counts[cid] = (attempts, egress)
            d_att = max(0, attempts - prev_att)
            with self.lock:
                cur_rb = self._ebpf_ringbuf_counts.get(cid, 0)
                prev_rb = self._ebpf_last_rb_synced.get(cid, 0)
                self._ebpf_last_rb_synced[cid] = cur_rb
            d_rb = max(0, cur_rb - prev_rb)
            excess = max(0, d_att - d_rb)
            if excess <= 0:
                continue
            cg_rel = self._cgroup_inode_cache.get(cid)
            if not cg_rel:
                self._refresh_cgroup_inode_cache()
                cg_rel = self._cgroup_inode_cache.get(cid)
            if not cg_rel:
                continue
            extracted = extract_system_service_from_cgroup(cg_rel)
            if extracted is None:
                continue
            unit, svc_cg, depth = extracted
            with self.lock:
                if unit in self.service_history:
                    verdict = self._evaluate_unit_verdict(unit, svc_cg, depth, 0, 0)
                    key = "allowed_attempts" if verdict == "allowed" else "blocked_attempts"
                    now_ts = int(time.time())
                    entry = self.service_history[unit]
                    entry[key] = int(entry.get(key, 0)) + excess
                    entry["last_seen"] = now_ts
                    self._service_history_dirty = True
                    if verdict == "blocked":
                        self._record_session_blocked_alert_locked(
                            unit, entry, now_ts, category=entry.get("category")
                        )

    def _start_service_ebpf_monitor(self) -> None:
        self._refresh_cgroup_inode_cache()
        try:
            lib_dir = str(Path(__file__).resolve().parent)
            if lib_dir not in sys.path:
                sys.path.insert(0, lib_dir)
            import vpnd_ebpf
            mon = vpnd_ebpf.ServiceEBPFMonitor(on_event=self._on_ebpf_event)
            if mon.start():
                self._ebpf_monitor = mon
                self._ebpf_active = True
                self._ebpf_error = None
            else:
                self._ebpf_monitor = None
                self._ebpf_active = False
                self._ebpf_error = mon.error or "Failed to initialize eBPF cgroup monitor"
        except Exception as exc:
            self._ebpf_monitor = None
            self._ebpf_active = False
            self._ebpf_error = str(exc)

    def _stop_service_ebpf_monitor(self) -> None:
        if self._ebpf_monitor is not None:
            try:
                self._ebpf_monitor.drain_once()
                self._sync_ebpf_stats_deltas()
                self._ebpf_monitor.stop()
            except Exception as exc:
                print(f"[vpnd] Error stopping eBPF monitor: {exc}", flush=True)
            self._ebpf_monitor = None
        self._ebpf_active = False

    def service_cgroup_inotify_watcher(self) -> None:
        """Watch /sys/fs/cgroup/system.slice for service starts/stops to reconcile cgroups promptly."""
        try:
            import ctypes
            import ctypes.util
            libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
            IN_CREATE = 0x00000100
            IN_DELETE = 0x00000200
            IN_CLOEXEC = 0x00080000
            IN_NONBLOCK = 0x00000800
            ifd = libc.inotify_init1(IN_CLOEXEC | IN_NONBLOCK)
            if ifd < 0:
                return
            watch_dirs = ["/sys/fs/cgroup/system.slice"]
            for p in Path("/sys/fs/cgroup/system.slice").glob("system-*.slice"):
                if p.is_dir():
                    watch_dirs.append(str(p))
            for wd_path in watch_dirs:
                if os.path.isdir(wd_path):
                    libc.inotify_add_watch(ifd, wd_path.encode(), IN_CREATE | IN_DELETE)
        except Exception:
            return

        poller = select.poll()
        poller.register(ifd, select.POLLIN)
        try:
            while self.running:
                evts = poller.poll(1000)
                if not evts:
                    continue
                try:
                    os.read(ifd, 4096)
                except OSError:
                    pass
                self._refresh_cgroup_inode_cache()
                with self.lock:
                    if self.sets_initialized:
                        try:
                            self._reconcile_service_cgroups()
                        except Exception:
                            pass
        finally:
            try:
                os.close(ifd)
            except OSError:
                pass

    @staticmethod
    def _match_ecosystem_spec(unit: str) -> dict | None:
        unit_l = str(unit).strip().lower()
        for spec in ECOSYSTEM_SERVICE_SPECS:
            if spec.get("match_exact") and unit_l == spec["match_exact"].lower():
                return spec
            if spec.get("match_prefix") and unit_l.startswith(spec["match_prefix"].lower()):
                return spec
        return None

    def _discover_installed_ecosystem_units(self) -> list[tuple[str, dict]]:
        """Discover known ecosystem systemd services that are actually installed/loaded on this host."""
        found: dict[str, dict] = {}
        uf_res = _run_probe(
            ["systemctl", "list-unit-files", "--type=service", "--no-legend", "--plain"],
            timeout=2.0,
        )
        if uf_res is not None and uf_res.returncode == 0:
            for ln in uf_res.stdout.splitlines():
                parts = ln.split()
                if not parts:
                    continue
                unit = parts[0].strip()
                if "@.service" in unit:
                    continue
                spec = self._match_ecosystem_spec(unit)
                if spec is not None:
                    try:
                        found[validate_service_unit_name(unit)] = spec
                    except ValueError:
                        continue

        u_res = _run_probe(
            ["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain"],
            timeout=2.0,
        )
        if u_res is not None and u_res.returncode == 0:
            for ln in u_res.stdout.splitlines():
                parts = ln.split()
                if not parts:
                    continue
                tok = parts[0].strip()
                if not tok.endswith(".service") or tok.startswith("●"):
                    if len(parts) > 1 and parts[1].endswith(".service"):
                        tok = parts[1].strip()
                    else:
                        continue
                spec = self._match_ecosystem_spec(tok)
                if spec is not None and "@." not in tok:
                    try:
                        found[validate_service_unit_name(tok)] = spec
                    except ValueError:
                        continue

        return sorted(found.items(), key=lambda kv: kv[0])

    def _build_app_presets_snapshot(self, disk_policies: dict, installed_eco: dict) -> list[dict]:
        """App-level hardcoded presets removed in v3.2.0 in favor of dynamic port & unit discovery."""
        return []

    def get_services_snapshot(self) -> dict:
        self._sync_ebpf_stats_deltas()
        with self.lock:
            policies = dict(self.service_policies)
            history = {k: dict(v) for k, v in self.service_history.items()}
            profs = dict(self.profiles)
            cur_ns = dict(self.current_profile_ns)
            eff_global = self.resolve_effective_route("global")
            auto_allow_ext = bool(self.config.get("auto_allow_external_services", True))
            ebpf_ok = self._ebpf_active
            ebpf_err = self._ebpf_error
            ext_count = len(self.external_services_observed)

        # Refresh policies from disk so Manager sees recent vpn-admin writes immediately
        disk_err = None
        disk_policies = {}
        if SERVICES_FILE.exists():
            try:
                raw = json.loads(SERVICES_FILE.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    for k, v in raw.items():
                        disk_policies[str(k)] = str(v)
                else:
                    disk_err = "services.json is not a JSON object"
            except Exception as exc:
                disk_err = redact_secrets(str(exc))
        else:
            disk_policies = policies

        installed_eco = dict(self._discover_installed_ecosystem_units())
        active_ext = self._discover_active_external_units()
        ctrl_hist_units = set()
        for u, h in history.items():
            cat = h.get("category") or classify_service_unit_safe(u, resolve_systemd=False)
            if cat in ("controllable", "external_separated"):
                ctrl_hist_units.add(u)
        all_ctrl_units = sorted(
            ctrl_hist_units
            | set(disk_policies.keys())
            | set(installed_eco.keys())
            | active_ext
        )

        controllable_items = []
        for unit in all_ctrl_units:
            cls = classify_service_unit_safe(unit, resolve_systemd=False)
            if cls not in ("controllable", "external_separated"):
                continue
            hist = history.get(unit, {})
            explicit_policy = disk_policies.get(unit)
            has_explicit_policy = explicit_policy is not None
            auto_allowed = False
            if cls == "external_separated":
                if explicit_policy in ("block", "direct"):
                    policy = explicit_policy
                elif auto_allow_ext and not is_external_selftest_unit(unit):
                    policy = "direct"
                    auto_allowed = True
                else:
                    policy = "block"
            else:
                policy = explicit_policy if explicit_policy is not None else "block"
            eff_target = self.resolve_effective_route(policy) if policy in ("global", "direct", "offline") else policy
            profile_missing = eff_target not in ("block", "direct", "offline") and eff_target not in profs

            rt = self._inspect_unit_runtime(unit)
            is_running = rt["active_state"] in ("active", "activating", "reloading")
            active_route = ""
            if is_running:
                if not rt["is_host_netns"]:
                    ns_name = rt["live_netns"] or ""
                    if ns_name == "ns-offline":
                        active_route = "offline"
                    else:
                        matched_prof = None
                        for p_name, meta in self.netns_meta.items():
                            if p_name == ns_name:
                                matched_prof = meta.get("profile")
                                break
                        if not matched_prof:
                            m_ns = re.match(r"^ns-([a-zA-Z0-9_-]+)-g\d+$", ns_name)
                            matched_prof = m_ns.group(1) if m_ns else ns_name
                        active_route = matched_prof or ns_name
                else:
                    in_direct = False
                    if rt["cgroup"] and rt["cgroup_depth"] in (2, 3):
                        sname = "service_direct_cgroups" if rt["cgroup_depth"] == 2 else "service_direct_cgroups_l3"
                        try:
                            elems = self._get_nft_set_elems(sname)
                            cg_fs = Path("/sys/fs/cgroup") / rt["cgroup"]
                            ino_s = str(cg_fs.stat().st_ino) if cg_fs.exists() else None
                            in_direct = rt["cgroup"] in elems or (ino_s is not None and ino_s in elems)
                        except Exception:
                            in_direct = False
                    active_route = "direct" if in_direct else "block"
            elif auto_allowed:
                active_route = "direct"

            needs_restart = False
            if is_running:
                if eff_target == "block":
                    needs_restart = (not rt["is_host_netns"]) or rt["dropin_present"] or rt["has_dns_bind"]
                elif eff_target == "direct":
                    if auto_allowed and not has_explicit_policy:
                        needs_restart = not rt["is_host_netns"]
                    else:
                        needs_restart = (not rt["is_host_netns"]) or (not rt["has_dns_bind"]) or (not rt["dropin_present"])
                elif eff_target == "offline":
                    needs_restart = (rt["live_netns"] != "ns-offline") or (not rt["dropin_present"])
                else:
                    expected_ns = "ns-offline" if profile_missing else cur_ns.get(eff_target)
                    needs_restart = (rt["live_netns"] != expected_ns) or (not rt["dropin_present"])

            eco_spec = installed_eco.get(unit) or self._match_ecosystem_spec(unit)
            is_installed = (unit in installed_eco) or (rt["load_state"] == "loaded")
            if unit in disk_policies and hist:
                source = "both"
            elif unit in disk_policies:
                source = "enrolled"
            elif hist:
                source = "discovered"
            else:
                source = "installed-preset"

            controllable_items.append({
                "unit": unit,
                "policy": policy,
                "effective_target": eff_target,
                "category": cls,
                "external_direct_only": (cls == "external_separated"),
                "auto_allowed": auto_allowed,
                "has_explicit_policy": has_explicit_policy,
                "installed": is_installed,
                "preset_id": eco_spec["preset_id"] if eco_spec else "",
                "preset_label": eco_spec["preset_label"] if eco_spec else "",
                "preset_summary": eco_spec["preset_summary"] if eco_spec else "",
                "recommended_policy": eco_spec["recommended_policy"] if eco_spec else "",
                "active_state": rt["active_state"],
                "sub_state": rt["sub_state"],
                "active_route": active_route,
                "active_netns": rt["live_netns"] or "",
                "needs_restart": needs_restart,
                "dropin_present": rt["dropin_present"],
                "profile_missing": profile_missing,
                "cgroup": rt["cgroup"] or hist.get("cgroup", ""),
                "cgroup_depth": rt["cgroup_depth"] or int(hist.get("cgroup_depth", 2)),
                "allowed_attempts": int(hist.get("allowed_attempts", 0)),
                "blocked_attempts": int(hist.get("blocked_attempts", 0)),
                "first_seen": int(hist.get("first_seen", 0)),
                "last_seen": int(hist.get("last_seen", 0)),
                "last_dest": str(hist.get("last_dest", "")),
                "last_proto": str(hist.get("last_proto", "")),
                "last_verdict": str(hist.get("last_verdict", "")),
                "source": source,
            })

        # System Critical section: active core networking units + any observed protected services
        sys_units_seen = {}
        for u, h in history.items():
            cls_u = classify_service_unit_safe(u, resolve_systemd=False)
            if cls_u is None:
                continue
            if h.get("category") == "system_critical" or cls_u == "system_critical":
                sys_units_seen[u] = h
        for core_u in CORE_SYSTEM_CRITICAL_UNITS:
            rt_core = self._inspect_unit_runtime(core_u)
            canon = rt_core["id"] or core_u
            if rt_core["active_state"] in ("active", "activating", "reloading"):
                if canon not in sys_units_seen and core_u not in sys_units_seen:
                    sys_units_seen[canon] = {"unit": canon, "cgroup": rt_core["cgroup"]}

        system_critical_items = []
        for u in sorted(sys_units_seen.keys()):
            h = sys_units_seen[u]
            rt = self._inspect_unit_runtime(u)
            system_critical_items.append({
                "unit": u,
                "label": SYSTEM_CRITICAL_LABEL,
                "active_state": rt["active_state"],
                "sub_state": rt["sub_state"],
                "cgroup": rt["cgroup"] or str(h.get("cgroup", "")),
                "allowed_attempts": int(h.get("allowed_attempts", 0)),
                "blocked_attempts": int(h.get("blocked_attempts", 0)),
                "last_seen": int(h.get("last_seen", 0)),
                "last_dest": str(h.get("last_dest", "")),
                "last_proto": str(h.get("last_proto", "")),
                "last_verdict": str(h.get("last_verdict", "")),
            })

        app_presets = self._build_app_presets_snapshot(disk_policies, installed_eco)
        recent_blocked, last_blocked = self._build_recent_blocked_summary(disk_policies=disk_policies)
        return {
            "ok": True,
            "ebpf_active": ebpf_ok,
            "ebpf_error": ebpf_err,
            "auto_allow_external_services": auto_allow_ext,
            "system_critical_label": SYSTEM_CRITICAL_LABEL,
            "external_direct_only_label": SEPARATED_DIRECT_ONLY_LABEL,
            "effective_global": eff_global,
            "services": controllable_items,
            "system_critical": system_critical_items,
            "app_presets": app_presets,
            "external_observed_count": ext_count,
            "recent_blocked_services": recent_blocked,
            "last_blocked_event": last_blocked,
            "services_path": str(SERVICES_FILE),
            "history_path": str(SERVICE_HISTORY_FILE),
            "services_error": disk_err,
        }

    def resolve_endpoint_host(self, host: str, port: int = 51820) -> dict:
        """Resolve an endpoint hostname cleanly even while app_gate blocks host systemd-resolved."""
        clean_host = _validate_origin_hostname(str(host))
        if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
            raise ValueError("port must be an integer between 1 and 65535")

        app_gate_up = run_cmd(["nft", "list", "table", "inet", "app_gate"], check=False).returncode == 0
        if not app_gate_up:
            ip_s, port_r, ver, norm = resolve_hostname_to_ip(clean_host, port)
            return {
                "ok": True,
                "host": clean_host,
                "ip": ip_s,
                "port": port_r,
                "family": ver,
                "endpoint": norm,
            }

        with self.lock:
            _gen_name, _gen_dir, dns_binds, nss_bind = self.prepare_direct_dns_generation()
            pinned = getattr(self, "_pinned_dns_gens", None)
            if pinned is None:
                pinned = {}
                self._pinned_dns_gens = pinned
            pinned[_gen_name] = pinned.get(_gen_name, 0) + 1

        tag = uuid.uuid4().hex[:8]
        cmd = [
            "systemd-run", "--system", "--wait", "--pipe", "--collect", "--quiet",
            "--slice=vpnddirect.slice",
            f"--unit=vpnd-dnsprobe-{tag}.service",
            "-p", "Type=exec",
            "-p", "NFTSet=cgroup:inet:app_gate:direct_cgroups",
        ]
        for bind_spec in dns_binds:
            cmd.extend(["-p", f"BindReadOnlyPaths={bind_spec}"])
        cmd.extend(["-p", f"BindReadOnlyPaths={nss_bind}"])
        cmd.extend(["--", sys.executable, "-c", _RESOLVE_ENDPOINT_SCRIPT, clean_host, str(port)])
        try:
            res = run_cmd(cmd, check=False, input_text="", timeout=15)
        finally:
            with self.lock:
                cnt = pinned.get(_gen_name, 0)
                if cnt <= 1:
                    pinned.pop(_gen_name, None)
                else:
                    pinned[_gen_name] = cnt - 1
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()
            raise RuntimeError(f"Failed to resolve '{clean_host}' via Direct DNS: {detail or f'rc={res.returncode}'}")
        try:
            out_lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
            data = json.loads(out_lines[-1])
            ip_obj = ipaddress.ip_address(str(data["ip"]))
        except Exception as exc:
            err_tail = (res.stderr or "").strip()
            raise RuntimeError(
                f"Invalid resolver probe response for '{clean_host}': {exc}"
                + (f" (stderr={err_tail})" if err_tail else "")
            ) from exc
        norm = f"[{ip_obj}]:{port}" if ip_obj.version == 6 else f"{ip_obj}:{port}"
        return {
            "ok": True,
            "host": clean_host,
            "ip": str(ip_obj),
            "port": port,
            "family": ip_obj.version,
            "endpoint": norm,
        }

    def handle_request(self, uid: int, req: dict):
        act = req.get("action")
        if act == "get_profiles":
            return self.get_profiles_snapshot()
        if act == "get_config":
            return self.get_config_snapshot()
        if act == "get_diagnostics":
            return self.get_diagnostics_snapshot(log_lines=req.get("log_lines", 50))
        if act == "get_external":
            return self.get_external_snapshot()
        if act == "get_services":
            return self.get_services_snapshot()
        if act == "resolve_endpoint":
            return self.resolve_endpoint_host(req.get("host", ""), req.get("port", 51820))

        with self.lock:
            if act == "status":
                self.reconstruct_active_units()
                try:
                    self.verify_firewall_integrity()
                    fw_ok, fw_err = True, None
                except Exception as e:
                    fw_ok, fw_err = False, str(e)
                missing_direct = self._find_missing_direct_cgroups()
                recent_blocked, last_blocked = self._build_recent_blocked_summary()
                return {
                    "ok": True,
                    "firewall_ok": fw_ok,
                    "firewall_error": fw_err,
                    "direct_cgroups_ok": len(missing_direct) == 0,
                    "missing_direct_cgroups": missing_direct,
                    "direct_cgroup_level": self.direct_cgroup_level,
                    "state": self.state,
                    "profiles": list(self.profiles.keys()),
                    "current_namespaces": self.current_profile_ns,
                    "effective_global": self.resolve_effective_route("global"),
                    "active_units": self.active_units,
                    "last_tamper_event": self.last_tamper_event,
                    "notify_blocked_services": bool(self.config.get("notify_blocked_services", True)),
                    "recent_blocked_services": recent_blocked,
                    "last_blocked_event": last_blocked,
                }
            if act == "details":
                return {"ok": True, "details": self.get_details()}
            if act == "set_global_enabled":
                self.state["global_enabled"] = bool(req["value"])
                self._save_state()
                if self.sets_initialized:
                    self._sync_service_runtime_links()
                    self._reconcile_service_cgroups()
                return {"ok": True, "state": self.state}
            if act == "set_global_route":
                r = req["route"]
                if r not in ("direct", "offline", *self.profiles.keys()):
                    return {"ok": False, "error": f"Invalid global route: {r}"}
                self.state["global_route"] = r
                self._save_state()
                if self.sets_initialized:
                    self._sync_service_runtime_links()
                    self._reconcile_service_cgroups()
                return {"ok": True, "state": self.state}
            if act == "set_follow_global":
                v = bool(req["value"])
                self.state["follow_global"] = v
                if v:
                    self.state["always_open_picker"] = False
                self._save_state()
                return {"ok": True, "state": self.state}
            if act == "set_always_open_picker":
                if self.state["follow_global"]:
                    return {"ok": False, "error": "Locked while Follow Global VPN is ON"}
                self.state["always_open_picker"] = bool(req["value"])
                self._save_state()
                return {"ok": True, "state": self.state}
            if act == "set_app_default":
                app_id = req["app_id"]
                if (
                    not isinstance(app_id, str)
                    or not app_id
                    or len(app_id) > 128
                    or "/" in app_id
                    or any(c.isspace() or ord(c) < 32 for c in app_id)
                ):
                    return {"ok": False, "error": "Invalid app_id"}
                if app_id in SKIP_AUTOSTART_APP_IDS:
                    return {"ok": False, "error": f"App '{app_id}' is managed by vpnd"}
                r = req["route"]
                if r is None:
                    self.state["app_defaults"].pop(app_id, None)
                else:
                    if r not in ("global", "direct", "offline", *self.profiles.keys()):
                        return {"ok": False, "error": f"Invalid default route: {r}"}
                    self.state["app_defaults"][app_id] = r
                self._save_state()
                return {"ok": True, "state": self.state}
            if act == "launch":
                res = self.launch_app(uid, req)
                return {"ok": True, **res}
            if act == "reload":
                res = self.reload_profiles()
                return {"ok": True, **res}
            return {"ok": False, "error": f"Unknown action: {act}"}

    def netlink_watcher(self):
        try:
            ipr = IPRoute()
            ipr.bind()
        except Exception:
            return
        last_refresh = 0
        while self.running:
            try:
                msgs = ipr.get()
                relevant = any(m.get("event") in ("RTM_NEWROUTE", "RTM_NEWADDR") for m in msgs)
                now = time.time()
                if relevant and now - last_refresh > 3:
                    last_refresh = now
                    self.dns_probe_cache = (None, 0.0)
                    time.sleep(1.5)
                    with self.lock:
                        self._last_netlink_refresh_monotonic = time.monotonic()
                        existing = self._list_netns()
                        for ns, meta in list(self.netns_meta.items()):
                            if ns not in existing:
                                continue
                            for peer in meta.get("peers", []):
                                run_cmd([
                                    "ip", "netns", "exec", ns, "wg", "set", "wg0",
                                    "peer", peer["pubkey"], "endpoint", peer["endpoint"],
                                ], check=False)
            except Exception:
                time.sleep(2)

    def watchdog_loop(self):
        tick = 0
        missing_since = {}
        while self.running:
            with self.lock:
                try:
                    try:
                        try:
                            self.verify_firewall_integrity()
                        except Exception as fw_err:
                            err_s = str(fw_err)
                            # If only exited vpnd-direct/dnsprobe or configured direct-service handles remain,
                            # sweep those first before escalating to a full ruleset restore.
                            swept = False
                            if "Unauthorized @direct_cgroups entry detected:" in err_s:
                                self._purge_stale_direct_cgroups(managed_service_only=True)
                                swept = True
                            if "Unauthorized @service_direct_cgroups" in err_s:
                                self._purge_stale_service_direct_cgroups(configured_only=True)
                                swept = True
                            if self.config.get("auto_allow_container_lan_ports") and (
                                "Set 'lan_inbound_tcp_ports' mismatch" in err_s
                                or "Set 'lan_inbound_udp_ports' mismatch" in err_s
                            ):
                                self._sync_lan_inbound_sets()
                                swept = True
                            if swept:
                                self.verify_firewall_integrity()
                            else:
                                raise
                    except Exception as fw_err:
                        print(f"[vpnd] Firewall tamper detected ({fw_err}); restoring trusted ruleset...", flush=True)
                        self.restore_trusted_firewall(str(fw_err))
                    if tick % 3 == 0:
                        try:
                            self.reconcile_runtime(resync_direct=False)
                        except Exception as rec_err:
                            print(f"[vpnd] Runtime reconcile integrity failure ({rec_err}); restoring trusted ruleset...", flush=True)
                            self.restore_trusted_firewall(str(rec_err))
                    if any(m.get("route") == "direct" for m in self.active_units.values()):
                        self.reconstruct_active_units()
                        now = time.monotonic()
                        missing_list = self._find_missing_direct_cgroups()
                        missing_units = {m["unit"] for m in missing_list if m.get("unit")}
                        for u in list(missing_since):
                            if u not in missing_units:
                                missing_since.pop(u, None)
                        for u in missing_units:
                            first_seen = missing_since.setdefault(u, now)
                            if now - first_seen >= 10.0:
                                ok, info = self._verify_direct_unit(u, allow_resync=True)
                                if ok:
                                    print(f"[vpnd] Watchdog restored missing @direct_cgroups entry for {u}", flush=True)
                                    missing_since.pop(u, None)
                                else:
                                    print(f"[vpnd] Watchdog failed to restore {u} ({info}); stopping Direct unit fail-closed", flush=True)
                                    run_cmd(["systemctl", "stop", u], check=False)
                                    self.active_units.pop(u, None)
                                    missing_since.pop(u, None)
                    else:
                        missing_since.clear()
                    if self._ebpf_active and tick % 2 == 0:
                        self._sync_ebpf_stats_deltas()
                    if self._service_history_dirty and (
                        self._service_history_new or (time.monotonic() - self._last_history_flush >= 6.0)
                    ):
                        self._save_service_history()
                except Exception as e:
                    print(f"[vpnd] Critical firewall/runtime integrity failure: {e}", flush=True)
                finally:
                    if self.running:
                        sd_notify("WATCHDOG=1")
            tick += 1
            time.sleep(3)

    def request_shutdown(self, _signum=None, _frame=None) -> None:
        """Async-signal-safe shutdown wakeup so serve() flushes state/history cleanly."""
        self.running = False
        wfd = self._stop_w
        if wfd is not None:
            try:
                os.write(wfd, b"q")
            except OSError:
                pass

    def serve(self):
        if not is_system_activated():
            print(
                "[vpnd] System is not activated yet — run `sudo vpn-setup activate` or click Activate System in Manager; exiting without lockdown.",
                flush=True,
            )
            sys.exit(78)
        self.systemd_version = check_systemd_version()
        RUN_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(RUN_DIR, 0o755)
        self.inspect_resolv_target()
        try:
            self.verify_firewall_integrity(check_sets=False)
            self.reload_profiles()
        except Exception as boot_err:
            print(
                f"[vpnd] Startup firewall verification failed ({boot_err}); attempting trusted ruleset recovery...",
                flush=True,
            )
            try:
                self.restore_trusted_firewall(f"startup recovery: {boot_err}")
            except Exception as rec_err:
                print(
                    f"[vpnd] Startup recovery failed; remaining fail-closed for status/watchdog retry: {rec_err}",
                    flush=True,
                )

        gid = grp.getgrnam("wheel").gr_gid
        if SOCK_PATH.exists():
            SOCK_PATH.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(SOCK_PATH))
            os.chown(SOCK_PATH, 0, gid)
            os.chmod(SOCK_PATH, 0o660)
            srv.listen(32)
            srv.setblocking(False)
        except Exception:
            srv.close()
            raise

        self._stop_r, self._stop_w = os.pipe()
        for pfd in (self._stop_r, self._stop_w):
            os.set_blocking(pfd, False)
            os.set_inheritable(pfd, False)

        prev_handlers = {}
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGTERM, signal.SIGINT):
                prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, self.request_shutdown)

        self._start_service_ebpf_monitor()
        threading.Thread(target=self.netlink_watcher, daemon=True).start()
        threading.Thread(target=self.watchdog_loop, daemon=True).start()
        threading.Thread(target=self.service_cgroup_inotify_watcher, daemon=True).start()
        sd_notify("READY=1")

        poller = select.poll()
        poller.register(srv.fileno(), select.POLLIN)
        poller.register(self._stop_r, select.POLLIN)

        try:
            while self.running:
                try:
                    ready = poller.poll(1000)
                except InterruptedError:
                    continue
                if any(fd == self._stop_r for fd, _ in ready) or not self.running:
                    break
                if any(fd == srv.fileno() for fd, _ in ready):
                    while self.running:
                        try:
                            conn, _ = srv.accept()
                        except BlockingIOError:
                            break
                        conn.setblocking(True)
                        threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()
        finally:
            sd_notify("STOPPING=1")
            if threading.current_thread() is threading.main_thread():
                for sig, prev in prev_handlers.items():
                    try:
                        signal.signal(sig, prev)
                    except Exception:
                        pass
            try:
                poller.unregister(srv.fileno())
            except Exception:
                pass
            try:
                poller.unregister(self._stop_r)
            except Exception:
                pass
            try:
                srv.close()
            except OSError:
                pass
            for p_attr in ("_stop_r", "_stop_w"):
                pfd = getattr(self, p_attr, None)
                setattr(self, p_attr, None)
                if pfd is not None:
                    try:
                        os.close(pfd)
                    except OSError:
                        pass
            self._stop_service_ebpf_monitor()
            self._save_service_history(force=True)
            self._stop_dbus_proxies()

    def _handle_conn(self, conn):
        try:
            creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _, uid, _ = struct.unpack("3i", creds)
            data = b""
            while not data.endswith(b"\n"):
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
            req = json.loads(data.decode())
            resp = self.handle_request(uid, req)
        except Exception as e:
            resp = {"ok": False, "error": redact_secrets(str(e))}
        try:
            conn.sendall((json.dumps(resp) + "\n").encode())
        except OSError:
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    VPNDaemon().serve()
