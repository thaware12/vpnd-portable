#!/usr/bin/env python3
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from pyroute2 import IPRoute

CFG_DIR = Path("/etc/vpnd")
PROFILES_DIR = CFG_DIR / "profiles"
CFG_FILE = CFG_DIR / "config.json"
STATE_FILE = Path("/var/lib/vpnd/state.json")
RUN_DIR = Path("/run/vpnd")
SOCK_PATH = RUN_DIR / "vpnd.sock"
DNS_BASE = RUN_DIR / "dns"
MIRROR_BASE = RUN_DIR / "dir-mirror"
NETNS_META_FILE = RUN_DIR / "netns-meta.json"
NETNS_ETC = Path("/etc/netns")
FWMARK = "0xca6c"

DEFAULT_MULTI_INSTANCE = [
    "kitty", "alacritty", "foot", "wezterm", "konsole", "gnome-terminal",
    "bash", "zsh", "sh", "python3", "sleep", "yazi", "thunar",
]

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

EMERGENCY_LOCKDOWN_NFT = """
table inet app_gate {
    set direct_cgroups { type cgroupsv2; }
    set wg_endpoints_v4 { type ipv4_addr . inet_service; }
    set wg_endpoints_v6 { type ipv6_addr . inet_service; }
    set lo_tcp_ports { type inet_service; }
    set lo_udp_ports { type inet_service; }
    chain input { type filter hook input priority 0; policy drop; }
    chain forward { type filter hook forward priority 0; policy drop; }
    chain output { type filter hook output priority 0; policy drop; }
}
flush chain inet app_gate input
flush chain inet app_gate forward
flush chain inet app_gate output
flush set inet app_gate direct_cgroups
flush set inet app_gate wg_endpoints_v4
flush set inet app_gate wg_endpoints_v6
flush set inet app_gate lo_tcp_ports
flush set inet app_gate lo_udp_ports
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
    "import socket, sys\n"
    "q = b'\\xab\\xcd\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x01'\n"
    "for ip in sys.argv[1:]:\n"
    "    fam = socket.AF_INET6 if ':' in ip else socket.AF_INET\n"
    "    try:\n"
    "        with socket.socket(fam, socket.SOCK_DGRAM) as s:\n"
    "            s.settimeout(2.0)\n"
    "            s.sendto(q, (ip, 53))\n"
    "            data, _ = s.recvfrom(512)\n"
    "            if len(data) >= 2 and data[:2] == b'\\xab\\xcd':\n"
    "                sys.exit(0)\n"
    "    except OSError:\n"
    "        pass\n"
    "sys.exit(1)\n"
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


def run_cmd(cmd, check=True, input_text=None):
    return subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        check=check,
    )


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


class VPNDaemon:
    def __init__(self):
        self.lock = threading.RLock()
        self.config = self._load_config()
        self.state = self._load_state()
        self.profiles = {}
        self.netns_meta = self._load_netns_meta()
        self.current_profile_ns = {}
        self.active_units = {}
        self.dns_gen = self._init_dns_gen_counter()
        self.direct_cgroup_level = None
        self.resolv_mode = None
        self.resolv_target = None
        self.dns_probe_cache = (None, 0.0)
        self.sets_initialized = False
        self.last_tamper_event = None
        self.running = True

    def _load_config(self):
        defaults = {
            "direct_dns": ["1.1.1.1", "9.9.9.9"],
            "single_instance_policy": "block",
            "multi_instance_apps": list(DEFAULT_MULTI_INSTANCE),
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

    def _load_netns_meta(self):
        if NETNS_META_FILE.exists():
            try:
                return json.loads(NETNS_META_FILE.read_text())
            except Exception:
                return {}
        return {}

    def _save_netns_meta(self):
        RUN_DIR.mkdir(parents=True, exist_ok=True)
        tmp = NETNS_META_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.netns_meta, indent=2))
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
        for sname in ("wg_endpoints_v4", "wg_endpoints_v6", "lo_tcp_ports", "lo_udp_ports"):
            if sname not in sets:
                raise RuntimeError(f"Set '{sname}' missing")

        fwd_rules = self._extract_chain_rules("forward")
        if fwd_rules:
            raise RuntimeError(f"Unauthorized rule(s) in forward chain: {fwd_rules[0]}")

        in_seen = set()
        for raw in self._extract_chain_rules("input"):
            norm = _norm_nft_rule(raw)
            if norm in (
                'iifname "lo" accept',
                "ct state established,related accept",
                "udp sport 67 udp dport 68 accept",
                "udp sport 547 udp dport 546 accept",
            ):
                key = norm
            else:
                m_i4 = re.fullmatch(r"ip protocol icmp icmp type \{([^}]+)\} accept", norm)
                m_i6 = re.fullmatch(r"ip6 nexthdr ipv6-icmp icmpv6 type \{([^}]+)\} accept", norm)
                if m_i4 and _parse_braced_set(m_i4.group(1)).issubset(ALLOWED_IN_ICMP):
                    key = "in_icmp4"
                elif m_i6 and _parse_braced_set(m_i6.group(1)).issubset(ALLOWED_IN_ICMPV6):
                    key = "in_icmp6"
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
            elif re.fullmatch(r"reject with icmpx(?: type)? admin-prohibited", norm):
                reject_idx = idx
                key = "reject_tail"
            else:
                raise RuntimeError(f"Unauthorized rule in output chain: {raw}")

            if key in out_seen:
                raise RuntimeError(f"Duplicate rule in output chain: {raw}")
            out_seen.add(key)

        for req_key in ("lo_tcp", "lo_udp", "wg_v4", "wg_v6", "direct_cgroup", "reject_tail"):
            if req_key not in out_seen:
                raise RuntimeError(f"Required rule '{req_key}' missing in output chain")

        if reject_idx != len(out_rules) - 1:
            raise RuntimeError("Output chain reject rule must be the final rule")

        if check_sets:
            exp_v4, exp_v6, exp_lo_tcp, exp_lo_udp = self._compute_expected_sets()
            act_v4 = _parse_nft_endpoint_set(sets["wg_endpoints_v4"], 4)
            act_v6 = _parse_nft_endpoint_set(sets["wg_endpoints_v6"], 6)
            act_lo_tcp = _parse_nft_port_set(sets["lo_tcp_ports"])
            act_lo_udp = _parse_nft_port_set(sets["lo_udp_ports"])
            if act_v4 != exp_v4:
                raise RuntimeError(f"Set 'wg_endpoints_v4' mismatch: actual={sorted(act_v4)} expected={sorted(exp_v4)}")
            if act_v6 != exp_v6:
                raise RuntimeError(f"Set 'wg_endpoints_v6' mismatch: actual={sorted(act_v6)} expected={sorted(exp_v6)}")
            if act_lo_tcp != exp_lo_tcp:
                raise RuntimeError(f"Set 'lo_tcp_ports' mismatch: actual={sorted(act_lo_tcp)} expected={sorted(exp_lo_tcp)}")
            if act_lo_udp != exp_lo_udp:
                raise RuntimeError(f"Set 'lo_udp_ports' mismatch: actual={sorted(act_lo_udp)} expected={sorted(exp_lo_udp)}")
            auth_paths, auth_inos = self._get_authorized_direct_cgroups()
            unauth_cg = []
            for e in sets["direct_cgroups"].get("elem", []):
                val = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
                val_str = str(val).lstrip("/")
                if val_str not in auth_paths and val_str not in auth_inos:
                    unauth_cg.append(val_str)
            if unauth_cg:
                raise RuntimeError(f"Unauthorized @direct_cgroups entry detected: {sorted(unauth_cg)}")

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
        routable = []
        for s in servers:
            r = run_cmd(["ip", "route", "get", s], check=False)
            if r.returncode == 0:
                routable.append(s)
        if not routable:
            raise RuntimeError(f"No kernel route to any configured direct_dns server: {servers}")

        now = time.time()
        cached_key, ok_until = self.dns_probe_cache
        if cached_key == key and now < ok_until:
            return

        tag = uuid.uuid4().hex[:8]
        probe = run_cmd([
            "systemd-run", "--system", "--wait", "--collect",
            "--slice=vpnddirect.slice",
            f"--unit=vpnd-dnsprobe-{tag}.service",
            "-p", "Type=exec",
            "-p", "NFTSet=cgroup:inet:app_gate:direct_cgroups",
            "--", "/usr/bin/python3", "-c", DNS_PROBE_SCRIPT, *routable,
        ], check=False)
        if probe.returncode != 0:
            self.dns_probe_cache = (None, 0.0)
            raise RuntimeError(f"Direct DNS reachability check failed for {routable}")
        self.dns_probe_cache = (key, now + 60.0)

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

        self._check_direct_dns_reachability(servers)

        DNS_BASE.mkdir(parents=True, exist_ok=True)
        os.chmod(DNS_BASE, 0o755)
        self.dns_gen = max(self.dns_gen, self._init_dns_gen_counter()) + 1
        gen_name = f"gen-{self.dns_gen}"
        gen_dir = DNS_BASE / gen_name
        tmp_dir = Path(tempfile.mkdtemp(prefix="gen-tmp-", dir=DNS_BASE))

        resolv_body = "".join(f"nameserver {s}\n" for s in servers)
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
        name = path.stem
        if not re.match(r"^[a-zA-Z0-9_-]{1,12}$", name):
            raise ValueError(f"Profile name '{name}' must be 1-12 chars [a-zA-Z0-9_-]")
        addresses, dns, mtu = [], [], 1280
        endpoints_v4, endpoints_v6 = [], []
        peers = []
        cur_peer = {}
        wg_lines = []
        section = None
        has_keepalive = False

        for raw in path.read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            if line.startswith("[") and line.endswith("]"):
                if section == "peer":
                    if not has_keepalive:
                        wg_lines.append("PersistentKeepalive = 25")
                    if cur_peer.get("pubkey") and cur_peer.get("endpoint"):
                        peers.append(cur_peer)
                    cur_peer = {}
                section = line[1:-1].strip().lower()
                if section == "peer":
                    has_keepalive = False
                wg_lines.append(line)
                if section == "interface":
                    wg_lines.append(f"FwMark = {FWMARK}")
                continue
            if "=" not in line:
                continue
            k, v = [x.strip() for x in line.split("=", 1)]
            kl = k.lower()
            if section == "interface":
                if kl == "address":
                    addresses.extend([x.strip() for x in v.split(",") if x.strip()])
                    continue
                if kl == "dns":
                    dns.extend([x.strip() for x in v.split(",") if x.strip()])
                    continue
                if kl == "mtu":
                    mtu = int(v)
                    continue
                if kl in ("fwmark", "table", "preup", "postup", "predown", "postdown", "saveconfig"):
                    continue
            elif section == "peer":
                if kl == "publickey":
                    cur_peer["pubkey"] = v
                elif kl == "endpoint":
                    if v.startswith("["):
                        host, port = v[1:].split("]:", 1)
                    else:
                        host, port = v.rsplit(":", 1)
                    ip = ipaddress.ip_address(host)
                    port_i = int(port)
                    cur_peer["endpoint"] = v
                    if ip.version == 4:
                        endpoints_v4.append((str(ip), port_i))
                    else:
                        endpoints_v6.append((str(ip), port_i))
                elif kl == "persistentkeepalive":
                    has_keepalive = True
            wg_lines.append(f"{k} = {v}")

        if section == "peer":
            if not has_keepalive:
                wg_lines.append("PersistentKeepalive = 25")
            if cur_peer.get("pubkey") and cur_peer.get("endpoint"):
                peers.append(cur_peer)

        if not addresses:
            raise ValueError(f"{path}: missing Interface Address")
        if not endpoints_v4 and not endpoints_v6:
            raise ValueError(f"{path}: missing numeric Endpoint IP:port")

        stripped = "\n".join(wg_lines) + "\n"
        canonical = json.dumps({
            "addresses": addresses,
            "dns": dns or ["1.1.1.1"],
            "mtu": mtu,
            "stripped": stripped,
        }, sort_keys=True)
        cfg_hash = hashlib.sha256(canonical.encode()).hexdigest()[:12]

        return {
            "name": name,
            "path": str(path),
            "addresses": addresses,
            "dns": dns or ["1.1.1.1"],
            "mtu": mtu,
            "endpoints_v4": endpoints_v4,
            "endpoints_v6": endpoints_v6,
            "peers": peers,
            "stripped": stripped,
            "hash": cfg_hash,
        }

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
            "addresses": prof["addresses"],
            "dns": prof["dns"],
            "endpoints_v4": prof["endpoints_v4"],
            "endpoints_v6": prof["endpoints_v6"],
            "peers": prof["peers"],
        }
        self._save_netns_meta()
        return ns

    def _ensure_nft_endpoints(self):
        v4, v6, lo_tcp, lo_udp = self._compute_expected_sets()
        script = [
            "flush set inet app_gate wg_endpoints_v4",
            "flush set inet app_gate wg_endpoints_v6",
            "flush set inet app_gate lo_tcp_ports",
            "flush set inet app_gate lo_udp_ports",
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

        for ns in list(self.netns_meta.keys()):
            if ns not in self._list_netns():
                self.netns_meta.pop(ns, None)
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
        in_use = set()
        res = run_cmd([
            "systemctl", "list-units", "--type=service",
            "--state=active,activating", "--no-legend", "--plain", "vpnd-direct-*.service",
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

    def _get_nft_direct_elems(self):
        elems = set()
        parsed_any = False
        for cmd in (
            ["nft", "-j", "list", "set", "inet", "app_gate", "direct_cgroups"],
            ["nft", "-n", "-j", "list", "set", "inet", "app_gate", "direct_cgroups"],
        ):
            res = run_cmd(cmd, check=False)
            if res.returncode != 0:
                raise RuntimeError(f"Failed to read @direct_cgroups: {res.stderr.strip()}")
            try:
                data = json.loads(res.stdout)
            except Exception as e:
                raise RuntimeError(f"Failed to parse @direct_cgroups JSON: {e}") from e
            parsed_any = True
            for item in data.get("nftables", []):
                s = item.get("set")
                if s and s.get("name") == "direct_cgroups":
                    for e in s.get("elem", []):
                        val = e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e
                        elems.add(str(val).lstrip("/"))
        if not parsed_any:
            raise RuntimeError("Could not inspect @direct_cgroups")
        return elems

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

    def _get_authorized_direct_cgroups(self):
        authorized_paths = set()
        authorized_inos = set()
        res = run_cmd([
            "systemctl", "list-units", "--type=service",
            "--state=active,activating", "--no-legend", "--plain",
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

    def _purge_stale_direct_cgroups(self):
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
                elem_expr = f'{{ "{val}" }}' if isinstance(val, str) else f"{{ {val} }}"
                del_res = run_cmd(
                    ["nft", "delete", "element", "inet", "app_gate", "direct_cgroups", elem_expr],
                    check=False,
                )
                if del_res.returncode != 0:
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
        self.verify_firewall_integrity(check_sets=True)
        return issues

    def reload_profiles(self):
        with self.lock:
            self.verify_firewall_integrity(check_sets=False)
            self.inspect_resolv_target()
            self.reconstruct_active_units()
            self.config = self._load_config()
            self.dns_probe_cache = (None, 0.0)
            self._ensure_offline_netns()

            loaded = {}
            errors = []
            if PROFILES_DIR.exists():
                for f in sorted(PROFILES_DIR.glob("*.conf")):
                    try:
                        loaded[f.stem] = self._parse_wg_conf(f)
                    except Exception as e:
                        errors.append(f"{f.name}: {e}")
            self.profiles = loaded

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
            self._ensure_nft_endpoints()
            self.sets_initialized = True
            issues = self.reconcile_runtime(resync_direct=True)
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
            dump = run_cmd(["ip", "netns", "exec", ns, "wg", "show", "wg0", "dump"], check=False)
            handshake, rx, tx = 0, 0, 0
            if dump.returncode == 0:
                for line in dump.stdout.splitlines()[1:]:
                    cols = line.split("\t")
                    if len(cols) >= 7:
                        handshake = max(handshake, int(cols[4]))
                        rx += int(cols[5])
                        tx += int(cols[6])
            tunnels[name] = {
                "namespace": ns,
                "handshake_age_s": (int(time.time()) - handshake) if handshake else None,
                "rx_bytes": rx,
                "tx_bytes": tx,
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

    def handle_request(self, uid: int, req: dict):
        act = req.get("action")
        with self.lock:
            if act == "status":
                self.reconstruct_active_units()
                try:
                    self.verify_firewall_integrity()
                    fw_ok, fw_err = True, None
                except Exception as e:
                    fw_ok, fw_err = False, str(e)
                missing_direct = self._find_missing_direct_cgroups()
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
                }
            if act == "details":
                return {"ok": True, "details": self.get_details()}
            if act == "set_global_enabled":
                self.state["global_enabled"] = bool(req["value"])
                self._save_state()
                return {"ok": True, "state": self.state}
            if act == "set_global_route":
                r = req["route"]
                if r not in ("direct", "offline", *self.profiles.keys()):
                    return {"ok": False, "error": f"Invalid global route: {r}"}
                self.state["global_route"] = r
                self._save_state()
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
                        self.verify_firewall_integrity()
                    except Exception as fw_err:
                        print(f"[vpnd] Firewall tamper detected ({fw_err}); restoring trusted ruleset...", flush=True)
                        self.restore_trusted_firewall(str(fw_err))
                    if tick % 3 == 0:
                        self.reconcile_runtime(resync_direct=False)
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
                    sd_notify("WATCHDOG=1")
                except Exception as e:
                    print(f"[vpnd] Critical firewall/runtime integrity failure: {e}", flush=True)
            tick += 1
            time.sleep(3)

    def serve(self):
        check_systemd_version()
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

        if SOCK_PATH.exists():
            SOCK_PATH.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(SOCK_PATH))
        gid = grp.getgrnam("wheel").gr_gid
        os.chown(SOCK_PATH, 0, gid)
        os.chmod(SOCK_PATH, 0o660)
        srv.listen(32)

        threading.Thread(target=self.netlink_watcher, daemon=True).start()
        threading.Thread(target=self.watchdog_loop, daemon=True).start()
        sd_notify("READY=1")

        while self.running:
            conn, _ = srv.accept()
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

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
            resp = {"ok": False, "error": str(e)}
        try:
            conn.sendall((json.dumps(resp) + "\n").encode())
        except OSError:
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    VPNDaemon().serve()
