#!/usr/bin/env python3
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "lib"))
import vpnd  # noqa: E402


def _load_vpn_admin_module():
    path = str(REPO_ROOT / "bin" / "vpn-admin")
    loader = importlib.machinery.SourceFileLoader("vpn_admin_mod", path)
    spec = importlib.util.spec_from_loader("vpn_admin_mod", loader)
    mod = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {"vpnd": vpnd}):
        loader.exec_module(mod)
    return mod


def _gen_wg_pair():
    if shutil.which("wg"):
        priv = subprocess.run(["wg", "genkey"], text=True, capture_output=True, check=True).stdout.strip()
        pub = subprocess.run(["wg", "pubkey"], input=priv + "\n", text=True, capture_output=True, check=True).stdout.strip()
        return priv, pub
    raise RuntimeError("wg binary required for key generation")


class Phase1ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv1, cls.pub1 = _gen_wg_pair()
        cls.priv2, cls.pub2 = _gen_wg_pair()
        cls.psk, _ = _gen_wg_pair()

    def test_validate_profile_name(self):
        self.assertEqual(vpnd.validate_profile_name("mullvad-us1"), "mullvad-us1")
        self.assertEqual(vpnd.validate_profile_name("wg_0"), "wg_0")
        for bad in ("", "toolongprofile", "../evil", "a/b", "bad.name", "global", "direct", "offline", "GLOBAL"):
            with self.assertRaises(ValueError):
                vpnd.validate_profile_name(bad)

    def test_parse_wg_conf_strict_allowlist_and_secret_stripping(self):
        raw_conf = (
            "# Comment line\n"
            "[Interface]\n"
            f"PrivateKey = {self.priv1}\n"
            "Address = 10.64.0.2/32, fc00:bbbb:bbbb:bb01::2/128\n"
            "DNS = 10.64.0.1, 2606:4700:4700::1111\n"
            "MTU = 1420\n"
            "ListenPort = 51820\n"
            "Table = off\n"
            "PostUp = echo pwned > /tmp/pwn\n"
            "PreDown = rm -rf /tmp/x\n"
            "SaveConfig = true\n"
            "\n"
            "[Peer]\n"
            f"PublicKey = {self.pub2}\n"
            f"PresharedKey = {self.psk}\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            "Endpoint = [2001:db8::10]:51820\n"
            "PersistentKeepalive = 25\n"
        )
        parsed = vpnd.parse_wg_conf_text("mullvad", raw_conf, strict=True)
        self.assertEqual(parsed["name"], "mullvad")
        self.assertEqual(parsed["mtu"], 1420)
        self.assertEqual(parsed["listen_port"], 51820)
        self.assertTrue(parsed["has_private_key"])
        self.assertTrue(parsed["has_preshared_key"])
        self.assertEqual(parsed["interface_public_key"], self.pub1)
        self.assertEqual(parsed["endpoints_v6"], [("2001:db8::10", 51820)])
        self.assertEqual(parsed["stripped_directives"], ["Table", "PostUp", "PreDown", "SaveConfig"])

        # Strict allowlist check on sanitized import text
        san_text = parsed["sanitized_import_text"]
        for forbidden in ("PostUp", "PreDown", "Table", "SaveConfig", "pwned", "# Comment"):
            self.assertNotIn(forbidden, san_text)
        self.assertIn(f"PrivateKey = {self.priv1}", san_text)
        self.assertIn(f"PresharedKey = {self.psk}", san_text)
        self.assertIn("ListenPort = 51820", san_text)

        # Safe metadata must NEVER expose PrivateKey, PresharedKey, or stripped text
        safe = vpnd.sanitize_profile_meta(parsed, active_ns="ns-mullvad-g1", is_global_route=True)
        dumped = json.dumps(safe)
        self.assertNotIn(self.priv1, dumped)
        self.assertNotIn(self.psk, dumped)
        self.assertNotIn("PrivateKey", dumped)
        self.assertNotIn("PresharedKey", dumped)
        self.assertNotIn("stripped", safe)
        self.assertNotIn("sanitized_import_text", safe)
        self.assertEqual(safe["interface_public_key"], self.pub1)
        self.assertTrue(safe["has_private_key"])
        self.assertTrue(safe["has_preshared_key"])
        self.assertEqual(safe["endpoints_v6"], [{"ip": "2001:db8::10", "port": 51820}])

    def test_parse_wg_conf_rejects_bad_inputs_without_leaking_keys(self):
        # Hostname endpoint rejected
        bad_ep = (
            "[Interface]\n"
            f"PrivateKey = {self.priv1}\n"
            "Address = 10.0.0.2/32\n"
            "[Peer]\n"
            f"PublicKey = {self.pub2}\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "Endpoint = vpn.example.com:51820\n"
        )
        with self.assertRaisesRegex(ValueError, "numeric IPv4"):
            vpnd.parse_wg_conf_text("test1", bad_ep, strict=True)

        # Unknown directive rejected
        bad_key = (
            "[Interface]\n"
            f"PrivateKey = {self.priv1}\n"
            "Address = 10.0.0.2/32\n"
            "ExecStart = /bin/sh\n"
            "[Peer]\n"
            f"PublicKey = {self.pub2}\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "Endpoint = 198.51.100.1:51820\n"
        )
        with self.assertRaisesRegex(ValueError, "unsupported \\[Interface\\] directive"):
            vpnd.parse_wg_conf_text("test1", bad_key, strict=True)

        # Duplicate single-valued directive rejected in strict mode
        dup_ep = (
            "[Interface]\n"
            f"PrivateKey = {self.priv1}\n"
            "Address = 10.0.0.2/32\n"
            "[Peer]\n"
            f"PublicKey = {self.pub2}\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "Endpoint = 198.51.100.1:51820\n"
            "Endpoint = 198.51.100.2:51820\n"
        )
        with self.assertRaisesRegex(ValueError, "duplicate \\[Peer\\] directive"):
            vpnd.parse_wg_conf_text("test1", dup_ep, strict=True)

        # Bad PrivateKey value must NEVER appear in error text
        secret_sentinel = "SECRET_BAD_PRIVATE_KEY_VALUE_12345"
        bad_priv = (
            "[Interface]\n"
            f"PrivateKey = {secret_sentinel}\n"
            "Address = 10.0.0.2/32\n"
            "[Peer]\n"
            f"PublicKey = {self.pub2}\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "Endpoint = 198.51.100.1:51820\n"
        )
        with self.assertRaises(ValueError) as ctx:
            vpnd.parse_wg_conf_text("test1", bad_priv, strict=True)
        self.assertNotIn(secret_sentinel, str(ctx.exception))

        # Secret redaction helper check
        red = vpnd.redact_secrets(f"PrivateKey = {self.priv1}\nPresharedKey={self.psk}\nnormal line")
        self.assertNotIn(self.priv1, red)
        self.assertNotIn(self.psk, red)
        self.assertIn("[REDACTED]", red)

    def test_validate_config_and_autostart_payloads(self):
        good_cfg = {
            "direct_dns": ["1.1.1.1", "1.1.1.1", "2606:4700:4700::1111"],
            "single_instance_policy": "allow",
            "multi_instance_apps": ["kitty", "kitty", "alacritty"],
            "allowed_loopback_tcp_ports": [8080, 1080, 8080],
            "allowed_loopback_udp_ports": [5353],
            "terminal": "wezterm start --",
            "emergency_nic_scope": "physical_only",
        }
        norm = vpnd.validate_config_payload(good_cfg, allow_unknown=False)
        self.assertEqual(norm["direct_dns"], ["1.1.1.1", "2606:4700:4700::1111"])
        self.assertEqual(norm["multi_instance_apps"], ["kitty", "alacritty"])
        self.assertEqual(norm["allowed_loopback_tcp_ports"], [1080, 8080])
        self.assertEqual(norm["emergency_nic_scope"], "physical_only")

        for bad in (
            {"unknown_key": 1},
            {"direct_dns": ["127.0.0.1"]},
            {"direct_dns": []},
            {"allowed_loopback_tcp_ports": [True]},
            {"allowed_loopback_udp_ports": [70000]},
            {"single_instance_policy": "kill"},
            {"terminal": "kitty; rm -rf /"},
            {"terminal": "$(id)"},
            {"emergency_nic_scope": "none"},
        ):
            with self.assertRaises(ValueError):
                vpnd.validate_config_payload(bad, allow_unknown=False)

        good_auto = vpnd.validate_autostart_payload(
            {"firefox": "mullvad", "nm-applet": "direct"},
            available_profiles={"mullvad"},
        )
        self.assertEqual(good_auto, {"firefox": "mullvad", "nm-applet": "direct"})
        for bad_auto in (
            {"vpn-tray": "direct"},
            {"firefox": "missing_prof"},
            {"bad/id": "global"},
        ):
            with self.assertRaises(ValueError):
                vpnd.validate_autostart_payload(bad_auto, available_profiles={"mullvad"})


class Phase1DaemonRPCTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="vpnd-rpc-test-"))
        self.priv, self.pub = _gen_wg_pair()
        self.peer_priv, self.peer_pub = _gen_wg_pair()
        self.psk, _ = _gen_wg_pair()

        self.cfg_dir = self.tmp / "etc_vpnd"
        self.prof_dir = self.cfg_dir / "profiles"
        self.prof_dir.mkdir(parents=True)
        self.cfg_file = self.cfg_dir / "config.json"
        self.auto_file = self.cfg_dir / "autostart.json"
        self.state_file = self.tmp / "state.json"
        self.run_dir = self.tmp / "run_vpnd"
        self.run_dir.mkdir(parents=True)
        self.dns_base = self.run_dir / "dns"
        self.dns_base.mkdir()
        (self.dns_base / "gen-7").mkdir()

        self.cfg_file.write_text(json.dumps({
            "direct_dns": ["1.1.1.1"],
            "single_instance_policy": "block",
            "multi_instance_apps": ["kitty"],
            "allowed_loopback_tcp_ports": [1080],
            "allowed_loopback_udp_ports": [],
            "terminal": "kitty --",
            "emergency_nic_scope": "all_non_loopback",
        }), encoding="utf-8")
        self.auto_file.write_text(json.dumps({"firefox": "wg1"}), encoding="utf-8")

        conf_txt = (
            "[Interface]\n"
            f"PrivateKey = {self.priv}\n"
            "Address = 10.66.0.2/32\n"
            "DNS = 10.66.0.1\n\n"
            "[Peer]\n"
            f"PublicKey = {self.peer_pub}\n"
            f"PresharedKey = {self.psk}\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "Endpoint = 198.51.100.2:51820\n"
        )
        p = self.prof_dir / "wg1.conf"
        p.write_text(conf_txt, encoding="utf-8")
        os.chmod(p, 0o600)

        self.patchers = [
            mock.patch.object(vpnd, "CFG_DIR", self.cfg_dir),
            mock.patch.object(vpnd, "PROFILES_DIR", self.prof_dir),
            mock.patch.object(vpnd, "CFG_FILE", self.cfg_file),
            mock.patch.object(vpnd, "AUTOSTART_FILE", self.auto_file),
            mock.patch.object(vpnd, "SERVICES_FILE", self.cfg_dir / "services.json"),
            mock.patch.object(vpnd, "SERVICE_HISTORY_FILE", self.tmp / "service-history.json"),
            mock.patch.object(vpnd, "STATE_FILE", self.state_file),
            mock.patch.object(vpnd, "RUN_DIR", self.run_dir),
            mock.patch.object(vpnd, "SOCK_PATH", self.run_dir / "vpnd.sock"),
            mock.patch.object(vpnd, "ADMIN_LOCK_FILE", self.run_dir / "admin.lock"),
            mock.patch.object(vpnd, "DNS_BASE", self.dns_base),
            mock.patch.object(vpnd, "NETNS_META_FILE", self.run_dir / "netns-meta.json"),
            mock.patch.object(vpnd, "MASTER_STATE_FILE", self.run_dir / "master-state"),
            mock.patch.object(vpnd, "BYPASS_FILE", self.run_dir / "bypass"),
            mock.patch.object(vpnd, "NIC_STATE_FILE", self.run_dir / "disabled-nics.json"),
            mock.patch.object(vpnd, "NM_CONN_FILE", self.tmp / "99-vpnd-connectivity.conf"),
        ]
        for pt in self.patchers:
            pt.start()

    def tearDown(self):
        for pt in reversed(self.patchers):
            pt.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_get_profiles_and_get_config_strip_secrets(self):
        d = vpnd.VPNDaemon()
        prof = d._parse_wg_conf(self.prof_dir / "wg1.conf")
        d.profiles = {"wg1": prof}
        d.current_profile_ns = {"wg1": "ns-wg1-g1"}
        d.profile_errors = [f"bad.conf: PrivateKey = {self.priv}"]

        with mock.patch.object(d, "_read_wg_stats", return_value={"handshake_age_s": 4, "rx_bytes": 100, "tx_bytes": 200}):
            res = d.handle_request(1000, {"action": "get_profiles"})

        self.assertTrue(res["ok"])
        self.assertFalse(res["pending_reload"])
        dumped = json.dumps(res)
        self.assertNotIn(self.priv, dumped)
        self.assertNotIn(self.psk, dumped)
        self.assertIn("[REDACTED]", res["profile_errors"][0])
        self.assertEqual(res["profiles"][0]["name"], "wg1")
        self.assertEqual(res["profiles"][0]["tunnel"]["rx_bytes"], 100)
        self.assertEqual(res["profiles"][0]["file_mode"], "0600")

        # Disk change triggers pending_reload
        (self.prof_dir / "wg2.conf").write_text((self.prof_dir / "wg1.conf").read_text(), encoding="utf-8")
        with mock.patch.object(d, "_read_wg_stats", return_value={"handshake_age_s": None, "rx_bytes": 0, "tx_bytes": 0}):
            res2 = d.handle_request(1000, {"action": "get_profiles"})
        self.assertTrue(res2["pending_reload"])

        cfg_res = d.handle_request(1000, {"action": "get_config"})
        self.assertTrue(cfg_res["ok"])
        self.assertTrue(cfg_res["config_matches_running"])
        self.assertEqual(cfg_res["config"]["terminal"], "kitty --")
        self.assertEqual(cfg_res["autostart"], {"firefox": "wg1"})

    def test_get_diagnostics_redacts_logs_and_reports_snapshot(self):
        d = vpnd.VPNDaemon()
        d.profiles = {"wg1": d._parse_wg_conf(self.prof_dir / "wg1.conf")}
        d.current_profile_ns = {"wg1": "ns-wg1-g1"}
        d.sets_initialized = True
        d.resolv_mode = "file"
        d.resolv_target = "/etc/resolv.conf"

        fake_journal = subprocess.CompletedProcess(
            ["journalctl"], 0,
            stdout=f"2026-12-11T10:00:00+0530 host vpnd[1]: started\n2026-12-11T10:00:01+0530 host vpnd[1]: PrivateKey = {self.priv}\n",
            stderr="",
        )
        with (
            mock.patch.object(d, "reconstruct_active_units", return_value={}),
            mock.patch.object(d, "verify_firewall_integrity", return_value=2),
            mock.patch.object(d, "_find_missing_direct_cgroups", return_value=[]),
            mock.patch.object(d, "_compute_expected_sets", return_value=({("198.51.100.2", 51820)}, set(), {1080}, set())),
            mock.patch.object(d, "_get_nft_direct_elems", return_value={"vpnddirect.slice/a.service"}),
            mock.patch.object(d, "_list_netns", return_value={"ns-offline", "ns-wg1-g1", "ns-wg1-g0"}),
            mock.patch.object(d, "_netns_has_pids", return_value=False),
            mock.patch.object(d, "_read_wg_stats", return_value={"handshake_age_s": 2, "rx_bytes": 10, "tx_bytes": 20}),
            mock.patch.object(vpnd, "check_systemd_version", return_value=256),
            mock.patch.object(vpnd, "_run_probe", return_value=fake_journal),
        ):
            diag = d.handle_request(1000, {"action": "get_diagnostics", "log_lines": 50})

        self.assertTrue(diag["ok"])
        info = diag["diagnostics"]
        self.assertEqual(info["daemon"]["systemd_version"], 256)
        self.assertTrue(info["firewall"]["active"])
        self.assertEqual(info["firewall"]["sets"]["lo_tcp_ports"], [1080])
        self.assertEqual(info["dns"]["active_dns_generations"], ["gen-7"])
        self.assertEqual(info["runtime"]["orphan_netns"], [{"namespace": "ns-wg1-g0", "has_pids": False}])
        logs_joined = "\n".join(info["recent_logs"])
        self.assertNotIn(self.priv, logs_joined)
        self.assertIn("[REDACTED]", logs_joined)

        with self.assertRaises(ValueError):
            d.get_diagnostics_snapshot(log_lines=True)

    def _run_vpn_ctl_roundtrip(self, daemon, subcommands=("profiles", "config", "diagnostics", "external")):
        sock_path = self.run_dir / "vpnd.sock"
        if sock_path.exists():
            sock_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(8)

        stop_flag = {"stop": False}

        def _serve_loop():
            srv.settimeout(0.1)
            while not stop_flag["stop"]:
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                daemon._handle_conn(conn)

        th = threading.Thread(target=_serve_loop, daemon=True)
        th.start()
        results = {}
        try:
            ctl_src = (REPO_ROOT / "bin" / "vpn-ctl").read_text(encoding="utf-8")
            patched_ctl = ctl_src.replace('SOCK = "/run/vpnd/vpnd.sock"', f'SOCK = "{sock_path}"')
            ctl_tmp = self.tmp / "vpn-ctl-test"
            ctl_tmp.write_text(patched_ctl, encoding="utf-8")
            os.chmod(ctl_tmp, 0o755)

            for subcmd in subcommands:
                res = subprocess.run([sys.executable, str(ctl_tmp), subcmd], text=True, capture_output=True, check=False)
                self.assertEqual(res.returncode, 0, f"{subcmd} failed: {res.stderr}")
                data = json.loads(res.stdout)
                self.assertTrue(data.get("ok"), f"{subcmd} RPC returned ok=False: {data}")
                self.assertNotIn(self.priv, res.stdout)
                self.assertNotIn(self.psk, res.stdout)
                results[subcmd] = data
        finally:
            stop_flag["stop"] = True
            srv.close()
            th.join(timeout=2.0)
        return results

    def test_unix_socket_rpc_and_vpn_ctl_cli_roundtrip(self):
        d = vpnd.VPNDaemon()
        d.profiles = {"wg1": d._parse_wg_conf(self.prof_dir / "wg1.conf")}
        d.current_profile_ns = {"wg1": "ns-wg1-g1"}

        def fake_probe(cmd, timeout=2.0):
            if cmd and cmd[0] == "ip":
                return subprocess.CompletedProcess(cmd, 0, "[]", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch.object(d, "_read_wg_stats", return_value={"handshake_age_s": 1, "rx_bytes": 42, "tx_bytes": 84}),
            mock.patch.object(vpnd, "run_cmd", side_effect=FileNotFoundError("host tools unavailable in unit test")),
            mock.patch.object(vpnd.shutil, "which", return_value=None),
            mock.patch.object(vpnd, "_run_probe", side_effect=fake_probe),
        ):
            results = self._run_vpn_ctl_roundtrip(d)

        self.assertEqual(results["external"]["external_vpns"], [])
        self.assertEqual(results["external"]["containers"], [])

    def test_ubuntu_runner_non_wheel_docker_sock_and_missing_tools_regression(self):
        d = vpnd.VPNDaemon()
        d.profiles = {"wg1": d._parse_wg_conf(self.prof_dir / "wg1.conf")}
        d.current_profile_ns = {"wg1": "ns-wg1-g1"}

        seen_uids = []
        orig_handle_request = d.handle_request

        def spy_handle_request(uid, req):
            seen_uids.append(uid)
            return orig_handle_request(uid, req)

        orig_exists = Path.exists

        def fake_path_exists(path_obj):
            if str(path_obj) == "/run/docker.sock":
                return True
            return orig_exists(path_obj)

        # Reproduce ubuntu-latest: runner not in wheel (no wheel group), no host vpnd/systemctl/ip/nft,
        # docker CLI + /run/docker.sock present while _run_probe returns "[]".
        with (
            mock.patch.object(d, "handle_request", side_effect=spy_handle_request),
            mock.patch.object(d, "_read_wg_stats", return_value={"handshake_age_s": 1, "rx_bytes": 42, "tx_bytes": 84}),
            mock.patch.object(vpnd, "run_cmd", side_effect=FileNotFoundError("missing host tool")),
            mock.patch.object(vpnd.shutil, "which", side_effect=lambda name: "/usr/bin/docker" if name == "docker" else None),
            mock.patch.object(Path, "exists", fake_path_exists),
            mock.patch.object(vpnd, "_run_probe", return_value=subprocess.CompletedProcess(["x"], 0, "[]", "")),
            mock.patch.object(vpnd.grp, "getgrnam", side_effect=KeyError("getgrnam(): name not found: 'wheel'")),
            mock.patch.object(os, "getgroups", return_value=[os.getgid()]),
        ):
            results = self._run_vpn_ctl_roundtrip(d)

        self.assertEqual(seen_uids, [os.geteuid()] * 4)
        self.assertFalse(results["diagnostics"]["diagnostics"]["firewall"]["active"])
        self.assertIsNone(results["diagnostics"]["diagnostics"]["daemon"]["systemd_version"])
        self.assertTrue(results["external"]["runtimes"]["docker"]["installed"])
        self.assertEqual(results["external"]["containers"], [])

        # Production serve() must still require the wheel group and enforce 0660 root:wheel on SOCK_PATH
        d_srv = vpnd.VPNDaemon()
        with (
            mock.patch.object(vpnd, "is_system_activated", return_value=True),
            mock.patch.object(vpnd, "check_systemd_version", return_value=262),
            mock.patch.object(d_srv, "inspect_resolv_target", return_value=None),
            mock.patch.object(d_srv, "verify_firewall_integrity", return_value=2),
            mock.patch.object(d_srv, "reload_profiles", return_value={}),
            mock.patch.object(vpnd.grp, "getgrnam", side_effect=KeyError("wheel")),
        ):
            with self.assertRaises(KeyError):
                d_srv.serve()

        d_srv2 = vpnd.VPNDaemon()
        with (
            mock.patch.object(vpnd, "is_system_activated", return_value=True),
            mock.patch.object(vpnd, "check_systemd_version", return_value=262),
            mock.patch.object(d_srv2, "inspect_resolv_target", return_value=None),
            mock.patch.object(d_srv2, "verify_firewall_integrity", return_value=2),
            mock.patch.object(d_srv2, "reload_profiles", return_value={}),
            mock.patch.object(d_srv2, "_start_service_ebpf_monitor", return_value=None),
            mock.patch.object(d_srv2, "netlink_watcher", return_value=None),
            mock.patch.object(d_srv2, "watchdog_loop", return_value=None),
            mock.patch.object(d_srv2, "service_cgroup_inotify_watcher", return_value=None),
            mock.patch.object(vpnd, "sd_notify", side_effect=lambda msg: d_srv2.request_shutdown() if msg == "READY=1" else None),
            mock.patch.object(vpnd.grp, "getgrnam", return_value=mock.Mock(gr_gid=998)) as m_grp,
            mock.patch.object(vpnd.os, "chown") as m_chown,
        ):
            d_srv2.serve()

        m_grp.assert_called_once_with("wheel")
        m_chown.assert_called_once_with(vpnd.SOCK_PATH, 0, 998)
        self.assertEqual(stat.S_IMODE(os.stat(vpnd.SOCK_PATH).st_mode), 0o660)

    def test_get_external_detects_containers_and_default_route_vpn_warning(self):
        d = vpnd.VPNDaemon()

        links_json = json.dumps([
            {"ifname": "lo", "flags": ["UP", "LOOPBACK"], "operstate": "UNKNOWN"},
            {"ifname": "wlan0", "flags": ["UP"], "operstate": "UP"},
            {"ifname": "tailscale0", "flags": ["UP"], "operstate": "UNKNOWN", "linkinfo": {"info_kind": "tun"}},
            {"ifname": "docker0", "flags": ["UP"], "operstate": "UP", "linkinfo": {"info_kind": "bridge"}},
            {"ifname": "veth1234", "flags": ["UP"], "operstate": "UP", "linkinfo": {"info_kind": "veth"}},
        ])
        routes4_json = json.dumps([
            {"dst": "default", "dev": "wlan0", "gateway": "192.0.2.1", "metric": 600},
        ])
        routes6_json = json.dumps([])
        rules4_json = json.dumps([{"priority": 5270, "table": 52}])
        table52_json = json.dumps([{"dst": "default", "dev": "tailscale0"}])
        docker_ps_out = json.dumps({
            "ID": "abcdef1234567890",
            "Names": "gluetun",
            "Image": "qmcgaw/gluetun:latest",
            "State": "running",
            "Status": "Up 2 hours",
            "Networks": "bridge",
            "Ports": "127.0.0.1:8888->8888/tcp",
        }) + "\n"
        ts_status = json.dumps({"BackendState": "Running", "ExitNodeStatus": {"ID": "exit1"}})

        def fake_probe(cmd, timeout=2.0):
            if cmd == ["ip", "-d", "-j", "link", "show"]:
                return subprocess.CompletedProcess(cmd, 0, links_json, "")
            if cmd == ["ip", "-j", "-4", "route", "show"]:
                return subprocess.CompletedProcess(cmd, 0, routes4_json, "")
            if cmd == ["ip", "-j", "-6", "route", "show"]:
                return subprocess.CompletedProcess(cmd, 0, routes6_json, "")
            if cmd == ["ip", "-j", "-4", "rule", "show"]:
                return subprocess.CompletedProcess(cmd, 0, rules4_json, "")
            if cmd == ["ip", "-j", "-6", "rule", "show"]:
                return subprocess.CompletedProcess(cmd, 0, "[]", "")
            if cmd == ["ip", "-j", "-4", "route", "show", "table", "52"]:
                return subprocess.CompletedProcess(cmd, 0, table52_json, "")
            if cmd[:2] == ["systemctl", "is-active"]:
                unit = cmd[2]
                active = unit in ("tailscaled.service", "docker.service")
                return subprocess.CompletedProcess(cmd, 0 if active else 3, "active" if active else "inactive", "")
            if cmd[:2] == ["systemctl", "list-units"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd == ["tailscale", "status", "--json"]:
                return subprocess.CompletedProcess(cmd, 0, ts_status, "")
            if cmd == ["docker", "ps", "-a", "--format", "{{json .}}"]:
                return subprocess.CompletedProcess(cmd, 0, docker_ps_out, "")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        def fake_which(name):
            return f"/usr/bin/{name}" if name in ("tailscale", "docker") else None

        with (
            mock.patch.object(vpnd, "_run_probe", side_effect=fake_probe),
            mock.patch.object(vpnd.shutil, "which", side_effect=fake_which),
            mock.patch.object(vpnd, "DOCKER_SOCK_PATH", Path("/nonexistent/vpnd-test-docker.sock")),
            mock.patch.object(vpnd, "PODMAN_SOCK_PATH", Path("/nonexistent/vpnd-test-podman.sock")),
        ):
            ext = d.handle_request(1000, {"action": "get_external"})

        self.assertTrue(ext["ok"])
        self.assertEqual(ext["label"], vpnd.SEPARATED_LABEL)
        self.assertTrue(ext["external_vpn_owns_default_route"])
        self.assertTrue(ext["warning"]["active"])
        self.assertIn("tailscale0", ext["warning"]["interfaces"])
        self.assertEqual(ext["containers"][0]["name"], "gluetun")
        self.assertTrue(ext["containers"][0]["is_gluetun"])
        self.assertEqual(ext["containers"][0]["label"], vpnd.SEPARATED_LABEL)
        self.assertEqual(ext["bridges"][0]["ifname"], "docker0")
        self.assertEqual(ext["veth_count"], 1)
        self.assertEqual(ext["external_vpns"][0]["tool"], "tailscale")
        self.assertEqual(ext["external_vpns"][0]["label"], vpnd.SEPARATED_LABEL)


class Phase1VpnAdminTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="vpnd-admin-test-"))
        self.priv, self.pub = _gen_wg_pair()
        self.peer_priv, self.peer_pub = _gen_wg_pair()
        self.admin = _load_vpn_admin_module()

        self.cfg_dir = self.tmp / "etc_vpnd"
        self.prof_dir = self.cfg_dir / "profiles"
        self.prof_dir.mkdir(parents=True)
        self.cfg_file = self.cfg_dir / "config.json"
        self.auto_file = self.cfg_dir / "autostart.json"
        self.run_dir = self.tmp / "run_vpnd"
        self.run_dir.mkdir(parents=True)
        self.sock_path = self.run_dir / "vpnd.sock"
        self.pre_state = self.tmp / "pre-install-state"

        self.patchers = [
            mock.patch.object(vpnd, "CFG_DIR", self.cfg_dir),
            mock.patch.object(vpnd, "PROFILES_DIR", self.prof_dir),
            mock.patch.object(vpnd, "CFG_FILE", self.cfg_file),
            mock.patch.object(vpnd, "AUTOSTART_FILE", self.auto_file),
            mock.patch.object(vpnd, "SERVICES_FILE", self.cfg_dir / "services.json"),
            mock.patch.object(vpnd, "SERVICE_HISTORY_FILE", self.tmp / "service-history.json"),
            mock.patch.object(vpnd, "STATE_FILE", self.tmp / "state.json"),
            mock.patch.object(vpnd, "RUN_DIR", self.run_dir),
            mock.patch.object(vpnd, "SOCK_PATH", self.sock_path),
            mock.patch.object(vpnd, "ADMIN_LOCK_FILE", self.run_dir / "admin.lock"),
            mock.patch.object(vpnd, "DNS_BASE", self.tmp / "dns"),
            mock.patch.object(vpnd, "NETNS_META_FILE", self.run_dir / "netns-meta.json"),
            mock.patch.object(vpnd, "MASTER_STATE_FILE", self.run_dir / "master-state"),
            mock.patch.object(vpnd, "BYPASS_FILE", self.run_dir / "bypass"),
            mock.patch.object(vpnd, "NIC_STATE_FILE", self.run_dir / "disabled-nics.json"),
            mock.patch.object(vpnd, "NFTABLES_CONF_PATH", self.tmp / "nftables.conf"),
            mock.patch.object(vpnd, "PRE_INSTALL_STATE_FILE", self.tmp / "pre-install-state"),
            mock.patch.object(vpnd, "PROFILES_META_FILE", self.tmp / "profiles-meta.json"),
            mock.patch.object(self.admin, "PRE_INSTALL_STATE", self.pre_state),
            mock.patch.object(os, "chown", return_value=None),
            mock.patch.object(os, "fchown", return_value=None),
        ]
        for pt in self.patchers:
            pt.start()

        self.sample_conf = (
            "[Interface]\n"
            f"PrivateKey = {self.priv}\n"
            "Address = 10.77.0.2/32\n"
            "DNS = 1.1.1.1\n"
            "PostUp = /usr/bin/id\n\n"
            "[Peer]\n"
            f"PublicKey = {self.peer_pub}\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "Endpoint = 198.51.100.9:51820\n"
        )

    def tearDown(self):
        for pt in reversed(self.patchers):
            pt.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_cli(self, argv, stdin_text=None):
        stdout = io.StringIO()
        fake_stdin = mock.Mock()
        fake_stdin.buffer = io.BytesIO((stdin_text or "").encode("utf-8"))
        with (
            mock.patch.object(sys, "stdout", stdout),
            mock.patch.object(sys, "stdin", fake_stdin),
        ):
            rc = self.admin.main(argv)
        return rc, json.loads(stdout.getvalue())

    def test_validate_import_remove_profile_and_rollback(self):
        # Validate without --name (long filename preview)
        src_file = self.tmp / "mullvad-us-lax-wg-101.conf"
        src_file.write_text(self.sample_conf, encoding="utf-8")
        rc, out = self._run_cli(["validate-profile", "--file", str(src_file)])
        self.assertEqual(rc, 0)
        self.assertTrue(out["valid"])
        self.assertIsNone(out["profile"]["name"])
        self.assertEqual(out["suggested_name"], "mullvad-us-l")
        self.assertEqual(out["stripped_directives"], ["PostUp"])
        self.assertNotIn(self.priv, json.dumps(out))

        # Mutating command refused as non-root
        with mock.patch.object(os, "geteuid", return_value=1000):
            rc_nr, out_nr = self._run_cli(["import-profile", "--name", "mullvad1", "--stdin"], self.sample_conf)
        self.assertEqual(rc_nr, 1)
        self.assertFalse(out_nr["ok"])

        # Import as root (daemon offline -> graceful reloaded=False)
        with mock.patch.object(os, "geteuid", return_value=0):
            rc_imp, out_imp = self._run_cli(["import-profile", "--name", "mullvad1", "--stdin"], self.sample_conf)
        self.assertEqual(rc_imp, 0)
        self.assertFalse(out_imp["daemon_active"])
        self.assertFalse(out_imp["reloaded"])
        prof_path = self.prof_dir / "mullvad1.conf"
        self.assertTrue(prof_path.is_file())
        self.assertEqual(stat.S_IMODE(os.stat(prof_path).st_mode), 0o600)
        written_text = prof_path.read_text(encoding="utf-8")
        self.assertNotIn("PostUp", written_text)
        self.assertNotIn(self.priv, json.dumps(out_imp))

        # Overwrite refused without --overwrite
        with mock.patch.object(os, "geteuid", return_value=0):
            rc_dup, out_dup = self._run_cli(["import-profile", "--name", "mullvad1", "--stdin"], self.sample_conf)
        self.assertEqual(rc_dup, 1)
        self.assertIn("already exists", out_dup["error"])

        # Overwrite with reload failure rolls back to prior content
        bad_new_conf = self.sample_conf.replace("10.77.0.2/32", "10.88.0.2/32")
        with (
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(self.admin, "_try_reload_daemon", return_value=(True, False, None, "simulated failure")),
        ):
            rc_rb, out_rb = self._run_cli(["import-profile", "--name", "mullvad1", "--overwrite", "--stdin"], bad_new_conf)
        self.assertEqual(rc_rb, 1)
        self.assertIn("rolled back", out_rb["error"])
        self.assertEqual(prof_path.read_text(encoding="utf-8"), written_text)

        # Remove profile emits warning when referenced in autostart.json
        self.auto_file.write_text(json.dumps({"firefox": "mullvad1"}), encoding="utf-8")
        with mock.patch.object(os, "geteuid", return_value=0):
            rc_rm, out_rm = self._run_cli(["remove-profile", "--name", "mullvad1"])
        self.assertEqual(rc_rm, 0)
        self.assertFalse(prof_path.exists())
        self.assertTrue(any("mullvad1" in w for w in out_rm["warnings"]))

    def test_write_config_autostart_and_resync_desktop(self):
        cfg_json = json.dumps({
            "direct_dns": ["9.9.9.9"],
            "single_instance_policy": "allow",
            "multi_instance_apps": ["kitty"],
            "allowed_loopback_tcp_ports": [8080],
            "allowed_loopback_udp_ports": [],
            "terminal": "alacritty",
            "emergency_nic_scope": "physical_only",
        })
        with mock.patch.object(os, "geteuid", return_value=0):
            rc_c, out_c = self._run_cli(["write-config", "--stdin"], cfg_json)
        self.assertEqual(rc_c, 0)
        self.assertTrue(out_c["ok"])
        self.assertEqual(stat.S_IMODE(os.stat(self.cfg_file).st_mode), 0o644)

        # Unknown key rejected
        with mock.patch.object(os, "geteuid", return_value=0):
            rc_bad, _ = self._run_cli(["write-config", "--stdin"], json.dumps({"evil": True}))
        self.assertEqual(rc_bad, 1)

        # Write autostart without pre-install-state skips desktop sync cleanly
        (self.prof_dir / "wg1.conf").write_text(self.sample_conf, encoding="utf-8")
        with mock.patch.object(os, "geteuid", return_value=0):
            rc_a, out_a = self._run_cli(["write-autostart", "--stdin"], json.dumps({"firefox": "wg1"}))
        self.assertEqual(rc_a, 0)
        self.assertFalse(out_a["desktop_synced"])
        self.assertIn("install-only", out_a["sync_skipped_reason"])

        # With pre-install-state present, autostart syncs desktop via sanitized env
        self.pre_state.write_text("NFT_WAS_ENABLED=disabled\n", encoding="utf-8")
        with (
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(self.admin.subprocess, "run", return_value=subprocess.CompletedProcess(["sync"], 0, "", "")) as m_sync,
        ):
            rc_a2, out_a2 = self._run_cli(["write-autostart", "--stdin"], json.dumps({"firefox": "wg1"}))
        self.assertEqual(rc_a2, 0)
        self.assertTrue(out_a2["desktop_synced"])
        self.assertEqual(m_sync.call_args.kwargs["env"], {"PATH": "/usr/local/bin:/usr/bin:/bin"})

        with (
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(self.admin.subprocess, "run", return_value=subprocess.CompletedProcess(["sync"], 0, "", "")) as m_resync,
        ):
            rc_rs, out_rs = self._run_cli(["resync-desktop"])
        self.assertEqual(rc_rs, 0)
        self.assertTrue(out_rs["desktop_synced"])
        self.assertEqual(m_resync.call_args.kwargs["env"], {"PATH": "/usr/local/bin:/usr/bin:/bin"})

    def test_pkexec_file_read_drops_privileges_before_open(self):
        user_file = self.tmp / "user.conf"
        user_file.write_text("hello", encoding="utf-8")
        call_order = []
        fake_pw = mock.Mock(pw_name="codex", pw_gid=1000)

        def rec(label):
            def _fn(*args, **kwargs):
                call_order.append((label, args))
            return _fn

        with (
            mock.patch.dict(os.environ, {"PKEXEC_UID": "1000"}, clear=False),
            mock.patch.object(os, "geteuid", return_value=0),
            mock.patch.object(self.admin.pwd, "getpwuid", return_value=fake_pw),
            mock.patch.object(self.admin.os, "getgrouplist", return_value=[1000, 998]),
            mock.patch.object(self.admin.os, "getgroups", return_value=[0]),
            mock.patch.object(self.admin.os, "setgroups", side_effect=rec("setgroups")),
            mock.patch.object(self.admin.os, "setegid", side_effect=rec("setegid")),
            mock.patch.object(self.admin.os, "seteuid", side_effect=rec("seteuid")),
        ):
            txt = self.admin._read_input_text(use_stdin=False, file_path=str(user_file))

        self.assertEqual(txt, "hello")
        self.assertEqual(
            call_order,
            [
                ("setgroups", ([1000, 998],)),
                ("setegid", (1000,)),
                ("seteuid", (1000,)),
                ("seteuid", (0,)),
                ("setegid", (0,)),
                ("setgroups", ([0],)),
            ],
        )

    def test_v32_hostname_resolution_reresolve_rollback_and_meta_cache(self):
        priv, _ = _gen_wg_pair()
        _, peer_pub = _gen_wg_pair()
        conf_txt = (
            "[Interface]\n"
            f"PrivateKey = {priv}\n"
            "Address = 10.200.1.2/32\n\n"
            "[Peer]\n"
            f"PublicKey = {peer_pub}\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "Endpoint = edge.example.test:51820\n"
        )
        meta_file = self.tmp / "var_lib_vpnd" / "profiles-meta.json"
        import argparse

        with (
            mock.patch.object(vpnd, "PROFILES_DIR", self.prof_dir),
            mock.patch.object(vpnd, "CFG_DIR", self.cfg_dir),
            mock.patch.object(vpnd, "CFG_FILE", self.cfg_file),
            mock.patch.object(vpnd, "AUTOSTART_FILE", self.auto_file),
            mock.patch.object(vpnd, "PROFILES_META_FILE", meta_file),
            mock.patch.object(self.admin.os, "geteuid", return_value=0),
            mock.patch.object(self.admin, "_daemon_resolve_endpoint", side_effect=["198.51.100.40", "198.51.100.99"]),
            mock.patch.object(self.admin, "_try_reload_daemon", side_effect=[
                (True, True, {"ok": True}, None),
                (True, True, {"ok": True, "errors": ["hostp.conf: simulated reject"]}, None),
                (True, True, {"ok": True}, None),
            ]),
            mock.patch("builtins.print"),
        ):
            with mock.patch.object(self.admin, "_read_input_text", return_value=conf_txt):
                rc_imp = self.admin.cmd_import_profile(argparse.Namespace(
                    name="hostp", stdin=True, file=None, overwrite=False, no_reload=False,
                ))
            self.assertEqual(rc_imp, 0)
            saved_conf = (self.prof_dir / "hostp.conf").read_text(encoding="utf-8")
            self.assertIn("# vpnd-origin-host: edge.example.test", saved_conf)
            self.assertIn("Endpoint = 198.51.100.40:51820", saved_conf)
            self.assertTrue(meta_file.is_file())
            meta_raw = meta_file.read_text(encoding="utf-8")
            self.assertNotIn("PrivateKey", meta_raw)
            self.assertNotIn(priv, meta_raw)
            meta_json = json.loads(meta_raw)
            self.assertEqual(meta_json["profiles"][0]["origin_host"], "edge.example.test")

            # Reresolve triggers daemon error -> must roll back both .conf and profiles-meta.json!
            with self.assertRaises(RuntimeError):
                self.admin.cmd_reresolve_endpoint(argparse.Namespace(name="hostp", no_reload=False))
            rolled_conf = (self.prof_dir / "hostp.conf").read_text(encoding="utf-8")
            self.assertIn("Endpoint = 198.51.100.40:51820", rolled_conf)

            # Successful reresolve without daemon reload errors updates endpoint
            with mock.patch.object(
                self.admin, "_daemon_resolve_endpoint", return_value="198.51.100.99"
            ), mock.patch.object(
                self.admin, "_try_reload_daemon", return_value=(True, True, {"ok": True}, None)
            ):
                rc_rr = self.admin.cmd_reresolve_endpoint(argparse.Namespace(name="hostp", no_reload=False))
            self.assertEqual(rc_rr, 0)
            updated_conf = (self.prof_dir / "hostp.conf").read_text(encoding="utf-8")
            self.assertIn("# vpnd-origin-host: edge.example.test", updated_conf)
            self.assertIn("Endpoint = 198.51.100.99:51820", updated_conf)

    def test_v32_pre_activation_guard_and_other_prefix_artifacts(self):
        pre_state = self.tmp / "nonexistent-pre-install-state"
        nic_state = self.tmp / "nonexistent-nic-state"
        nft_conf = self.tmp / "nonexistent-nftables.conf"
        nft_absent = subprocess.CompletedProcess(["nft"], 1, "", "No such file or directory")
        nft_present = subprocess.CompletedProcess(["nft"], 0, "table inet app_gate {}\n", "")

        with (
            mock.patch.object(vpnd, "PRE_INSTALL_STATE_FILE", pre_state),
            mock.patch.object(vpnd, "NIC_STATE_FILE", nic_state),
            mock.patch.object(vpnd, "NFTABLES_CONF_PATH", nft_conf),
            mock.patch.object(vpnd, "run_cmd", return_value=nft_absent),
        ):
            self.assertFalse(vpnd.is_system_activated())

            pre_state.write_text("ACTIVATED=1\n", encoding="utf-8")
            self.assertTrue(vpnd.is_system_activated())
            pre_state.unlink()

            nic_state.write_text('{"interfaces":["eth0"]}\n', encoding="utf-8")
            self.assertTrue(vpnd.is_system_activated())
            nic_state.unlink()

            nft_conf.write_text("table inet app_gate {\n}\n", encoding="utf-8")
            self.assertTrue(vpnd.is_system_activated())
            nft_conf.unlink()

        with (
            mock.patch.object(vpnd, "PRE_INSTALL_STATE_FILE", pre_state),
            mock.patch.object(vpnd, "NIC_STATE_FILE", nic_state),
            mock.patch.object(vpnd, "NFTABLES_CONF_PATH", nft_conf),
            mock.patch.object(vpnd, "run_cmd", return_value=nft_present),
        ):
            self.assertTrue(vpnd.is_system_activated())

        existing = {
            "/usr/local/bin/vpn-setup",
            "/etc/polkit-1/rules.d/50-vpnd-setup.rules",
        }
        with mock.patch.object(vpnd.os.path, "lexists", side_effect=lambda p: p in existing):
            hits = vpnd.detect_other_prefix_artifacts("/usr")
        self.assertEqual(sorted(hits), sorted(existing))

    def test_v32_dynamic_unix_sockets_ss_cgroup_mesh_and_auto_allow_containers(self):
        docker_sock = self.tmp / "docker.sock"
        podman_sock = self.tmp / "podman.sock"

        docker_payload = json.dumps([
            {
                "Id": "1111111111112222",
                "Names": ["/immich_server"],
                "Image": "ghcr.io/immich-app/immich-server:release",
                "State": "running",
                "Status": "Up 3 hours",
                "NetworkSettings": {"Networks": {"immich_default": {}}},
                "Ports": [
                    {"IP": "0.0.0.0", "PrivatePort": 2283, "PublicPort": 2283, "Type": "tcp"},
                ],
            },
            {
                "Id": "3333333333334444",
                "Names": ["/gluetun"],
                "Image": "qmcgaw/gluetun:latest",
                "State": "running",
                "Status": "Up 3 hours",
                "NetworkSettings": {"Networks": {"bridge": {}}},
                "Ports": [
                    {"IP": "127.0.0.1", "PrivatePort": 8888, "PublicPort": 8888, "Type": "tcp"},
                ],
            },
            {
                "Id": "5555555555556666",
                "Names": ["/stopped_app"],
                "Image": "example/app:latest",
                "State": "exited",
                "Status": "Exited (0)",
                "NetworkSettings": {"Networks": {"bridge": {}}},
                "Ports": [
                    {"IP": "0.0.0.0", "PrivatePort": 9999, "PublicPort": 9999, "Type": "tcp"},
                ],
            },
        ]).encode("utf-8")
        podman_payload = json.dumps([
            {
                "Id": "aaaaaabbbbbbcccc",
                "Names": ["jellyfin"],
                "Image": "docker.io/jellyfin/jellyfin:latest",
                "State": "running",
                "Status": "Up 1 hour",
                "NetworkSettings": {"Networks": {"podman": {}}},
                "Ports": [
                    {"IP": "::", "PrivatePort": 8096, "PublicPort": 8096, "Type": "tcp"},
                    {"IP": "0.0.0.0", "PrivatePort": 7359, "PublicPort": 7359, "Type": "udp"},
                ],
            },
        ]).encode("utf-8")

        def _serve_once(sock_path: Path, body: bytes):
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(4)
            srv.settimeout(2.0)

            def _loop():
                try:
                    for _ in range(4):
                        try:
                            conn, _ = srv.accept()
                        except socket.timeout:
                            break
                        with conn:
                            conn.recv(4096)
                            hdr = (
                                "HTTP/1.1 200 OK\r\n"
                                "Content-Type: application/json\r\n"
                                f"Content-Length: {len(body)}\r\n"
                                "Connection: close\r\n\r\n"
                            ).encode("ascii")
                            conn.sendall(hdr + body)
                except OSError:
                    pass
                finally:
                    try:
                        srv.close()
                    except OSError:
                        pass

            t = threading.Thread(target=_loop, daemon=True)
            t.start()
            return srv

        srv_d = _serve_once(docker_sock, docker_payload)
        srv_p = _serve_once(podman_sock, podman_payload)

        ss_out = "\n".join([
            'tcp LISTEN 0 128 0.0.0.0:2283 0.0.0.0:* users:(("docker-proxy",pid=5555,fd=4))',
            'tcp LISTEN 0 128 [::]:22 0.0.0.0:* users:(("sshd",pid=2222,fd=3))',
            'udp UNCONN 0 0 0.0.0.0:1716 0.0.0.0:* users:(("kdeconnectd",pid=4242,fd=12))',
            'tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=1111,fd=5))',
        ])
        links_json = json.dumps([
            {"ifname": "lo", "flags": ["UP", "LOOPBACK"], "operstate": "UNKNOWN"},
            {"ifname": "enp3s0", "flags": ["UP"], "operstate": "UP", "linkinfo": {"info_kind": "ether"}},
            {"ifname": "zt0", "flags": ["UP"], "operstate": "UNKNOWN", "linkinfo": {"info_kind": "tun"}},
            {"ifname": "nebula1", "flags": ["UP"], "operstate": "UNKNOWN", "linkinfo": {"info_kind": "tun"}},
            {"ifname": "wg-ext", "flags": ["UP"], "operstate": "UNKNOWN", "linkinfo": {"info_kind": "wireguard"}},
            {"ifname": "incusbr0", "flags": ["UP"], "operstate": "UP", "linkinfo": {"info_kind": "bridge"}},
        ])
        addrs_json = json.dumps([
            {"ifname": "enp3s0", "addr_info": [{"family": "inet", "local": "192.0.2.10", "prefixlen": 24, "scope": "global"}]},
            {"ifname": "zt0", "addr_info": [{"family": "inet", "local": "10.147.10.5", "prefixlen": 24, "scope": "global"}]},
            {"ifname": "nebula1", "addr_info": [{"family": "inet", "local": "192.168.100.2", "prefixlen": 24, "scope": "global"}]},
        ])

        def fake_probe(cmd, timeout=2.0):
            if cmd == ["ss", "-tulnpH"]:
                return subprocess.CompletedProcess(cmd, 0, ss_out, "")
            if cmd == ["ip", "-d", "-j", "link", "show"]:
                return subprocess.CompletedProcess(cmd, 0, links_json, "")
            if cmd == ["ip", "-j", "addr", "show"]:
                return subprocess.CompletedProcess(cmd, 0, addrs_json, "")
            if cmd[:2] == ["ip", "-j"]:
                return subprocess.CompletedProcess(cmd, 0, "[]", "")
            if cmd[:2] == ["systemctl", "is-active"]:
                unit = cmd[2]
                act = unit in ("zerotier-one.service", "nebula.service")
                return subprocess.CompletedProcess(cmd, 0 if act else 3, "active" if act else "inactive", "")
            if cmd[:2] == ["systemctl", "list-units"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        def fake_read_cg(pid: int):
            mapping = {
                2222: ("system.slice/sshd.service", "sshd.service"),
                4242: ("user.slice/user-1000.slice/app-org.kde.kdeconnect.daemon.service", "app-org.kde.kdeconnect.daemon.service"),
                5555: ("system.slice/docker.service", "docker.service"),
            }
            return mapping.get(pid, ("", ""))

        try:
            d = vpnd.VPNDaemon()
            with (
                mock.patch.object(vpnd, "DOCKER_SOCK_PATH", docker_sock),
                mock.patch.object(vpnd, "PODMAN_SOCK_PATH", podman_sock),
                mock.patch.object(vpnd, "_run_probe", side_effect=fake_probe),
                mock.patch.object(vpnd.VPNDaemon, "_read_pid_cgroup_and_unit", staticmethod(fake_read_cg)),
            ):
                # Default: auto_allow_container_lan_ports=False
                self.assertFalse(d.config["auto_allow_container_lan_ports"])
                self.assertEqual(d._compute_expected_lan_sets(), ((), ()))

                # Opt-in auto_allow_container_lan_ports=True picks running non-loopback container ports
                d.config["auto_allow_container_lan_ports"] = True
                exp_tcp, exp_udp = d._compute_expected_lan_sets()
                self.assertEqual(exp_tcp, ((2283, 2283), (8096, 8096)))
                self.assertEqual(exp_udp, ((7359, 7359),))

                ext = d.handle_request(1000, {"action": "get_external"})
                tools = {v["tool"]: v for v in ext["external_vpns"]}
                self.assertIn("zerotier", tools)
                self.assertIn("nebula", tools)
                self.assertIn("wireguard-host", tools)
                self.assertEqual([b["ifname"] for b in ext["bridges"]], ["incusbr0"])

                dports = {(p["proto"], p["port"]): p for p in ext["detected_ports"]}
                self.assertNotIn(("tcp", 5432), dports)  # loopback skipped
                self.assertNotIn(("tcp", 9999), dports)  # exited container skipped
                self.assertNotIn(("tcp", 8888), dports)  # 127.0.0.1 gluetun skipped
                self.assertEqual(dports[("tcp", 2283)]["container_name"], "immich_server")
                self.assertEqual(dports[("tcp", 2283)]["container_runtime"], "docker")
                self.assertTrue(dports[("tcp", 2283)]["allowed_on_lan"])
                self.assertEqual(dports[("tcp", 8096)]["container_name"], "jellyfin")
                self.assertEqual(dports[("udp", 7359)]["container_runtime"], "podman")
                self.assertEqual(dports[("tcp", 22)]["systemd_unit"], "sshd.service")
                self.assertTrue(dports[("udp", 1716)]["is_kdeconnect"])
                self.assertFalse(dports[("udp", 1716)]["allowed_on_lan"])
        finally:
            for s in (srv_d, srv_p):
                try:
                    s.close()
                except OSError:
                    pass

    def test_v32_apply_presets_installed_network_services_only(self):
        import argparse

        cfg_orig = dict(vpnd.CONFIG_DEFAULTS)
        self.cfg_file.write_text(json.dumps(cfg_orig), encoding="utf-8")
        svc_file = self.cfg_dir / "services.json"

        def fake_subproc(cmd, **kwargs):
            if cmd[:2] == ["systemctl", "list-unit-files"]:
                return subprocess.CompletedProcess(
                    cmd, 0, "docker.service enabled\nzerotier-one.service enabled\nsyncthing.service enabled\n", "",
                )
            if cmd[:2] == ["systemctl", "list-units"]:
                return subprocess.CompletedProcess(cmd, 0, "nebula@mesh.service loaded active running\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch.object(vpnd, "CFG_DIR", self.cfg_dir),
            mock.patch.object(vpnd, "CFG_FILE", self.cfg_file),
            mock.patch.object(vpnd, "SERVICES_FILE", svc_file),
            mock.patch.object(vpnd, "PROFILES_DIR", self.prof_dir),
            mock.patch.object(self.admin.os, "geteuid", return_value=0),
            mock.patch.object(self.admin.subprocess, "run", side_effect=fake_subproc),
            mock.patch.object(self.admin, "_apply_service_dropin", return_value=(False, Path("/dev/null"), None)),
            mock.patch.object(self.admin, "_try_reload_daemon", return_value=(False, False, None, None)),
        ):
            with mock.patch("builtins.print"), self.assertRaises(ValueError):
                self.admin.cmd_apply_presets(argparse.Namespace(
                    preset=["immich"], restart=False, no_reload=True, no_sync=True,
                ))
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = self.admin.cmd_apply_presets(argparse.Namespace(
                    preset=["detected"], restart=False, no_reload=True, no_sync=True,
                ))
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(
            set(out["units_applied"]),
            {"docker.service", "zerotier-one.service", "nebula@mesh.service", "syncthing.service"},
        )
        self.assertEqual(out["config"]["lan_inbound_tcp_ports"], [])
        self.assertEqual(out["config"]["lan_inbound_udp_ports"], [])

    def test_v32_resolve_endpoint_host_uses_piped_direct_probe_and_pins_dns_gen(self):
        d = vpnd.VPNDaemon()
        d.resolv_mode = "file"
        d.resolv_target = "/etc/resolv.conf"
        seen_cmds = []
        gen_dir_during_probe = []

        def fake_run_cmd(cmd, check=True, input_text=None, timeout=None):
            seen_cmds.append((cmd, input_text))
            if cmd[:4] == ["nft", "list", "table", "inet"]:
                return subprocess.CompletedProcess(cmd, 0, "table inet app_gate {}\n", "")
            if cmd[:3] == ["ip", "route", "get"]:
                return subprocess.CompletedProcess(cmd, 0, "1.1.1.1 dev eth0\n", "")
            if cmd and cmd[0] == "systemd-run":
                if any("DNS_PROBE_SCRIPT" in str(a) or "import socket, sys, threading" in str(a) for a in cmd):
                    return subprocess.CompletedProcess(cmd, 0, "1.1.1.1\n", "")
                # Simulate watchdog cleanup running concurrently while resolve_endpoint_host executes
                d._cleanup_unused_dns_gens()
                gen_dir_during_probe.append(list((vpnd.DNS_BASE).glob("gen-*")))
                return subprocess.CompletedProcess(cmd, 0, '{"ip": "127.0.0.1", "family": 4}\n', "")
            if cmd[:2] == ["systemctl", "list-units"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            raise AssertionError(f"Unexpected cmd: {cmd}")

        with (
            mock.patch.object(vpnd, "run_cmd", side_effect=fake_run_cmd),
            mock.patch.object(d, "inspect_resolv_target"),
        ):
            res = d.handle_request(1000, {"action": "resolve_endpoint", "host": "localhost", "port": 51820})

        self.assertTrue(res["ok"])
        self.assertEqual(res["ip"], "127.0.0.1")
        self.assertEqual(res["endpoint"], "127.0.0.1:51820")
        self.assertEqual(d._pinned_dns_gens, {})
        self.assertTrue(gen_dir_during_probe and len(gen_dir_during_probe[0]) == 1)
        sd_cmds = [(c, inp) for c, inp in seen_cmds if c and c[0] == "systemd-run"]
        self.assertGreaterEqual(len(sd_cmds), 2)
        for sd_cmd, sd_inp in sd_cmds:
            self.assertEqual(sd_cmd[:6], ["systemd-run", "--system", "--wait", "--pipe", "--collect", "--quiet"])
            self.assertEqual(sd_inp, "")
        resolve_cmd = sd_cmds[-1][0]
        self.assertIn("--slice=vpnddirect.slice", resolve_cmd)
        self.assertIn("NFTSet=cgroup:inet:app_gate:direct_cgroups", resolve_cmd)
        self.assertTrue(any(str(a).startswith("BindReadOnlyPaths=") and "nsswitch.conf" in str(a) for a in resolve_cmd))

        # Verify descriptive failure if probe returns empty stdout (e.g. broken unit output)
        def fake_empty_probe(cmd, check=True, input_text=None, timeout=None):
            if cmd[:4] == ["nft", "list", "table", "inet"]:
                return subprocess.CompletedProcess(cmd, 0, "table inet app_gate {}\n", "")
            if cmd and cmd[0] == "systemd-run":
                return subprocess.CompletedProcess(cmd, 0, "", "probe warning")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        d.dns_probe_cache = (tuple(d.config["direct_dns"]), time.time() + 60.0)
        with (
            mock.patch.object(vpnd, "run_cmd", side_effect=fake_empty_probe),
            mock.patch.object(d, "inspect_resolv_target"),
            self.assertRaises(RuntimeError) as cm,
        ):
            d.resolve_endpoint_host("localhost", 51820)
        self.assertIn("probe warning", str(cm.exception))

        # Execute the embedded _RESOLVE_ENDPOINT_SCRIPT directly against localhost
        script_run = subprocess.run(
            [sys.executable, "-c", vpnd._RESOLVE_ENDPOINT_SCRIPT, "localhost", "51820"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(script_run.returncode, 0, script_run.stderr)
        parsed_ep = json.loads(script_run.stdout.strip().splitlines()[-1])
        self.assertIn(parsed_ep["family"], (4, 6))
        self.assertTrue(parsed_ep["ip"])

        # Verify vpn-admin _daemon_resolve_endpoint handles daemon success and error responses
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.sock_path))
        srv.listen(4)
        srv.settimeout(2.0)

        def _serve_resolve():
            try:
                for idx in range(2):
                    conn, _ = srv.accept()
                    with conn:
                        req_raw = conn.recv(4096).decode("utf-8")
                        req_j = json.loads(req_raw.strip())
                        self.assertEqual(req_j["action"], "resolve_endpoint")
                        if idx == 0:
                            resp = {"ok": True, "host": "localhost", "ip": "127.0.0.1", "port": 51820, "family": 4, "endpoint": "127.0.0.1:51820"}
                        else:
                            resp = {"ok": False, "error": "simulated daemon dns failure"}
                        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            except OSError:
                pass
            finally:
                srv.close()

        th = threading.Thread(target=_serve_resolve, daemon=True)
        th.start()
        try:
            ok_resp = self.admin._daemon_resolve_endpoint("localhost", 51820)
            self.assertEqual(ok_resp["endpoint"], "127.0.0.1:51820")
            with self.assertRaises(ValueError) as err_cm:
                self.admin._daemon_resolve_endpoint("localhost", 51820)
            self.assertIn("simulated daemon dns failure", str(err_cm.exception))
        finally:
            try:
                srv.close()
            except OSError:
                pass
            th.join(timeout=2.0)

    def test_v321_notify_config_and_stale_endpoint_heuristics(self):
        # 1) notify_blocked_services & auto_allow_external_services default True and validate strictly bool
        norm_def = vpnd.validate_config_payload({"direct_dns": ["1.1.1.1"]}, allow_unknown=False)
        self.assertTrue(norm_def["notify_blocked_services"])
        self.assertTrue(norm_def["auto_allow_external_services"])
        norm_false = vpnd.validate_config_payload(
            {
                "direct_dns": ["1.1.1.1"],
                "notify_blocked_services": False,
                "auto_allow_external_services": False,
            },
            allow_unknown=False,
        )
        self.assertFalse(norm_false["notify_blocked_services"])
        self.assertFalse(norm_false["auto_allow_external_services"])
        with self.assertRaises(ValueError):
            vpnd.validate_config_payload({"notify_blocked_services": "yes"}, allow_unknown=False)
        with self.assertRaises(ValueError):
            vpnd.validate_config_payload({"auto_allow_external_services": "yes"}, allow_unknown=False)

        # 2) Pure heuristic matrix
        # Missing origin_host -> never stale
        self.assertEqual(
            vpnd.evaluate_endpoint_staleness(
                origin_host="",
                master_on=True,
                uplink_up=True,
                ns_active=True,
                wg_ok=True,
                grace_elapsed=True,
                has_active_units=True,
                recent_tx_activity=True,
                handshake_age_s=None,
            ),
            (False, ""),
        )
        # Grace period not elapsed -> never stale
        self.assertEqual(
            vpnd.evaluate_endpoint_staleness(
                origin_host="edge.example.test",
                master_on=True,
                uplink_up=True,
                ns_active=True,
                wg_ok=True,
                grace_elapsed=False,
                has_active_units=True,
                recent_tx_activity=True,
                handshake_age_s=300,
            ),
            (False, ""),
        )
        # Idle profile (no active units & no recent tx) -> never stale
        self.assertEqual(
            vpnd.evaluate_endpoint_staleness(
                origin_host="edge.example.test",
                master_on=True,
                uplink_up=True,
                ns_active=True,
                wg_ok=True,
                grace_elapsed=True,
                has_active_units=False,
                recent_tx_activity=False,
                handshake_age_s=300,
            ),
            (False, ""),
        )
        # Uplink down -> never stale
        self.assertEqual(
            vpnd.evaluate_endpoint_staleness(
                origin_host="edge.example.test",
                master_on=True,
                uplink_up=False,
                ns_active=True,
                wg_ok=True,
                grace_elapsed=True,
                has_active_units=True,
                recent_tx_activity=True,
                handshake_age_s=300,
            ),
            (False, ""),
        )
        # Handshake fresh (<= 180s) -> never stale
        self.assertEqual(
            vpnd.evaluate_endpoint_staleness(
                origin_host="edge.example.test",
                master_on=True,
                uplink_up=True,
                ns_active=True,
                wg_ok=True,
                grace_elapsed=True,
                has_active_units=True,
                recent_tx_activity=True,
                handshake_age_s=180,
            ),
            (False, ""),
        )
        # Stale > 180s with origin_host + active units -> stale
        st_old, reason_old = vpnd.evaluate_endpoint_staleness(
            origin_host="edge.example.test",
            master_on=True,
            uplink_up=True,
            ns_active=True,
            wg_ok=True,
            grace_elapsed=True,
            has_active_units=False,
            recent_tx_activity=True,
            handshake_age_s=181,
        )
        self.assertTrue(st_old)
        self.assertIn("181s ago", reason_old)
        self.assertIn("edge.example.test", reason_old)

        # Missing handshake (0 / None) with active units -> stale
        st_zero, reason_zero = vpnd.evaluate_endpoint_staleness(
            origin_host="edge.example.test",
            master_on=True,
            uplink_up=True,
            ns_active=True,
            wg_ok=True,
            grace_elapsed=True,
            has_active_units=True,
            recent_tx_activity=False,
            handshake_age_s=None,
        )
        self.assertTrue(st_zero)
        self.assertIn("No WireGuard handshake", reason_zero)

        # 3) End-to-end get_profiles_snapshot heuristics without any DNS lookups
        priv_k, _ = _gen_wg_pair()
        _, pub_k = _gen_wg_pair()
        host_conf = (
            "[Interface]\n"
            f"PrivateKey = {priv_k}\n"
            "Address = 10.77.0.2/32\n"
            "DNS = 10.77.0.1\n\n"
            "[Peer]\n"
            f"PublicKey = {pub_k}\n"
            "# vpnd-origin-host: dynamic.example.test\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "Endpoint = 198.51.100.77:51820\n"
        )
        prof_parsed = vpnd.parse_wg_conf_text("dyn", host_conf, strict=True)
        d = vpnd.VPNDaemon.__new__(vpnd.VPNDaemon)
        d.lock = threading.RLock()
        d.started_monotonic = time.monotonic() - 120.0
        d.sets_initialized = True
        d.config = dict(vpnd.CONFIG_DEFAULTS)
        d.state = {**vpnd.DEFAULT_STATE, "global_enabled": True, "global_route": "dyn"}
        d.profiles = {"dyn": prof_parsed}
        d.profile_errors = []
        d.current_profile_ns = {"dyn": "ns-dyn-g1"}
        d.netns_meta = {"ns-dyn-g1": {"profile": "dyn", "gen": 1, "created_ts": int(time.time()) - 120}}
        d._ns_created_monotonic = {"ns-dyn-g1": time.monotonic() - 120.0}
        d._wg_tx_tracker = {}
        d._last_wg_dump_ok = {}
        d._last_netlink_refresh_monotonic = 0.0
        d.active_units = {}

        master_on = {
            "master_state": {"state": "on", "reason": "ok"},
            "system_activated": True,
            "bypass_exists": False,
            "pending_disabled_nics": [],
        }
        master_off = {
            "master_state": {"state": "off", "reason": "bypass"},
            "system_activated": True,
            "bypass_exists": True,
            "pending_disabled_nics": [],
        }

        with (
            mock.patch.object(vpnd, "PROFILES_DIR", self.prof_dir),
            mock.patch.object(vpnd, "read_master_state_snapshot", return_value=master_on),
            mock.patch.object(vpnd, "resolve_hostname_to_ip", side_effect=AssertionError("DNS must never run")),
            mock.patch.object(d, "resolve_endpoint_host", side_effect=AssertionError("DNS must never run")),
            mock.patch.object(d, "reconstruct_active_units", return_value={}),
            mock.patch.object(d, "_netns_has_pids", return_value=False),
            mock.patch.object(d, "_host_has_active_default_route", return_value=True),
            mock.patch.object(d, "_read_wg_stats", return_value={"handshake_age_s": 240, "rx_bytes": 100, "tx_bytes": 200}),
        ):
            # Idle profile (no active units, first-seen established handshake with static tx) -> NOT stale
            snap_idle = d.get_profiles_snapshot()
            self.assertFalse(snap_idle["profiles"][0]["endpoint_stale"])

        # Recent tx increase with handshake > 180s -> stale
        with (
            mock.patch.object(vpnd, "PROFILES_DIR", self.prof_dir),
            mock.patch.object(vpnd, "read_master_state_snapshot", return_value=master_on),
            mock.patch.object(vpnd, "resolve_hostname_to_ip", side_effect=AssertionError("DNS must never run")),
            mock.patch.object(d, "reconstruct_active_units", return_value={}),
            mock.patch.object(d, "_netns_has_pids", return_value=False),
            mock.patch.object(d, "_host_has_active_default_route", return_value=True),
            mock.patch.object(d, "_read_wg_stats", return_value={"handshake_age_s": 240, "rx_bytes": 100, "tx_bytes": 450}),
        ):
            snap_tx = d.get_profiles_snapshot()
            self.assertTrue(snap_tx["profiles"][0]["endpoint_stale"])
            self.assertIn("240s ago", snap_tx["profiles"][0]["stale_reason"])

        # Master OFF -> NOT stale even with active tx
        with (
            mock.patch.object(vpnd, "PROFILES_DIR", self.prof_dir),
            mock.patch.object(vpnd, "read_master_state_snapshot", return_value=master_off),
            mock.patch.object(vpnd, "resolve_hostname_to_ip", side_effect=AssertionError("DNS must never run")),
            mock.patch.object(d, "_read_wg_stats", return_value={"handshake_age_s": 240, "rx_bytes": 100, "tx_bytes": 700}),
        ):
            snap_off = d.get_profiles_snapshot()
            self.assertFalse(snap_off["profiles"][0]["endpoint_stale"])

        # Grace period (<45s) -> NOT stale
        d._ns_created_monotonic["ns-dyn-g1"] = time.monotonic() - 10.0
        with (
            mock.patch.object(vpnd, "PROFILES_DIR", self.prof_dir),
            mock.patch.object(vpnd, "read_master_state_snapshot", return_value=master_on),
            mock.patch.object(d, "reconstruct_active_units", return_value={"u1": {"ns": "ns-dyn-g1", "route": "dyn"}}),
            mock.patch.object(d, "_host_has_active_default_route", return_value=True),
            mock.patch.object(d, "_read_wg_stats", return_value={"handshake_age_s": None, "rx_bytes": 0, "tx_bytes": 512}),
        ):
            snap_grace = d.get_profiles_snapshot()
            self.assertFalse(snap_grace["profiles"][0]["endpoint_stale"])


def run_live_integration() -> int:
    """Live integration verification against installed vpn-admin, 50-vpnd-admin.rules, and vpnd.sock."""
    admin_bin = vpnd.resolve_system_bin("vpn-admin", require_exists=True) or "/usr/local/bin/vpn-admin"
    is_root = os.geteuid() == 0
    priv, _ = _gen_wg_pair()
    _, peer_pub = _gen_wg_pair()
    psk, _ = _gen_wg_pair()
    prof_name = f"p1t{os.getpid() % 100000}"[:12]
    conf_txt = (
        "[Interface]\n"
        f"PrivateKey = {priv}\n"
        "Address = 10.250.250.2/32\n"
        "DNS = 1.1.1.1\n"
        "Table = off\n"
        "PostUp = echo should_strip\n\n"
        "[Peer]\n"
        f"PublicKey = {peer_pub}\n"
        f"PresharedKey = {psk}\n"
        "AllowedIPs = 0.0.0.0/0\n"
        "Endpoint = 198.51.100.77:51820\n"
    )

    def _run_admin(admin_args, input_text=None, *, use_pkexec=True):
        cmd = [admin_bin, *admin_args]
        if use_pkexec and not is_root:
            cmd = ["pkexec", *cmd]
        return subprocess.run(
            cmd,
            input=input_text,
            text=True,
            capture_output=True,
            check=False,
        )

    def _rpc(payload):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(8.0)
            s.connect("/run/vpnd/vpnd.sock")
            s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        return json.loads(buf.decode("utf-8"))

    results = []
    imported_created = False
    try:
        # 1. Unprivileged validate-profile preview (must work without root / pkexec prompt)
        r_val = _run_admin(["validate-profile", "--name", prof_name, "--stdin"], conf_txt, use_pkexec=False)
        val_ok = r_val.returncode == 0
        val_json = json.loads(r_val.stdout) if val_ok else {}
        results.append((
            "admin validate-profile (unprivileged preview)",
            val_ok and val_json.get("valid") is True and priv not in r_val.stdout and psk not in r_val.stdout,
            r_val.stderr.strip() or f"stripped={val_json.get('stripped_directives')}",
        ))

        if not is_root:
            print("Authenticating via pkexec for vpn-admin (Polkit AUTH_ADMIN_KEEP)...", flush=True)

        # 2. import-profile via pkexec (warms AUTH_ADMIN_KEEP for subsequent pkexec calls in this process)
        r_imp = _run_admin(["import-profile", "--name", prof_name, "--stdin"], conf_txt)
        imp_ok = r_imp.returncode == 0
        imported_created = imp_ok
        imp_json = json.loads(r_imp.stdout) if imp_ok else {}

        # 3. Confused-deputy check: --file /etc/shadow must fail for non-root pkexec caller
        if not is_root:
            if r_imp.returncode in (126, 127):
                results.append((
                    "pkexec confused-deputy /etc/shadow denied",
                    False,
                    "skipped: prior pkexec admin authentication was cancelled or unavailable",
                ))
            else:
                r_shad = _run_admin(["validate-profile", "--file", "/etc/shadow"])
                results.append((
                    "pkexec confused-deputy /etc/shadow denied",
                    r_shad.returncode != 0 and "permission" in (r_shad.stdout + r_shad.stderr).lower(),
                    (r_shad.stdout + r_shad.stderr).strip(),
                ))

        if is_root:
            prof_file = Path(f"/etc/vpnd/profiles/{prof_name}.conf")
            st = os.lstat(prof_file) if prof_file.exists() else None
            mode_ok = bool(st and stat.S_IMODE(st.st_mode) == 0o600 and st.st_uid == 0 and st.st_gid == 0)
            file_clean = bool(prof_file.exists() and "PostUp" not in prof_file.read_text() and "Table" not in prof_file.read_text())
        elif imp_ok:
            r_chk = _run_admin(["validate-profile", "--name", prof_name, "--stdin"], conf_txt)
            chk_json = json.loads(r_chk.stdout) if r_chk.returncode == 0 else {}
            mode_ok = chk_json.get("already_exists") is True
            file_clean = imp_json.get("stripped_directives") == ["Table", "PostUp"]
        else:
            mode_ok = False
            file_clean = False
        results.append((
            "admin import-profile (0600 root:root, allowlist)",
            imp_ok and mode_ok and file_clean and priv not in r_imp.stdout and psk not in r_imp.stdout,
            r_imp.stderr.strip() or f"reloaded={imp_json.get('reloaded')}",
        ))

        # 4. Read-only Manager RPCs over /run/vpnd/vpnd.sock (when vpnd.service is active)
        if Path("/run/vpnd/vpnd.sock").exists():
            rp_prof = _rpc({"action": "get_profiles"})
            rp_cfg = _rpc({"action": "get_config"})
            rp_diag = _rpc({"action": "get_diagnostics", "log_lines": 20})
            rp_ext = _rpc({"action": "get_external"})
            all_rpc_dump = json.dumps([rp_prof, rp_cfg, rp_diag, rp_ext])
            matching = [p for p in rp_prof.get("profiles", []) if p.get("name") == prof_name]
            rpc_ok = (
                all(x.get("ok") is True for x in (rp_prof, rp_cfg, rp_diag, rp_ext))
                and (not imp_ok or (len(matching) == 1 and matching[0].get("file_mode") == "0600" and matching[0].get("file_uid_ok") is True))
                and priv not in all_rpc_dump
                and psk not in all_rpc_dump
                and "PrivateKey" not in all_rpc_dump
                and "PresharedKey" not in all_rpc_dump
            )
            results.append((
                "Manager read-only RPCs (zero PrivateKey/PresharedKey)",
                rpc_ok,
                f"profiles={len(rp_prof.get('profiles', []))}, logs={len(rp_diag.get('diagnostics', {}).get('recent_logs', []))}",
            ))
        else:
            results.append((
                "Manager read-only RPCs (daemon inactive)",
                False,
                "/run/vpnd/vpnd.sock missing (start vpnd with vpn-master on)",
            ))
    finally:
        # 5. Cleanup via remove-profile (skip extra pkexec prompt if import was never authorized)
        if imported_created or is_root:
            r_rm = _run_admin(["remove-profile", "--name", prof_name])
            rm_ok = r_rm.returncode == 0
            if is_root:
                rm_ok = rm_ok and not Path(f"/etc/vpnd/profiles/{prof_name}.conf").exists()
            results.append(("admin remove-profile", rm_ok, r_rm.stderr.strip() or "removed"))
        else:
            results.append(("admin remove-profile", False, "skipped: import-profile did not succeed"))

    all_ok = True
    for name, passed, detail in results:
        all_ok &= passed
        print(f"[{'PASS' if passed else 'FAIL'}] {name} — {detail}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    if "--integration" in sys.argv:
        sys.exit(run_live_integration())
    unittest.main()
