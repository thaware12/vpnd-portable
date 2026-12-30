#!/usr/bin/env python3
import argparse
import importlib.machinery
import importlib.util
import json
import shutil
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "lib"))
import vpnd  # noqa: E402
import vpnd_ebpf  # noqa: E402


def _load_bin_module(name: str):
    path = str(REPO_ROOT / "bin" / name)
    loader = importlib.machinery.SourceFileLoader(f"{name.replace('-', '_')}_p5_mod", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _nft_ok(stdout: str = "", returncode: int = 0, stderr: str = ""):
    return mock.Mock(returncode=returncode, stdout=stdout, stderr=stderr)


class Phase5UnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="vpnd-p5-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_stub_daemon(self) -> vpnd.VPNDaemon:
        d = vpnd.VPNDaemon.__new__(vpnd.VPNDaemon)
        d.lock = threading.RLock()
        d.sets_initialized = True
        d.direct_cgroup_level = 2
        d.last_tamper_event = None
        d.profiles = {
            "us_ca": {
                "dns": ["10.64.0.1"],
                "endpoints_v4": [("198.51.100.10", 51820)],
                "endpoints_v6": [],
            }
        }
        d.current_profile_ns = {"us_ca": "ns-us_ca-g1"}
        d.netns_meta = {"ns-us_ca-g1": {"profile": "us_ca", "gen": 1}}
        d.config = {
            "direct_dns": ["1.1.1.1"],
            "allowed_loopback_tcp_ports": [],
            "allowed_loopback_udp_ports": [],
            "multi_instance_apps": [],
        }
        d.state = {
            "global_enabled": True,
            "global_route": "us_ca",
            "follow_global": False,
            "always_open_picker": False,
            "app_defaults": {},
        }
        d.active_units = {}
        d.service_policies = {}
        d.service_history = {}
        d.external_services_observed = set()
        d._service_history_dirty = False
        d._service_history_new = False
        d._last_history_flush = 0.0
        d._stop_r = None
        d._stop_w = None
        d._ebpf_monitor = None
        d._ebpf_active = True
        d._ebpf_error = None
        d._ebpf_last_counts = {}
        d._ebpf_ringbuf_counts = {}
        d._ebpf_last_rb_synced = {}
        d._cgroup_inode_cache = {}
        return d

    def test_lazy_vpnd_ebpf_import_in_vpnd(self):
        # vpnd must remain importable without importing vpnd_ebpf at import time
        env_script = (
            "import sys; sys.path.insert(0, %r); sys.modules['vpnd_ebpf'] = None; "
            "import vpnd; assert 'vpnd_ebpf' in sys.modules and sys.modules['vpnd_ebpf'] is None; "
            "print(vpnd.SYSTEM_CRITICAL_LABEL)"
        ) % (str(REPO_ROOT / "lib"),)
        import subprocess
        res = subprocess.run([sys.executable, "-c", env_script], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), vpnd.SYSTEM_CRITICAL_LABEL)

    def test_ebpf_bytecode_builders_and_ringbuf_decode(self):
        for fn in (
            lambda: vpnd_ebpf.build_sock_addr_v4_prog(3, 4, hook_id=vpnd_ebpf.HOOK_CONNECT4),
            lambda: vpnd_ebpf.build_sock_addr_v6_prog(3, 4, hook_id=vpnd_ebpf.HOOK_UDP6_SENDMSG),
            lambda: vpnd_ebpf.build_inet_egress_prog(3, 4),
        ):
            code = fn()
            self.assertEqual(len(code) % 8, 0)
            self.assertGreaterEqual(len(code), 32)
            # Final instruction should be BPF_JMP|BPF_EXIT (0x95)
            last_opcode = code[-8]
            self.assertEqual(last_opcode, 0x95)

        self.assertEqual(vpnd_ebpf.EVENT_STRUCT_SIZE, 72)

        # Decode IPv4 DNS stub event (127.0.0.53:53)
        raw_v4 = struct.pack(
            vpnd_ebpf.EVENT_STRUCT_FMT,
            101,
            202,
            303,
            4242,
            0,
            socket.htons(53),
            socket.AF_INET,
            socket.IPPROTO_UDP,
            vpnd_ebpf.HOOK_UDP4_SENDMSG,
            0,
            0,
            socket.inet_aton("127.0.0.53").ljust(16, b"\x00"),
            b"reflector\x00".ljust(16, b"\x00"),
        )
        self.assertEqual(len(raw_v4), 72)
        self.assertEqual(raw_v4[40:44], socket.inet_aton("127.0.0.53"))
        self.assertTrue(raw_v4[56:65] == b"reflector")
        ev4 = vpnd_ebpf.decode_ringbuf_event(raw_v4)
        self.assertEqual(ev4.cgroup_id, 101)
        self.assertEqual(ev4.ancestor_l2, 202)
        self.assertEqual(ev4.ancestor_l3, 303)
        self.assertEqual(ev4.pid, 4242)
        self.assertEqual(ev4.dport, 53)
        self.assertEqual(ev4.dst_ip, "127.0.0.53")
        self.assertEqual(ev4.proto, socket.IPPROTO_UDP)
        self.assertEqual(ev4.comm, "reflector")

        # Decode IPv6 TCP event
        raw_v6 = struct.pack(
            vpnd_ebpf.EVENT_STRUCT_FMT,
            11,
            22,
            0,
            777,
            0,
            socket.htons(443),
            socket.AF_INET6,
            socket.IPPROTO_TCP,
            vpnd_ebpf.HOOK_CONNECT6,
            0,
            0,
            socket.inet_pton(socket.AF_INET6, "2606:4700:4700::1111"),
            b"curl\x00".ljust(16, b"\x00"),
        )
        ev6 = vpnd_ebpf.decode_ringbuf_event(raw_v6)
        self.assertEqual(ev6.dst_ip, "2606:4700:4700::1111")
        self.assertEqual(ev6.dport, 443)
        self.assertEqual(ev6.comm, "curl")

        with self.assertRaises(ValueError):
            vpnd_ebpf.decode_ringbuf_event(b"short")

    def test_unit_validation_and_classification(self):
        self.assertEqual(vpnd.validate_service_unit_name("reflector"), "reflector.service")
        self.assertEqual(vpnd.validate_service_unit_name("foo@bar.service"), "foo@bar.service")
        for bad in ("", " ", "../evil.service", "a/b.service", "foo.scope", "foo\n.service"):
            with self.assertRaises(ValueError):
                vpnd.validate_service_unit_name(bad)

        self.assertEqual(
            vpnd.classify_service_unit("NetworkManager.service", resolve_systemd=False),
            "system_critical",
        )
        self.assertEqual(
            vpnd.classify_service_unit("systemd-resolved.service", resolve_systemd=False),
            "system_critical",
        )
        self.assertEqual(
            vpnd.classify_service_unit("dbus-broker.service", resolve_systemd=False),
            "system_critical",
        )
        # Alias resolution: custom service aliased to dbus.service must still be protected
        with mock.patch.object(vpnd, "_query_unit_aliases", return_value=["my-ipc.service", "dbus.service"]):
            self.assertEqual(vpnd.classify_service_unit("my-ipc.service", resolve_systemd=True), "system_critical")

        for ext_u in ("docker.service", "podman.service", "tailscaled.service", "netbird.service", "zerotier-one.service", "nebula.service", "nebula@prod.service"):
            self.assertEqual(vpnd.classify_service_unit(ext_u, resolve_systemd=False), "external_separated")
        for int_u in ("vpnd-direct-123.service", "vpnd-vpn-123.service", "vpnd-master-123.service"):
            self.assertEqual(vpnd.classify_service_unit(int_u, resolve_systemd=False), "vpnd_internal")
        self.assertEqual(vpnd.classify_service_unit("vpnd.service", resolve_systemd=False), "system_critical")
        self.assertEqual(vpnd.classify_service_unit("caddy.service", resolve_systemd=False), "controllable")

    def test_extract_cgroup_and_dropin_rendering(self):
        self.assertEqual(
            vpnd.extract_system_service_from_cgroup("/system.slice/reflector.service"),
            ("reflector.service", "system.slice/reflector.service", 2),
        )
        self.assertEqual(
            vpnd.extract_system_service_from_cgroup("system.slice/system-getty.slice/getty@tty1.service/sub"),
            ("getty@tty1.service", "system.slice/system-getty.slice/getty@tty1.service", 3),
        )
        self.assertIsNone(vpnd.extract_system_service_from_cgroup("user.slice/user-1000.slice/app.scope"))
        self.assertIsNone(vpnd.extract_system_service_from_cgroup("system.slice/vpnd-direct-123.service"))

        self.assertIsNone(vpnd.render_service_dropin("caddy.service", "block"))

        d2 = vpnd.render_service_dropin("caddy.service", "direct", cgroup_depth=2)
        self.assertIn("NFTSet=cgroup:inet:app_gate:service_direct_cgroups", d2)
        self.assertNotIn("Wants=vpnd.service", d2)

        d3 = vpnd.render_service_dropin("foo@1.service", "direct", cgroup_depth=3)
        self.assertIn("NFTSet=cgroup:inet:app_gate:service_direct_cgroups_l3", d3)

        d4 = vpnd.render_service_dropin("nested.service", "direct", cgroup_depth=4)
        self.assertIn("Slice=vpndsvc.slice", d4)
        self.assertIn("NFTSet=cgroup:inet:app_gate:service_direct_cgroups", d4)

        dg = vpnd.render_service_dropin("reflector.service", "global")
        self.assertIn("After=vpnd.service", dg)
        self.assertNotIn("Wants=vpnd.service", dg)
        self.assertIn(f"NetworkNamespacePath={vpnd.SERVICE_NETNS_BASE}/global", dg)

        dp = vpnd.render_service_dropin("reflector.service", "us_ca")
        self.assertIn(f"NetworkNamespacePath={vpnd.SERVICE_NETNS_BASE}/us_ca", dp)

    def test_validate_services_payload_rejects_protected_and_external(self):
        good = vpnd.validate_services_payload(
            {"reflector": "global", "caddy.service": "direct", "backup.service": "us_ca"},
            ["us_ca"],
            resolve_systemd=False,
        )
        self.assertEqual(
            good,
            {
                "backup.service": "us_ca",
                "caddy.service": "direct",
                "reflector.service": "global",
            },
        )
        for forbidden in ("NetworkManager.service", "systemd-resolved.service", "dbus-broker.service", "vpnd.service"):
            with self.assertRaises(ValueError):
                vpnd.validate_services_payload({forbidden: "direct"}, ["us_ca"], resolve_systemd=False)
        # Option A: external infrastructure units allow ONLY direct/block and reject global or VPN profiles
        ext_good = vpnd.validate_services_payload(
            {"docker.service": "direct", "tailscaled.service": "block"},
            ["us_ca"],
            resolve_systemd=False,
        )
        self.assertEqual(ext_good, {"docker.service": "direct", "tailscaled.service": "block"})
        for ext_u in ("docker.service", "podman.service", "tailscaled.service", "netbird.service", "zerotier-one.service", "nebula.service", "nebula@prod.service"):
            for bad_pol in ("global", "us_ca"):
                with self.assertRaises(ValueError):
                    vpnd.validate_services_payload({ext_u: bad_pol}, ["us_ca"], resolve_systemd=False)
        with self.assertRaises(ValueError):
            vpnd.validate_services_payload({"reflector.service": "nonexistent_prof"}, ["us_ca"], resolve_systemd=False)

    def test_discovery_history_persistence_and_needs_restart_on_global_switch(self):
        d = self._make_stub_daemon()
        hist_file = self.tmp / "service-history.json"
        svc_file = self.tmp / "services.json"
        svc_file.write_text(json.dumps({"reflector.service": "global"}), encoding="utf-8")
        d.service_policies = {"reflector.service": "global"}

        with (
            mock.patch.object(vpnd, "SERVICE_HISTORY_FILE", hist_file),
            mock.patch.object(vpnd, "SERVICES_FILE", svc_file),
        ):
            # Record attempts across controllable, system_critical, and external_separated
            c1 = d.record_service_attempt(
                "reflector.service",
                cgroup="system.slice/reflector.service",
                cgroup_depth=2,
                verdict="allowed",
                dst_ip="1.1.1.1",
                dport=443,
                proto=socket.IPPROTO_TCP,
                ts=1000,
                resolve_systemd=False,
            )
            self.assertEqual(c1, "controllable")
            c2 = d.record_service_attempt(
                "NetworkManager.service",
                cgroup="system.slice/NetworkManager.service",
                verdict="allowed",
                dst_ip="1.1.1.1",
                dport=80,
                proto=socket.IPPROTO_TCP,
                ts=1001,
                resolve_systemd=False,
            )
            self.assertEqual(c2, "system_critical")
            c3 = d.record_service_attempt(
                "docker.service",
                verdict="allowed",
                dst_ip="1.1.1.1",
                dport=443,
                proto=socket.IPPROTO_TCP,
                ts=1002,
                resolve_systemd=False,
            )
            self.assertEqual(c3, "external_separated")

            d._save_service_history(force=True)
            self.assertTrue(hist_file.exists())

            # Reload into a second daemon instance
            d2 = self._make_stub_daemon()
            d2.service_history = d2._load_service_history()
            self.assertIn("reflector.service", d2.service_history)
            self.assertIn("NetworkManager.service", d2.service_history)
            self.assertNotIn("docker.service", d2.service_history)

            # Inspect Needs Restart transitions as Global changes us_ca -> direct -> offline
            # Suppose reflector.service is currently active in ns-us_ca-g1 with vpnd drop-in + dns bind
            runtime_us_ca = {
                "id": "reflector.service",
                "load_state": "loaded",
                "active_state": "active",
                "sub_state": "running",
                "main_pid": 555,
                "cgroup": "system.slice/reflector.service",
                "cgroup_depth": 2,
                "is_host_netns": False,
                "live_netns": "ns-us_ca-g1",
                "has_dns_bind": True,
                "dropin_present": True,
            }
            runtime_inactive = {
                "id": "NetworkManager.service",
                "load_state": "loaded",
                "active_state": "inactive",
                "sub_state": "dead",
                "main_pid": 0,
                "cgroup": "",
                "cgroup_depth": 0,
                "is_host_netns": True,
                "live_netns": None,
                "has_dns_bind": False,
                "dropin_present": False,
            }
            with (
                mock.patch.object(
                    d,
                    "_inspect_unit_runtime",
                    side_effect=lambda u: runtime_us_ca if u == "reflector.service" else runtime_inactive,
                ),
                mock.patch.object(d, "_discover_installed_ecosystem_units", return_value=[]),
                mock.patch.object(d, "_discover_active_external_units", return_value=set()),
                mock.patch.object(d, "_get_nft_set_elems", return_value=set()),
            ):
                # 1) Global = us_ca -> matches live_netns ns-us_ca-g1 -> needs_restart False
                d.state["global_enabled"] = True
                d.state["global_route"] = "us_ca"
                snap1 = d.get_services_snapshot()
                self.assertEqual(snap1["system_critical_label"], vpnd.SYSTEM_CRITICAL_LABEL)
                self.assertEqual(snap1["external_observed_count"], 1)
                self.assertEqual(len(snap1["services"]), 1)
                self.assertFalse(snap1["services"][0]["needs_restart"])
                self.assertEqual(snap1["services"][0]["effective_target"], "us_ca")

                # 2) Switch Global -> direct: reflector stays in ns-us_ca-g1 -> Needs Restart True!
                d.state["global_route"] = "direct"
                snap2 = d.get_services_snapshot()
                self.assertEqual(snap2["services"][0]["effective_target"], "direct")
                self.assertTrue(snap2["services"][0]["needs_restart"])

                # 3) Switch Global -> offline: reflector stays in ns-us_ca-g1 -> Needs Restart True!
                d.state["global_enabled"] = True
                d.state["global_route"] = "offline"
                snap3 = d.get_services_snapshot()
                self.assertEqual(snap3["services"][0]["effective_target"], "offline")
                self.assertTrue(snap3["services"][0]["needs_restart"])

                # Check System Critical section never carries mutable policy controls
                crit_units = {c["unit"]: c for c in snap3["system_critical"]}
                self.assertIn("NetworkManager.service", crit_units)
                self.assertEqual(crit_units["NetworkManager.service"]["label"], vpnd.SYSTEM_CRITICAL_LABEL)

    def test_verify_firewall_integrity_and_reconcile_service_cgroups(self):
        d = self._make_stub_daemon()
        d.service_policies = {"caddy.service": "direct", "reflector.service": "global"}
        d.state["global_enabled"] = True
        d.state["global_route"] = "direct"

        # caddy (host netns depth 2) is authorized; reflector is in ns-us_ca-g1 so NOT authorized in @service_direct_cgroups*
        rt_caddy = {
            "id": "caddy.service",
            "load_state": "loaded",
            "active_state": "active",
            "sub_state": "running",
            "main_pid": 111,
            "cgroup": "system.slice/caddy.service",
            "cgroup_depth": 2,
            "is_host_netns": True,
            "live_netns": None,
            "has_dns_bind": True,
            "dropin_present": True,
        }
        rt_refl = {
            "id": "reflector.service",
            "load_state": "loaded",
            "active_state": "active",
            "sub_state": "running",
            "main_pid": 222,
            "cgroup": "system.slice/reflector.service",
            "cgroup_depth": 2,
            "is_host_netns": False,
            "live_netns": "ns-us_ca-g1",
            "has_dns_bind": True,
            "dropin_present": True,
        }
        with (
            mock.patch.object(
                d,
                "_inspect_unit_runtime",
                side_effect=lambda u: rt_caddy if u == "caddy.service" else rt_refl,
            ),
            mock.patch.object(d, "_discover_active_external_units", return_value=set()),
        ):
            l2_p, _l2_i, l3_p, _l3_i = d._get_authorized_service_direct_cgroups()
            self.assertEqual(l2_p, {"system.slice/caddy.service"})
            self.assertEqual(l3_p, set())

            # Test _reconcile_service_cgroups purges stale element and adds authorized one
            nft_state = {
                "service_direct_cgroups": ["system.slice/stale.service"],
                "service_direct_cgroups_l3": [],
            }

            def fake_run(cmd, check=True, input_text=None, timeout=None):
                if cmd[0] == "nft" and "list" in cmd and "set" in cmd:
                    sname = cmd[-1]
                    return _nft_ok(json.dumps({
                        "nftables": [{"set": {"name": sname, "type": "cgroupsv2", "elem": list(nft_state[sname])}}]
                    }))
                if cmd[:4] == ["nft", "delete", "element", "inet"]:
                    sname = cmd[5]
                    raw_el = cmd[6].strip("{} \"")
                    nft_state[sname] = [x for x in nft_state[sname] if x != raw_el]
                    return _nft_ok()
                if cmd[:4] == ["nft", "add", "element", "inet"]:
                    sname = cmd[5]
                    raw_el = cmd[6].strip("{} \"")
                    if raw_el not in nft_state[sname]:
                        nft_state[sname].append(raw_el)
                    return _nft_ok()
                return _nft_ok()

            with mock.patch.object(vpnd, "run_cmd", side_effect=fake_run):
                changes = d._reconcile_service_cgroups()
                self.assertEqual(nft_state["service_direct_cgroups"], ["system.slice/caddy.service"])
                self.assertTrue(any("purged stale" in c for c in changes))
                self.assertTrue(any("added @service_direct_cgroups" in c for c in changes))

            # Now verify verify_firewall_integrity accepts clean table and rejects stale entry in @service_direct_cgroups_l3
            base_table = {
                "nftables": [
                    {"chain": {"name": "input", "hook": "input", "policy": "drop"}},
                    {"chain": {"name": "forward", "hook": "forward", "policy": "drop"}},
                    {"chain": {"name": "output", "hook": "output", "policy": "drop"}},
                    {"set": {"name": "direct_cgroups", "type": "cgroupsv2", "elem": []}},
                    {"set": {"name": "service_direct_cgroups", "type": "cgroupsv2", "elem": ["system.slice/caddy.service"]}},
                    {"set": {"name": "service_direct_cgroups_l3", "type": "cgroupsv2", "elem": []}},
                    {"set": {"name": "wg_endpoints_v4", "type": "ipv4_addr . inet_service", "elem": [{"concat": ["198.51.100.10", 51820]}]}},
                    {"set": {"name": "wg_endpoints_v6", "type": "ipv6_addr . inet_service", "elem": []}},
                    {"set": {"name": "lo_tcp_ports", "type": "inet_service", "elem": []}},
                    {"set": {"name": "lo_udp_ports", "type": "inet_service", "elem": []}},
                    {"set": {"name": "lan_inbound_tcp_ports", "type": "inet_service", "elem": []}},
                    {"set": {"name": "lan_inbound_udp_ports", "type": "inet_service", "elem": []}},
                ]
            }
            fake_out_rules = [
                'oifname "lo" tcp dport @lo_tcp_ports accept',
                'oifname "lo" udp dport @lo_udp_ports accept',
                "meta mark 0xca6c ip daddr . udp dport @wg_endpoints_v4 accept",
                "meta mark 0xca6c ip6 daddr . udp dport @wg_endpoints_v6 accept",
                "socket cgroupv2 level 2 @direct_cgroups accept",
                "socket cgroupv2 level 2 @service_direct_cgroups accept",
                "socket cgroupv2 level 3 @service_direct_cgroups_l3 accept",
                "reject with icmpx admin-prohibited",
            ]
            with (
                mock.patch.object(vpnd, "run_cmd", side_effect=lambda *a, **kw: _nft_ok(json.dumps(base_table))),
                mock.patch.object(
                    d,
                    "_extract_chain_rules",
                    side_effect=lambda cname: (
                        ['iifname "lo" accept', "ct state established,related accept"]
                        if cname == "input"
                        else ([] if cname == "forward" else fake_out_rules)
                    ),
                ),
                mock.patch.object(d, "_get_authorized_direct_cgroups", return_value=(set(), set())),
            ):
                lvl = d.verify_firewall_integrity(check_sets=True)
                self.assertEqual(lvl, 2)

                # Tamper: unauthorized element in @service_direct_cgroups_l3 -> must raise RuntimeError!
                base_table["nftables"][5]["set"]["elem"] = ["system.slice/system-evil.slice/evil@1.service"]
                with self.assertRaises(RuntimeError):
                    d.verify_firewall_integrity(check_sets=True)

    def test_vpn_admin_service_policy_write_rollback_and_protections(self):
        import io
        import os

        admin = _load_bin_module("vpn-admin")
        etc_dir = self.tmp / "etc_vpnd"
        sysd_dir = self.tmp / "systemd_system"
        prof_dir = etc_dir / "profiles"
        prof_dir.mkdir(parents=True)
        (prof_dir / "us_ca.conf").write_text("[Interface]\n", encoding="utf-8")
        svc_file = etc_dir / "services.json"
        svc_file.write_text("{}\n", encoding="utf-8")
        auto_file = etc_dir / "autostart.json"
        run_dir = self.tmp / "run_vpnd"
        run_dir.mkdir(parents=True)
        lock_file = run_dir / "admin.lock"
        sock_path = run_dir / "vpnd.sock"
        orig_svc_file = vpnd.SERVICES_FILE
        orig_prof_dir = vpnd.PROFILES_DIR
        orig_auto_file = vpnd.AUTOSTART_FILE
        orig_sysd_dir = vpnd.SYSTEMD_SYSTEM_DIR
        orig_run_dir = vpnd.RUN_DIR
        orig_sock_path = vpnd.SOCK_PATH
        orig_lock_file = vpnd.ADMIN_LOCK_FILE

        try:
            vpnd.SERVICES_FILE = svc_file
            vpnd.PROFILES_DIR = prof_dir
            vpnd.AUTOSTART_FILE = auto_file
            vpnd.SYSTEMD_SYSTEM_DIR = sysd_dir
            vpnd.RUN_DIR = run_dir
            vpnd.SOCK_PATH = sock_path
            vpnd.ADMIN_LOCK_FILE = lock_file
            with (
                mock.patch.object(admin, "_require_root", return_value=None),
                mock.patch.object(os, "chown", return_value=None),
                mock.patch.object(os, "fchown", return_value=None),
                mock.patch.object(admin, "_detect_service_cgroup_depth", return_value=2),
                mock.patch.object(admin, "_assert_unit_installed_if_needed", return_value=None),
                mock.patch.object(admin, "_systemd_daemon_reload", return_value=None),
                mock.patch.object(admin, "_unit_is_active", return_value=False),
                mock.patch.object(admin, "_try_reload_daemon", return_value=(True, True, {"ok": True}, None)),
                mock.patch.object(vpnd, "_query_unit_aliases", side_effect=lambda u: [u]),
            ):
                # 1) Protected System Critical units must be rejected for any policy; external units allow direct/block only (Option A)
                for bad_unit in ("NetworkManager.service", "vpnd.service"):
                    with self.assertRaises(ValueError):
                        admin.cmd_set_service_policy(
                            argparse.Namespace(unit=bad_unit, policy="direct", restart=False, no_reload=False)
                        )
                for ext_u in ("docker.service", "tailscaled.service"):
                    for bad_pol in ("global", "us_ca"):
                        with self.assertRaises(ValueError):
                            admin.cmd_set_service_policy(
                                argparse.Namespace(unit=ext_u, policy=bad_pol, restart=False, no_reload=False)
                            )
                self.assertEqual(
                    admin.cmd_set_service_policy(
                        argparse.Namespace(unit="docker.service", policy="direct", restart=False, no_reload=False)
                    ),
                    0,
                )
                self.assertEqual(
                    admin.cmd_set_service_policy(
                        argparse.Namespace(unit="docker.service", policy="block", restart=False, no_reload=False)
                    ),
                    0,
                )
                self.assertEqual(json.loads(svc_file.read_text(encoding="utf-8")), {"docker.service": "block"})
                svc_file.write_text("{}\n", encoding="utf-8")

                # 2) Valid write creates services.json entry & 90-vpnd-route.conf drop-in
                rc = admin.cmd_set_service_policy(
                    argparse.Namespace(unit="caddy.service", policy="direct", restart=False, no_reload=False)
                )
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(svc_file.read_text(encoding="utf-8")), {"caddy.service": "direct"})
                dropin = sysd_dir / "caddy.service.d" / vpnd.SERVICE_DROPIN_NAME
                self.assertTrue(dropin.is_file())
                self.assertIn("service_direct_cgroups", dropin.read_text(encoding="utf-8"))

                # 3) Deleting a profile still referenced by services.json succeeds with explicit warning (fail closed to ns-offline)
                admin.cmd_set_service_policy(
                    argparse.Namespace(unit="reflector.service", policy="us_ca", restart=False, no_reload=False)
                )
                buf = io.StringIO()
                with mock.patch.object(sys, "stdout", buf):
                    rc_prof = admin.cmd_remove_profile(argparse.Namespace(name="us_ca", no_reload=False))
                self.assertEqual(rc_prof, 0)
                rm_payload = json.loads(buf.getvalue())
                self.assertTrue(any("reflector.service" in w and "us_ca" in w for w in rm_payload["warnings"]))

                # 4) Failed daemon reload rolls back both services.json and the drop-in
                with mock.patch.object(
                    admin,
                    "_try_reload_daemon",
                    return_value=(True, False, None, "simulated reload failure"),
                ):
                    with self.assertRaises(RuntimeError):
                        admin.cmd_set_service_policy(
                            argparse.Namespace(unit="caddy.service", policy="global", restart=False, no_reload=False)
                        )
                self.assertEqual(json.loads(svc_file.read_text(encoding="utf-8"))["caddy.service"], "direct")
                self.assertIn("service_direct_cgroups", dropin.read_text(encoding="utf-8"))

                # 5) Removing service policy deletes drop-in and JSON entry
                rc_rm = admin.cmd_remove_service_policy(
                    argparse.Namespace(unit="caddy.service", restart=False, no_reload=False)
                )
                self.assertEqual(rc_rm, 0)
                self.assertNotIn("caddy.service", json.loads(svc_file.read_text(encoding="utf-8")))
                self.assertFalse(dropin.exists())
        finally:
            vpnd.SERVICES_FILE = orig_svc_file
            vpnd.PROFILES_DIR = orig_prof_dir
            vpnd.AUTOSTART_FILE = orig_auto_file
            vpnd.SYSTEMD_SYSTEM_DIR = orig_sysd_dir
            vpnd.RUN_DIR = orig_run_dir
            vpnd.SOCK_PATH = orig_sock_path
            vpnd.ADMIN_LOCK_FILE = orig_lock_file

    def test_vpn_admin_option_a_checked_before_host_load_state(self):
        import os
        import subprocess

        admin = _load_bin_module("vpn-admin")
        etc_dir = self.tmp / "etc_vpnd_opt_a"
        sysd_dir = self.tmp / "systemd_opt_a"
        prof_dir = etc_dir / "profiles"
        prof_dir.mkdir(parents=True)
        (prof_dir / "us_ca.conf").write_text("[Interface]\n", encoding="utf-8")
        svc_file = etc_dir / "services.json"
        svc_file.write_text("{}\n", encoding="utf-8")
        run_dir = self.tmp / "run_opt_a"
        run_dir.mkdir(parents=True)
        lock_file = run_dir / "admin.lock"

        def fake_subproc(cmd, **kwargs):
            if cmd[:3] == ["systemctl", "show", "-p"] and "LoadState" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "not-found\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch.object(vpnd, "SERVICES_FILE", svc_file),
            mock.patch.object(vpnd, "PROFILES_DIR", prof_dir),
            mock.patch.object(vpnd, "SYSTEMD_SYSTEM_DIR", sysd_dir),
            mock.patch.object(vpnd, "RUN_DIR", run_dir),
            mock.patch.object(vpnd, "ADMIN_LOCK_FILE", lock_file),
            mock.patch.object(admin, "_require_root", return_value=None),
            mock.patch.object(os, "chown", return_value=None),
            mock.patch.object(os, "fchown", return_value=None),
            mock.patch.object(admin.subprocess, "run", side_effect=fake_subproc),
            mock.patch.object(vpnd, "_query_unit_aliases", side_effect=lambda u: [u]),
        ):
            # Uninstalled external unit must still fail with Option A error for global/<profile>
            for bad_pol in ("global", "us_ca"):
                with self.assertRaisesRegex(ValueError, "only supports 'direct' or 'block'"):
                    admin.cmd_set_service_policy(
                        argparse.Namespace(unit="docker.service", policy=bad_pol, restart=False, no_reload=True)
                    )
            # Direct on an uninstalled unit must still be rejected as not found
            with self.assertRaisesRegex(ValueError, "was not found"):
                admin.cmd_set_service_policy(
                    argparse.Namespace(unit="docker.service", policy="direct", restart=False, no_reload=True)
                )
            # Block on an uninstalled unit remains allowed
            rc_blk = admin.cmd_set_service_policy(
                argparse.Namespace(unit="docker.service", policy="block", restart=False, no_reload=True)
            )
            self.assertEqual(rc_blk, 0)

    def test_save_service_history_error_preserves_dirty_flag(self):
        d = self._make_stub_daemon()
        bad_parent = self.tmp / "not_a_dir"
        bad_parent.write_text("x", encoding="utf-8")
        hist_file = bad_parent / "service-history.json"
        with mock.patch.object(vpnd, "SERVICE_HISTORY_FILE", hist_file):
            d.record_service_attempt(
                "reflector.service",
                verdict="blocked",
                dst_ip="1.1.1.1",
                dport=53,
                proto=socket.IPPROTO_UDP,
                ts=1234,
                resolve_systemd=False,
            )
            self.assertTrue(d._service_history_dirty)
            self.assertTrue(d._service_history_new)
            d._save_service_history()
            # Failed write must log and re-mark dirty rather than losing history
            self.assertTrue(d._service_history_dirty)

    def test_serve_flushes_service_history_synchronously_on_sigterm(self):
        import grp
        import os
        import subprocess
        import time

        run_dir = self.tmp / "run_vpnd"
        run_dir.mkdir(parents=True)
        hist_file = self.tmp / "var_lib_vpnd" / "service-history.json"
        sock_path = run_dir / "vpnd.sock"
        ready_flag = self.tmp / "ready"
        my_gid = os.getgid()

        child_code = f"""
import grp, os, sys, threading
from pathlib import Path
from unittest import mock
sys.path.insert(0, {str(REPO_ROOT / "lib")!r})
import vpnd

vpnd.RUN_DIR = Path({str(run_dir)!r})
vpnd.SOCK_PATH = Path({str(sock_path)!r})
vpnd.SERVICE_HISTORY_FILE = Path({str(hist_file)!r})

d = vpnd.VPNDaemon.__new__(vpnd.VPNDaemon)
d.lock = threading.RLock()
d.started_monotonic = 0.0
d.systemd_version = 262
d.config = {{}}
d.state = dict(vpnd.DEFAULT_STATE)
d.profiles = {{}}
d.profile_errors = []
d.netns_meta = {{}}
d.current_profile_ns = {{}}
d.active_units = {{}}
d.service_policies = {{}}
d.service_history = {{}}
d._service_history_dirty = False
d._service_history_new = False
d._last_history_flush = 0.0
d._stop_r = None
d._stop_w = None
d._ebpf_last_counts = {{}}
d._ebpf_ringbuf_counts = {{}}
d._ebpf_last_rb_synced = {{}}
d._cgroup_inode_cache = {{}}
d._unit_alias_cache = {{}}
d._ebpf_monitor = None
d._ebpf_active = False
d._ebpf_error = None
d.external_services_observed = set()
d.dbus_proxies = {{}}
d.sets_initialized = True
d.last_tamper_event = None
d.running = True

d.record_service_attempt(
    "selftest-sigterm.service",
    cgroup="system.slice/selftest-sigterm.service",
    cgroup_depth=2,
    verdict="blocked",
    dst_ip="1.1.1.1",
    dport=53,
    proto=17,
    ts=2000,
    resolve_systemd=False,
)

def fake_sd_notify(msg):
    if msg == "READY=1":
        Path({str(ready_flag)!r}).write_text("ready", encoding="utf-8")

with (
    mock.patch.object(vpnd, "is_system_activated", return_value=True),
    mock.patch.object(vpnd, "check_systemd_version", return_value=262),
    mock.patch.object(d, "inspect_resolv_target", return_value=None),
    mock.patch.object(d, "verify_firewall_integrity", return_value=2),
    mock.patch.object(d, "reload_profiles", return_value={{}}),
    mock.patch.object(d, "_start_service_ebpf_monitor", return_value=None),
    mock.patch.object(d, "netlink_watcher", return_value=None),
    mock.patch.object(d, "watchdog_loop", return_value=None),
    mock.patch.object(d, "service_cgroup_inotify_watcher", return_value=None),
    mock.patch.object(vpnd, "sd_notify", side_effect=fake_sd_notify),
    mock.patch.object(grp, "getgrnam", return_value=mock.Mock(gr_gid={my_gid})),
    mock.patch.object(os, "chown", return_value=None),
):
    d.serve()
"""
        proc = subprocess.Popen(
            [sys.executable, "-c", child_code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            dl = time.time() + 5.0
            while time.time() < dl and not ready_flag.exists():
                time.sleep(0.02)
            self.assertTrue(ready_flag.exists(), "Daemon child never reached READY=1")
            # Ensure history has not been flushed by watchdog before SIGTERM
            self.assertFalse(hist_file.exists())

            proc.terminate()
            out, err = proc.communicate(timeout=5.0)
            self.assertEqual(proc.returncode, 0, f"stderr={err!r} stdout={out!r}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2.0)

        self.assertTrue(hist_file.is_file(), "service-history.json not flushed on SIGTERM")
        reloaded = vpnd.VPNDaemon.__new__(vpnd.VPNDaemon)
        reloaded.lock = threading.RLock()
        reloaded.service_policies = {}
        reloaded.external_services_observed = set()
        reloaded.profiles = {}
        reloaded.current_profile_ns = {}
        reloaded.netns_meta = {}
        reloaded.state = dict(vpnd.DEFAULT_STATE)
        reloaded.config = {}
        reloaded._ebpf_monitor = None
        reloaded._ebpf_active = False
        reloaded._ebpf_error = None
        with mock.patch.object(vpnd, "SERVICE_HISTORY_FILE", hist_file):
            reloaded.service_history = reloaded._load_service_history()
        self.assertIn("selftest-sigterm.service", reloaded.service_history)
        self.assertEqual(reloaded.service_history["selftest-sigterm.service"]["blocked_attempts"], 1)

    def test_v321_recent_blocked_services_summary_and_filtering(self):
        d = self._make_stub_daemon()
        d.config["notify_blocked_services"] = True
        d._blocked_alert_seq = 0
        d._session_blocked_alerts = {}

        # Pre-existing disk history loaded at boot must NOT fire alerts on startup
        d.service_history = {
            "legacy-app.service": {
                "unit": "legacy-app.service",
                "category": "controllable",
                "first_seen": 500,
                "last_seen": 500,
                "allowed_attempts": 0,
                "blocked_attempts": 3,
            }
        }
        d.service_policies = {"configured-app.service": "block"}

        with (
            mock.patch.object(vpnd, "SERVICES_FILE", self.tmp / "missing-services.json"),
            mock.patch.object(d, "reconstruct_active_units", return_value={}),
            mock.patch.object(d, "verify_firewall_integrity", return_value=2),
            mock.patch.object(d, "_find_missing_direct_cgroups", return_value=[]),
            mock.patch.object(d, "_discover_installed_ecosystem_units", return_value=[]),
            mock.patch.object(d, "_discover_active_external_units", return_value=set()),
            mock.patch.object(d, "_inspect_unit_runtime", return_value={
                "id": "",
                "load_state": "loaded",
                "active_state": "inactive",
                "sub_state": "dead",
                "cgroup": "",
                "cgroup_depth": 2,
                "is_host_netns": True,
                "live_netns": None,
                "dropin_present": False,
                "has_dns_bind": False,
            }),
        ):
            st0 = d.handle_request(1000, {"action": "status"})
            self.assertTrue(st0["notify_blocked_services"])
            self.assertEqual(st0["recent_blocked_services"], [])
            self.assertIsNone(st0["last_blocked_event"])

            # Non-alertable units: System Critical, configured policy, external_separated, selftest units, allowed attempts
            for ignored_unit, verdict in (
                ("NetworkManager.service", "blocked"),
                ("systemd-resolved.service", "blocked"),
                ("configured-app.service", "blocked"),
                ("docker.service", "blocked"),
                ("vpn-selftest-1.service", "blocked"),
                ("vpnd-selftest-host-abc.service", "blocked"),
                ("selftest-svc-123.service", "blocked"),
                ("immich.service", "allowed"),
            ):
                d.record_service_attempt(
                    ignored_unit,
                    verdict=verdict,
                    dst_ip="1.1.1.1",
                    dport=443,
                    proto=socket.IPPROTO_TCP,
                    ts=1100,
                    resolve_systemd=False,
                )

            st1 = d.handle_request(1000, {"action": "status"})
            self.assertEqual(st1["recent_blocked_services"], [])
            self.assertIsNone(st1["last_blocked_event"])

            # Actionable blocked units record monotonically with first_seen, last_seen, count
            d.record_service_attempt(
                "immich.service",
                verdict="blocked",
                dst_ip="1.1.1.1",
                dport=443,
                proto=socket.IPPROTO_TCP,
                ts=1200,
                resolve_systemd=False,
            )
            d.record_service_attempt(
                "immich.service",
                verdict="blocked",
                dst_ip="1.1.1.1",
                dport=443,
                proto=socket.IPPROTO_TCP,
                ts=1205,
                count=2,
                resolve_systemd=False,
            )
            d.record_service_attempt(
                "caddy.service",
                verdict="blocked",
                dst_ip="9.9.9.9",
                dport=443,
                proto=socket.IPPROTO_TCP,
                ts=1210,
                resolve_systemd=False,
            )

            st2 = d.handle_request(1000, {"action": "status"})
            self.assertEqual([e["unit"] for e in st2["recent_blocked_services"]], ["caddy.service", "immich.service"])
            self.assertEqual(st2["last_blocked_event"]["unit"], "caddy.service")
            imm_ev = next(e for e in st2["recent_blocked_services"] if e["unit"] == "immich.service")
            self.assertEqual(imm_ev["first_seen"], 1200)
            self.assertEqual(imm_ev["last_seen"], 1205)
            self.assertEqual(imm_ev["count"], 3)
            self.assertGreater(st2["last_blocked_event"]["seq"], imm_ev["seq"])

            svcs = d.handle_request(1000, {"action": "get_services"})
            self.assertEqual(svcs["last_blocked_event"]["unit"], "caddy.service")
            self.assertEqual(len(svcs["recent_blocked_services"]), 2)

            # Configuring caddy.service clears it from recent_blocked_services
            d.service_policies["caddy.service"] = "direct"
            st3 = d.handle_request(1000, {"action": "status"})
            self.assertEqual([e["unit"] for e in st3["recent_blocked_services"]], ["immich.service"])
            self.assertEqual(st3["last_blocked_event"]["unit"], "immich.service")

    def test_v322_auto_allow_external_services_ebpf_and_explicit_block(self):
        d = self._make_stub_daemon()
        d.config["auto_allow_external_services"] = True
        d._blocked_alert_seq = 0
        d._session_blocked_alerts = {}

        def make_rt(unit: str, active: bool = True, depth: int = 2, dropin: bool = False):
            cg = (
                f"system.slice/system-nebula.slice/{unit}"
                if depth == 3
                else f"system.slice/{unit}"
            )
            return {
                "id": unit,
                "load_state": "loaded",
                "active_state": "active" if active else "inactive",
                "sub_state": "running" if active else "dead",
                "main_pid": 4321 if active else 0,
                "cgroup": cg if active else "",
                "cgroup_depth": depth if active else 0,
                "is_host_netns": True,
                "live_netns": None,
                "has_dns_bind": dropin,
                "dropin_present": dropin,
            }

        rt_map = {
            "docker.service": make_rt("docker.service", active=False),
            "containerd.service": make_rt("containerd.service", active=True),
            "tailscaled.service": make_rt("tailscaled.service", active=True),
            "nebula@prod.service": make_rt("nebula@prod.service", active=True, depth=3),
            "openvpn-selftest-abc.service": make_rt("openvpn-selftest-abc.service", active=True),
        }

        nft_state = {
            "service_direct_cgroups": [],
            "service_direct_cgroups_l3": [],
        }

        def fake_run(cmd, check=True, input_text=None, timeout=None):
            if cmd[0] == "nft" and "list" in cmd and "set" in cmd:
                sname = cmd[-1]
                return _nft_ok(json.dumps({
                    "nftables": [{"set": {"name": sname, "type": "cgroupsv2", "elem": list(nft_state[sname])}}]
                }))
            if cmd[:4] == ["nft", "delete", "element", "inet"]:
                sname = cmd[5]
                raw_el = cmd[6].strip("{} \"")
                nft_state[sname] = [x for x in nft_state[sname] if x != raw_el]
                return _nft_ok()
            if cmd[:4] == ["nft", "add", "element", "inet"]:
                sname = cmd[5]
                raw_el = cmd[6].strip("{} \"")
                if raw_el not in nft_state[sname]:
                    nft_state[sname].append(raw_el)
                return _nft_ok()
            return _nft_ok()

        active_ext = {"containerd.service", "tailscaled.service", "nebula@prod.service"}
        eco_units = [
            ("docker.service", next(s for s in vpnd.ECOSYSTEM_SERVICE_SPECS if s["preset_id"] == "docker")),
            ("tailscaled.service", next(s for s in vpnd.ECOSYSTEM_SERVICE_SPECS if s["preset_id"] == "tailscale")),
        ]

        with (
            mock.patch.object(vpnd, "SERVICES_FILE", self.tmp / "missing-services.json"),
            mock.patch.object(vpnd, "run_cmd", side_effect=fake_run),
            mock.patch.object(d, "_inspect_unit_runtime", side_effect=lambda u: rt_map.get(u, make_rt(u, active=False))),
            mock.patch.object(d, "_discover_active_external_units", return_value=active_ext),
            mock.patch.object(d, "_discover_installed_ecosystem_units", return_value=eco_units),
        ):
            # 1) Auto-allow ON: active external units enrolled automatically (depth 2 & depth 3); selftest excluded
            l2_p, _l2_i, l3_p, _l3_i = d._get_authorized_service_direct_cgroups()
            self.assertEqual(l2_p, {"system.slice/containerd.service", "system.slice/tailscaled.service"})
            self.assertEqual(l3_p, {"system.slice/system-nebula.slice/nebula@prod.service"})
            self.assertTrue(d._is_configured_service_cgroup("system.slice/tailscaled.service"))
            self.assertFalse(d._is_configured_service_cgroup("init.scope"))
            self.assertFalse(d._is_configured_service_cgroup("system.slice/openvpn-selftest-abc.service"))

            d._reconcile_service_cgroups()
            self.assertIn("system.slice/tailscaled.service", nft_state["service_direct_cgroups"])
            self.assertIn("system.slice/containerd.service", nft_state["service_direct_cgroups"])
            self.assertIn("system.slice/system-nebula.slice/nebula@prod.service", nft_state["service_direct_cgroups_l3"])

            # 2) Snapshot reports Outside vpnd (Auto) even when Unit: inactive, with no bogus needs_restart
            snap_on = d.get_services_snapshot()
            self.assertTrue(snap_on["auto_allow_external_services"])
            self.assertEqual(snap_on["external_direct_only_label"], vpnd.SEPARATED_DIRECT_ONLY_LABEL)
            by_u = {s["unit"]: s for s in snap_on["services"]}
            self.assertEqual(by_u["docker.service"]["policy"], "direct")
            self.assertEqual(by_u["docker.service"]["active_route"], "direct")
            self.assertTrue(by_u["docker.service"]["auto_allowed"])
            self.assertFalse(by_u["docker.service"]["has_explicit_policy"])
            self.assertEqual(by_u["tailscaled.service"]["policy"], "direct")
            self.assertTrue(by_u["tailscaled.service"]["auto_allowed"])
            self.assertFalse(by_u["tailscaled.service"]["needs_restart"])
            self.assertIn("containerd.service", by_u)

            # 3) Explicit "block" override removes tailscaled from @service_direct_cgroups and blocks it
            d.service_policies["tailscaled.service"] = "block"
            svc_file = self.tmp / "services-override.json"
            svc_file.write_text(json.dumps({"tailscaled.service": "block"}), encoding="utf-8")
            with mock.patch.object(vpnd, "SERVICES_FILE", svc_file):
                d._reconcile_service_cgroups()
                self.assertNotIn("system.slice/tailscaled.service", nft_state["service_direct_cgroups"])
                self.assertIn("system.slice/containerd.service", nft_state["service_direct_cgroups"])
                self.assertFalse(d._is_external_unit_auto_allowed_locked("tailscaled.service"))
                self.assertTrue(d._is_configured_service_cgroup("system.slice/tailscaled.service"))
                snap_blk = d.get_services_snapshot()
                by_u_blk = {s["unit"]: s for s in snap_blk["services"]}
                self.assertEqual(by_u_blk["tailscaled.service"]["policy"], "block")
                self.assertFalse(by_u_blk["tailscaled.service"]["auto_allowed"])
                self.assertTrue(by_u_blk["tailscaled.service"]["has_explicit_policy"])

            # 4) Dynamic eBPF event on newly started netbird.service enrolls cgroup immediately with zero alerts
            d.service_policies.clear()
            nft_state["service_direct_cgroups"].clear()
            rt_map["netbird.service"] = make_rt("netbird.service", active=True)
            ev_nb = mock.Mock(
                cgroup_id=999,
                ancestor_l2=999,
                ancestor_l3=0,
                proto=socket.IPPROTO_UDP,
                dport=443,
                dst_ip="203.0.113.5",
                comm="netbird",
                hook=1,
            )
            with (
                mock.patch.object(d, "_resolve_cgroup_rel_for_event", return_value="system.slice/netbird.service"),
                mock.patch.object(vpnd, "_query_unit_aliases", side_effect=lambda u: [u]),
            ):
                d._on_ebpf_event(ev_nb)
            self.assertIn("system.slice/netbird.service", nft_state["service_direct_cgroups"])
            self.assertIn("netbird.service", d.external_services_observed)
            recent_blk, last_blk = d._build_recent_blocked_summary()
            self.assertEqual(recent_blk, [])
            self.assertIsNone(last_blk)

            # 5) Toggle auto_allow_external_services OFF revokes unconfigured external cgroups
            d.config["auto_allow_external_services"] = False
            d._reconcile_service_cgroups()
            self.assertEqual(nft_state["service_direct_cgroups"], [])
            self.assertEqual(nft_state["service_direct_cgroups_l3"], [])
            snap_off = d.get_services_snapshot()
            self.assertFalse(snap_off["auto_allow_external_services"])
            by_u_off = {s["unit"]: s for s in snap_off["services"]}
            self.assertEqual(by_u_off["docker.service"]["policy"], "block")
            self.assertFalse(by_u_off["docker.service"]["auto_allowed"])

    def test_v322_prunes_dead_selftest_svc_history_on_load_startup_and_reload(self):
        hist_file = self.tmp / "service-history.json"
        hist_file.write_text(
            json.dumps({
                "version": 1,
                "services": {
                    "selftest-svc-dead1234.service": {
                        "unit": "selftest-svc-dead1234.service",
                        "category": "controllable",
                        "blocked_attempts": 5,
                        "last_seen": 1000,
                    },
                    "selftest-svc-live5678.service": {
                        "unit": "selftest-svc-live5678.service",
                        "category": "controllable",
                        "blocked_attempts": 2,
                        "last_seen": 1001,
                    },
                    "vpnd-selftest-host-dead9.service": {
                        "unit": "vpnd-selftest-host-dead9.service",
                        "category": "controllable",
                        "blocked_attempts": 1,
                        "last_seen": 1002,
                    },
                    "caddy.service": {
                        "unit": "caddy.service",
                        "category": "controllable",
                        "allowed_attempts": 3,
                        "last_seen": 1003,
                    },
                },
            }),
            encoding="utf-8",
        )

        live_units = {"selftest-svc-live5678.service", "caddy.service"}

        def fake_unit_exists(u: str) -> bool:
            return u in live_units

        d = self._make_stub_daemon()
        with (
            mock.patch.object(vpnd, "SERVICE_HISTORY_FILE", hist_file),
            mock.patch.object(vpnd, "_systemd_unit_exists", side_effect=fake_unit_exists),
        ):
            loaded = d._load_service_history()
            self.assertEqual(set(loaded.keys()), {"selftest-svc-live5678.service", "caddy.service"})
            self.assertTrue(d._service_history_dirty)

            # Simulate unit existing during Test 24 restart, then removed before subsequent reload/prune
            d.service_history = dict(loaded)
            d._service_history_dirty = False
            live_units.discard("selftest-svc-live5678.service")
            pruned = d._prune_dead_selftest_services()
            self.assertEqual(pruned, ["selftest-svc-live5678.service"])
            self.assertEqual(set(d.service_history.keys()), {"caddy.service"})
            d._save_service_history()

        saved_after = json.loads(hist_file.read_text(encoding="utf-8"))
        self.assertEqual(set(saved_after["services"].keys()), {"caddy.service"})

    def test_escaped_systemd_units_do_not_break_discovery_cgroups_or_firewall_restore(self):
        d = self._make_stub_daemon()
        d.config["auto_allow_external_services"] = True
        d.config["auto_allow_container_lan_ports"] = False
        d.dns_probe_cache = (("1.1.1.1",), 9999999999.0)
        d.resolv_mode = "file"
        d.resolv_target = "/etc/resolv.conf"
        d._pinned_dns_gens = {}
        d._session_blocked_alerts = {}
        d._blocked_alert_seq = 0

        escaped_fsck = r"systemd-fsck@dev-disk-by\x2duuid-5D1D\x2d3551.service"
        backlight_unit = "systemd-backlight@backlight:acpi_video0.service"
        list_units_stdout = "\n".join([
            f"  {escaped_fsck} loaded active exited File System Check on /dev/disk/by-uuid/5D1D-3551",
            f"  {backlight_unit} loaded active exited Load/Save Screen Backlight Brightness",
            "  tailscaled.service loaded active running Tailscale node agent",
            "  docker.service loaded active running Docker Application Container Engine",
            "  NetworkManager.service loaded active running Network Manager",
        ]) + "\n"

        def fake_probe(cmd, timeout=2.0):
            if cmd[:2] == ["systemctl", "list-units"]:
                return _nft_ok(list_units_stdout)
            if cmd[:2] == ["systemctl", "list-unit-files"]:
                return _nft_ok(
                    "docker.service enabled\ntailscaled.service enabled\n"
                    f"{escaped_fsck} static\n"
                )
            if cmd[:2] == ["systemctl", "show"]:
                unit = cmd[-1]
                if unit in ("tailscaled.service", "docker.service"):
                    return _nft_ok(
                        f"Id={unit}\nLoadState=loaded\nActiveState=active\n"
                        f"SubState=running\nMainPID=0\nControlGroup=/system.slice/{unit}\n"
                        "BindReadOnlyPaths=\nNetworkNamespacePath=\n"
                    )
                return _nft_ok(
                    f"Id={unit}\nLoadState=loaded\nActiveState=inactive\n"
                    "SubState=dead\nMainPID=0\nControlGroup=\n"
                    "BindReadOnlyPaths=\nNetworkNamespacePath=\n"
                )
            return _nft_ok()

        nft_state = {
            "direct_cgroups": [],
            "service_direct_cgroups": [],
            "service_direct_cgroups_l3": [],
        }

        def fake_run(cmd, check=True, input_text=None, timeout=None):
            if cmd[:4] == ["nft", "-n", "-j", "list"] and "table" in cmd:
                table_payload = {
                    "nftables": [
                        {"chain": {"name": "input", "hook": "input", "policy": "drop"}},
                        {"chain": {"name": "forward", "hook": "forward", "policy": "drop"}},
                        {"chain": {"name": "output", "hook": "output", "policy": "drop"}},
                        {"set": {"name": "direct_cgroups", "type": "cgroupsv2", "elem": list(nft_state["direct_cgroups"])}},
                        {"set": {"name": "service_direct_cgroups", "type": "cgroupsv2", "elem": list(nft_state["service_direct_cgroups"])}},
                        {"set": {"name": "service_direct_cgroups_l3", "type": "cgroupsv2", "elem": list(nft_state["service_direct_cgroups_l3"])}},
                        {"set": {"name": "wg_endpoints_v4", "type": "ipv4_addr . inet_service", "elem": [{"concat": ["198.51.100.10", 51820]}]}},
                        {"set": {"name": "wg_endpoints_v6", "type": "ipv6_addr . inet_service", "elem": []}},
                        {"set": {"name": "lo_tcp_ports", "type": "inet_service", "elem": []}},
                        {"set": {"name": "lo_udp_ports", "type": "inet_service", "elem": []}},
                        {"set": {"name": "lan_inbound_tcp_ports", "type": "inet_service", "elem": []}},
                        {"set": {"name": "lan_inbound_udp_ports", "type": "inet_service", "elem": []}},
                    ]
                }
                return _nft_ok(json.dumps(table_payload))
            if cmd[:3] == ["nft", "-j", "list"] and "set" in cmd:
                sname = cmd[-1]
                return _nft_ok(json.dumps({
                    "nftables": [{"set": {"name": sname, "type": "cgroupsv2", "elem": list(nft_state[sname])}}]
                }))
            if cmd[:4] == ["nft", "-n", "-j", "list"] and "set" in cmd:
                sname = cmd[-1]
                return _nft_ok(json.dumps({
                    "nftables": [{"set": {"name": sname, "type": "cgroupsv2", "elem": list(nft_state[sname])}}]
                }))
            if cmd[:4] == ["nft", "delete", "element", "inet"]:
                sname = cmd[5]
                raw_el = cmd[6].strip("{} \"")
                nft_state[sname] = [x for x in nft_state[sname] if x != raw_el]
                return _nft_ok()
            if cmd[:4] == ["nft", "add", "element", "inet"]:
                sname = cmd[5]
                raw_el = cmd[6].strip("{} \"")
                if raw_el not in nft_state[sname]:
                    nft_state[sname].append(raw_el)
                return _nft_ok()
            if cmd[:2] == ["nft", "-f"]:
                return _nft_ok()
            if cmd[:2] == ["ip", "netns"]:
                return _nft_ok("ns-us_ca-g1\nns-offline\n")
            if cmd[:2] == ["systemctl", "list-units"]:
                return _nft_ok("")
            return _nft_ok()

        fake_out_rules = [
            'oifname "lo" tcp dport @lo_tcp_ports accept',
            'oifname "lo" udp dport @lo_udp_ports accept',
            "meta mark 0xca6c ip daddr . udp dport @wg_endpoints_v4 accept",
            "meta mark 0xca6c ip6 daddr . udp dport @wg_endpoints_v6 accept",
            "socket cgroupv2 level 2 @direct_cgroups accept",
            "socket cgroupv2 level 2 @service_direct_cgroups accept",
            "socket cgroupv2 level 3 @service_direct_cgroups_l3 accept",
            "reject with icmpx admin-prohibited",
        ]

        with (
            mock.patch.object(vpnd, "_run_probe", side_effect=fake_probe),
            mock.patch.object(vpnd, "run_cmd", side_effect=fake_run),
            mock.patch.object(vpnd, "SERVICES_FILE", self.tmp / "missing-services.json"),
            mock.patch.object(vpnd, "SERVICE_DNS_BASE", self.tmp / "service-dns"),
            mock.patch.object(vpnd, "SERVICE_NETNS_BASE", self.tmp / "service-netns"),
            mock.patch.object(vpnd, "DNS_BASE", self.tmp / "dns"),
            mock.patch.object(vpnd, "MIRROR_BASE", self.tmp / "dir-mirror"),
            mock.patch.object(vpnd, "NETNS_ETC", self.tmp / "netns-etc"),
            mock.patch.object(
                d,
                "_extract_chain_rules",
                side_effect=lambda cname: (
                    ['iifname "lo" accept', "ct state established,related accept"]
                    if cname == "input"
                    else ([] if cname == "forward" else fake_out_rules)
                ),
            ),
        ):
            # 1) Active external discovery ignores escaped unit and keeps tailscaled & docker
            ext = d._discover_active_external_units()
            self.assertEqual(ext, {"tailscaled.service", "docker.service"})

            # 2) Authorized service direct cgroups enrolls tailscaled & docker cleanly
            l2_p, _l2_i, l3_p, _l3_i = d._get_authorized_service_direct_cgroups()
            self.assertEqual(l2_p, {"system.slice/docker.service", "system.slice/tailscaled.service"})
            self.assertEqual(l3_p, set())
            self.assertFalse(d._is_configured_service_cgroup(f"system.slice/{escaped_fsck}"))

            # 3) Full restore_trusted_firewall succeeds cleanly and reconciles docker & tailscaled
            ev = d.restore_trusted_firewall("regression-escaped-unit")
            self.assertTrue(ev["restored"])
            self.assertFalse(ev["lockdown"])
            self.assertEqual(
                set(nft_state["service_direct_cgroups"]),
                {"system.slice/docker.service", "system.slice/tailscaled.service"},
            )

            # 4) _on_ebpf_event and get_services_snapshot also ignore escaped units safely
            ev_escaped = mock.Mock(
                cgroup_id=777,
                ancestor_l2=777,
                ancestor_l3=0,
                proto=socket.IPPROTO_TCP,
                dport=443,
                dst_ip="1.1.1.1",
                comm="systemd-fsck",
                hook=1,
            )
            with mock.patch.object(
                d, "_resolve_cgroup_rel_for_event", return_value=f"system.slice/{escaped_fsck}"
            ):
                d._on_ebpf_event(ev_escaped)
            d.service_history[escaped_fsck] = {
                "unit": escaped_fsck,
                "first_seen": 1000,
                "last_seen": 1000,
                "blocked_attempts": 1,
            }
            snap = d.get_services_snapshot()
            snap_units = {s["unit"] for s in snap["services"]}
            self.assertIn("docker.service", snap_units)
            self.assertIn("tailscaled.service", snap_units)
            self.assertNotIn(escaped_fsck, snap_units)

    def test_watchdog_loop_keeps_sending_heartbeat_when_restore_raises(self):
        d = self._make_stub_daemon()
        d.running = True
        d._ebpf_active = False
        notifications = []

        def fake_notify(msg: str) -> None:
            notifications.append(msg)

        def stop_after_tick(_secs: float) -> None:
            d.running = False

        with (
            mock.patch.object(d, "verify_firewall_integrity", side_effect=RuntimeError("simulated fw failure")),
            mock.patch.object(d, "restore_trusted_firewall", side_effect=RuntimeError("simulated restore failure")),
            mock.patch.object(vpnd, "sd_notify", side_effect=fake_notify),
            mock.patch.object(vpnd.time, "sleep", side_effect=stop_after_tick),
        ):
            d.watchdog_loop()

        self.assertEqual(notifications, ["WATCHDOG=1"])


if __name__ == "__main__":
    unittest.main()
