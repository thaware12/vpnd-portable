#!/usr/bin/env python3
import importlib.machinery
import importlib.util
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "lib"))
import vpnd  # noqa: E402
import vpnd_dbus_proxy  # noqa: E402


def _load_bin_module(name: str):
    path = str(REPO_ROOT / "bin" / name)
    loader = importlib.machinery.SourceFileLoader(f"{name.replace('-', '_')}_mod", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class Phase3IntegrationUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="vpnd-p3-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_vpn_sync_desktop_skips_vpnd_manager(self):
        sync_mod = _load_bin_module("vpn-sync-desktop")
        self.assertIn("vpnd-manager", sync_mod.SKIP_IDS)

        sys_apps = self.tmp / "sys_apps"
        user_apps = self.tmp / "user_apps"
        sys_apps.mkdir()
        user_apps.mkdir()
        (sys_apps / "vpnd-manager.desktop").write_text(
            "[Desktop Entry]\nType=Application\nName=vpnd Manager\nExec=/usr/local/bin/vpnd-manager\n",
            encoding="utf-8",
        )
        (sys_apps / "firefox.desktop").write_text(
            "[Desktop Entry]\nType=Application\nName=Firefox\nExec=firefox %u\n",
            encoding="utf-8",
        )

        with (
            mock.patch.object(sync_mod, "VPN_RUN_BIN", "/usr/local/bin/vpn-run"),
            mock.patch.object(sync_mod, "APP_SRC_DIRS", [sys_apps]),
            mock.patch.object(sync_mod, "USER_APP_DIR", user_apps),
            mock.patch.object(sync_mod, "BACKUP_ROOT", self.tmp / "bak"),
        ):
            sync_mod.sync_apps()

        self.assertFalse((user_apps / "vpnd-manager.desktop").exists())
        self.assertTrue((user_apps / "firefox.desktop").is_file())
        self.assertIn("/usr/local/bin/vpn-run", (user_apps / "firefox.desktop").read_text())

    def test_vpnd_set_app_default_validation(self):
        with (
            mock.patch.object(vpnd, "CFG_FILE", self.tmp / "config.json"),
            mock.patch.object(vpnd, "STATE_FILE", self.tmp / "state.json"),
        ):
            d = vpnd.VPNDaemon()
            d.profiles = {"wg1": {}}

            res_ok = d.handle_request(1000, {"action": "set_app_default", "app_id": "org.mozilla.firefox", "route": "wg1"})
            self.assertTrue(res_ok["ok"])
            self.assertEqual(res_ok["state"]["app_defaults"]["org.mozilla.firefox"], "wg1")

            for bad_id in ("", "bad/app", "vpnd-manager", "vpn-tray", "bad\nid", "x" * 129):
                res_bad = d.handle_request(1000, {"action": "set_app_default", "app_id": bad_id, "route": "direct"})
                self.assertFalse(res_bad["ok"], f"expected rejection for {bad_id!r}")

    def test_vpn_run_and_vpn_ctl_use_rust_picker_and_panel(self):
        run_mod = _load_bin_module("vpn-run")
        fake_picker = self.tmp / "vpnd-picker"
        fake_picker.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_picker.chmod(0o755)
        # User-owned /tmp paths and VPND_PICKER_BIN must be rejected/ignored.
        self.assertFalse(run_mod._is_trusted_system_bin(str(fake_picker)))
        with (
            mock.patch.dict("os.environ", {"VPND_PICKER_BIN": str(fake_picker)}),
            mock.patch.object(run_mod, "_is_trusted_system_bin", return_value=False),
        ):
            self.assertIsNone(run_mod.resolve_picker_command("kitty", "Kitty"))

        with (
            mock.patch.object(run_mod.os.path, "realpath", return_value="/usr/bin/vpn-run"),
            mock.patch.object(
                run_mod,
                "_is_trusted_system_bin",
                side_effect=lambda p: p == "/usr/bin/vpnd-picker",
            ),
        ):
            self.assertEqual(
                run_mod.resolve_picker_command("kitty", "Kitty"),
                ["/usr/bin/vpnd-picker", "--app-id", "kitty", "--app-name", "Kitty"],
            )

        with (
            mock.patch.object(run_mod.os.path, "realpath", return_value="/usr/local/bin/vpn-run"),
            mock.patch.object(
                run_mod,
                "_is_trusted_system_bin",
                side_effect=lambda p: p == "/usr/local/bin/vpnd-manager",
            ),
        ):
            self.assertEqual(
                run_mod.resolve_picker_command("kitty", "Kitty"),
                ["/usr/local/bin/vpnd-manager", "--pick", "--app-id", "kitty", "--app-name", "Kitty"],
            )

        sync_mod = _load_bin_module("vpn-sync-desktop")
        self.assertTrue({"vpnd-tray", "vpnd-picker", "vpnd-manager"}.issubset(sync_mod.SKIP_IDS))

        import subprocess
        for expected_mgr in ("/usr/local/bin/vpnd-manager", "/usr/bin/vpnd-manager"):
            res = subprocess.run(
                [
                    sys.executable, "-c",
                    "import os, stat, subprocess, sys; from unittest import mock; "
                    "sys.argv = ['vpn-ctl', 'panel']; "
                    f"target = {expected_mgr!r}; "
                    "d_st = mock.Mock(st_mode=stat.S_IFDIR | 0o755, st_uid=0); "
                    "f_st = mock.Mock(st_mode=stat.S_IFREG | 0o755, st_uid=0); "
                    "os.path.realpath = lambda p: p; "
                    "os.lstat = lambda p: f_st if p == target else d_st; "
                    "os.stat = lambda p: f_st if p == target else (d_st if p in ('/', '/usr', '/usr/bin', '/usr/local', '/usr/local/bin') else (_ for _ in ()).throw(FileNotFoundError(p))); "
                    "os.access = lambda p, m: p == target; "
                    "p = mock.Mock(); "
                    "subprocess.Popen = lambda *a, **kw: (print('POP:', a[0]), p)[1]; "
                    "exec(open('bin/vpn-ctl').read())",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn(f"[{expected_mgr!r}, '--panel']", res.stdout)

    def test_vpn_master_reexecs_outside_vpnd_isolation(self):
        master_mod = _load_bin_module("vpn-master")

        with (
            mock.patch.object(master_mod.Path, "read_text", return_value="0::/vpndvpn.slice/vpnd-vpn-m0-kitty-1.service\n"),
            mock.patch.object(master_mod, "_matching_vpnd_netns", return_value=None),
            mock.patch.object(master_mod, "_systemd_system_reachable", return_value=True),
        ):
            self.assertEqual(master_mod._detect_vpnd_runtime_isolation(), "vpndvpn.slice")

        with (
            mock.patch.object(master_mod.Path, "read_text", return_value="0::/vpnddirect.slice/vpnd-direct-kitty-1.service\n"),
            mock.patch.object(master_mod, "_matching_vpnd_netns", return_value=None),
            mock.patch.object(master_mod, "_systemd_system_reachable", return_value=True),
        ):
            self.assertEqual(master_mod._detect_vpnd_runtime_isolation(), "vpnddirect.slice")

        # Escaped cgroup (user.slice) inside a vpnd-managed /run/netns/ns-* namespace
        netns_dir = self.tmp / "netns"
        netns_dir.mkdir()
        vpnd_ns_file = netns_dir / "ns-warp1-g1"
        vpnd_ns_file.write_text("", encoding="utf-8")
        other_ns_file = netns_dir / "vpnd-uninst-1234"
        other_ns_file.write_text("", encoding="utf-8")
        host_ns_file = self.tmp / "host-ns"
        host_ns_file.write_text("", encoding="utf-8")
        unrelated_ns_file = self.tmp / "unrelated-ns"
        unrelated_ns_file.write_text("", encoding="utf-8")

        real_stat = os.stat
        vpnd_stat = real_stat(vpnd_ns_file)
        host_stat = real_stat(host_ns_file)
        unrelated_stat = real_stat(unrelated_ns_file)

        def fake_stat_vpnd(p, *args, **kwargs):
            sp = str(p)
            if sp == "/proc/self/ns/net":
                return vpnd_stat
            if sp == "/proc/1/ns/net":
                return host_stat
            if sp == "/run/netns/ns-warp1-g1":
                return vpnd_stat
            return real_stat(p, *args, **kwargs)

        def fake_stat_unrelated(p, *args, **kwargs):
            sp = str(p)
            if sp == "/proc/self/ns/net":
                return unrelated_stat
            if sp == "/proc/1/ns/net":
                return host_stat
            if sp == "/run/netns/ns-warp1-g1":
                return vpnd_stat
            return real_stat(p, *args, **kwargs)

        orig_path_cls = master_mod.Path

        def fake_path_factory(arg):
            if str(arg) == "/run/netns":
                return netns_dir
            return orig_path_cls(arg)

        with (
            mock.patch.object(master_mod, "Path", side_effect=fake_path_factory),
            mock.patch.object(master_mod.os, "stat", side_effect=fake_stat_vpnd),
            mock.patch.object(orig_path_cls, "read_text", return_value="0::/user.slice/user-1000.slice/kitty-1.scope\n"),
            mock.patch.object(master_mod, "_systemd_system_reachable", return_value=True),
        ):
            iso = master_mod._detect_vpnd_runtime_isolation()
            self.assertEqual(iso, "vpnd-netns(ns-warp1-g1)")

        # Unrelated unshare -n netns outside vpnd*.slice MUST NOT trigger re-exec
        with (
            mock.patch.object(master_mod, "Path", side_effect=fake_path_factory),
            mock.patch.object(master_mod.os, "stat", side_effect=fake_stat_unrelated),
            mock.patch.object(orig_path_cls, "read_text", return_value="0::/user.slice/user-1000.slice/session-1.scope\n"),
            mock.patch.object(master_mod, "_systemd_system_reachable", return_value=True),
        ):
            self.assertIsNone(master_mod._detect_vpnd_runtime_isolation())

        with (
            mock.patch.object(master_mod.os, "geteuid", return_value=0),
            mock.patch.object(master_mod.sys, "argv", ["/usr/local/bin/vpn-master", "off"]),
            mock.patch.dict("os.environ", {}, clear=True),
            mock.patch.object(master_mod, "Path", side_effect=fake_path_factory),
            mock.patch.object(master_mod.os, "stat", side_effect=fake_stat_unrelated),
            mock.patch.object(orig_path_cls, "read_text", return_value="0::/system.slice/selftest.service\n"),
            mock.patch.object(master_mod, "_systemd_system_reachable", return_value=True),
            mock.patch.object(master_mod.subprocess, "run") as m_no_run,
            mock.patch.object(master_mod, "turn_off", return_value=0) as m_turn_off,
            self.assertRaises(SystemExit) as cm_unrel,
        ):
            master_mod.main()
        self.assertEqual(cm_unrel.exception.code, 0)
        m_no_run.assert_not_called()
        m_turn_off.assert_called_once_with(wait_lock=False)

        # Unreachable systemd private/dbus socket MUST suppress re-exec even in vpnd*.slice
        with (
            mock.patch.object(master_mod.Path, "read_text", return_value="0::/vpnddirect.slice/vpnd-direct-kitty-1.service\n"),
            mock.patch.object(master_mod, "_matching_vpnd_netns", return_value=None),
            mock.patch.object(master_mod, "_systemd_system_reachable", return_value=False),
        ):
            self.assertIsNone(master_mod._detect_vpnd_runtime_isolation())

        with (
            mock.patch.object(master_mod.os, "geteuid", return_value=0),
            mock.patch.object(master_mod.sys, "argv", ["/usr/local/bin/vpn-master", "off", "--wait"]),
            mock.patch.dict("os.environ", {"SUDO_USER": "alice"}, clear=True),
            mock.patch.object(master_mod, "_detect_vpnd_runtime_isolation", return_value="vpnddirect.slice"),
            mock.patch.object(master_mod.subprocess, "run", return_value=mock.Mock(returncode=0)) as m_run,
            mock.patch.object(master_mod, "_set_master_state") as m_state,
            self.assertRaises(SystemExit) as cm,
        ):
            master_mod.main()

        self.assertEqual(cm.exception.code, 0)
        m_state.assert_not_called()
        cmd = m_run.call_args.args[0]
        self.assertEqual(cmd[:6], ["systemd-run", "--system", "--wait", "--pipe", "--collect", "--quiet"])
        self.assertIn("--slice=system.slice", cmd)
        self.assertIn("--setenv=VPND_MASTER_REEXEC=1", cmd)
        self.assertEqual(cmd[-2:], ["off", "--wait"])

    def test_authorized_and_purge_direct_cgroups_handles_deactivating_and_races(self):
        d = object.__new__(vpnd.VPNDaemon)
        d.lock = mock.MagicMock()

        def fake_run(cmd, check=True, input_text=None, timeout=None):
            if cmd[:2] == ["systemctl", "list-units"]:
                self.assertIn("--state=active,activating,deactivating", cmd)
                return mock.Mock(
                    returncode=0,
                    stdout="vpnd-direct-kitty-b72a561b.service loaded deactivating stop-post vpnd\n",
                    stderr="",
                )
            if cmd[:3] == ["systemctl", "show", "-p"]:
                return mock.Mock(
                    returncode=0,
                    stdout="/vpnddirect.slice/vpnd-direct-kitty-b72a561b.service\n",
                    stderr="",
                )
            raise AssertionError(f"Unexpected cmd: {cmd}")

        with mock.patch.object(vpnd, "run_cmd", side_effect=fake_run):
            paths, _inos = d._get_authorized_direct_cgroups()
        self.assertIn("vpnddirect.slice/vpnd-direct-kitty-b72a561b.service", paths)

        nft_json = json.dumps({
            "nftables": [{
                "set": {
                    "name": "direct_cgroups",
                    "elem": [
                        {"elem": {"val": "vpnddirect.slice/vpnd-direct-kitty-old.service"}},
                        {"elem": {"val": "init.scope"}},
                    ],
                }
            }]
        })

        deleted = []

        def fake_purge_run(cmd, check=True, input_text=None, timeout=None):
            if cmd[:3] == ["nft", "-j", "list"]:
                return mock.Mock(returncode=0, stdout=nft_json, stderr="")
            if cmd[:3] == ["nft", "delete", "element"]:
                deleted.append(cmd[6])
                # Simulate systemd concurrently deleting the element first
                return mock.Mock(returncode=1, stdout="", stderr="No such file or directory")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with (
            mock.patch.object(vpnd, "run_cmd", side_effect=fake_purge_run),
            mock.patch.object(d, "_get_authorized_direct_cgroups", return_value=(set(), set())),
            mock.patch.object(d, "_get_nft_direct_elems", return_value={"init.scope"}),
        ):
            purged = d._purge_stale_direct_cgroups(managed_service_only=True)

        self.assertEqual(len(deleted), 1)
        self.assertIn("vpnd-direct-kitty-old.service", deleted[0])
        self.assertTrue(any("cleared concurrently removed" in p for p in purged))

    def test_launch_app_direct_wires_dbus_proxy_and_blocks_headless(self):
        d = object.__new__(vpnd.VPNDaemon)
        d.lock = mock.MagicMock()
        d.config = {"single_instance_policy": "allow"}
        d.state = {"global_enabled": False, "global_route": "direct"}
        d.current_profile_ns = {}
        d.active_units = {}
        d.dbus_proxies = {}

        bus_sock = self.tmp / "user-bus"
        bus_sock.write_text("", encoding="utf-8")
        proxy_sock = str(self.tmp / "proxy-bus")
        fake_pw = mock.Mock(pw_name="alice", pw_gid=1000, pw_dir="/home/alice")
        fake_gr = mock.Mock(gr_name="alice")

        with (
            mock.patch.object(vpnd.pwd, "getpwuid", return_value=fake_pw),
            mock.patch.object(vpnd.grp, "getgrgid", return_value=fake_gr),
            mock.patch.object(d, "verify_firewall_integrity", return_value=2),
            mock.patch.object(d, "reconstruct_active_units", return_value={}),
            mock.patch.object(d, "prepare_direct_dns_generation", return_value=("gen-1", self.tmp, ["/run/vpnd/dns/gen-1/resolv.conf:/etc/resolv.conf"], "/run/vpnd/dns/gen-1/nsswitch.conf:/etc/nsswitch.conf")),
            mock.patch.object(d, "_verify_direct_unit", return_value=(True, "vpnddirect.slice/u.service")),
            mock.patch.object(d, "_ensure_direct_dbus_proxy", return_value=proxy_sock) as m_proxy,
            mock.patch.object(vpnd, "run_cmd", return_value=mock.Mock(returncode=0)) as m_run,
        ):
            d.launch_app(1000, {
                "app_id": "kitty",
                "route": "direct",
                "argv": ["/usr/bin/kitty"],
                "env": {
                    "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus_sock}",
                    "XDG_RUNTIME_DIR": str(self.tmp),
                },
            })

        m_proxy.assert_called_once_with(1000, 1000, str(bus_sock))
        cmd = m_run.call_args.args[0]
        self.assertIn(f"Environment=DBUS_SESSION_BUS_ADDRESS=unix:path={proxy_sock}", cmd)
        self.assertNotIn(f"Environment=DBUS_SESSION_BUS_ADDRESS=unix:path={bus_sock}", cmd)
        self.assertIn(f"BindPaths={proxy_sock}:{bus_sock}", cmd)
        self.assertIn("InaccessiblePaths=-/run/user/1000/systemd", cmd)
        self.assertIn(f"InaccessiblePaths=-{self.tmp}/systemd", cmd)
        self.assertIn("InaccessiblePaths=-/run/systemd/io.systemd.Manager", cmd)

        # Headless launch with empty env must not spawn a D-Bus proxy
        with (
            mock.patch.object(vpnd.pwd, "getpwuid", return_value=fake_pw),
            mock.patch.object(vpnd.grp, "getgrgid", return_value=fake_gr),
            mock.patch.object(d, "verify_firewall_integrity", return_value=2),
            mock.patch.object(d, "reconstruct_active_units", return_value={}),
            mock.patch.object(d, "prepare_direct_dns_generation", return_value=("gen-1", self.tmp, ["/run/vpnd/dns/gen-1/resolv.conf:/etc/resolv.conf"], "/run/vpnd/dns/gen-1/nsswitch.conf:/etc/nsswitch.conf")),
            mock.patch.object(d, "_verify_direct_unit", return_value=(True, "vpnddirect.slice/u.service")),
            mock.patch.object(d, "_ensure_direct_dbus_proxy") as m_proxy2,
            mock.patch.object(vpnd, "run_cmd", return_value=mock.Mock(returncode=0)),
        ):
            d.launch_app(1000, {"app_id": "probe", "route": "direct", "argv": ["/bin/true"], "env": {}})
        m_proxy2.assert_not_called()

    def test_direct_dns_probe_prioritizes_responsive_servers(self):
        d = object.__new__(vpnd.VPNDaemon)
        d.config = {"direct_dns": ["2606:4700:4700::1111", "1.1.1.1", "9.9.9.9"]}
        d.resolv_mode = "file"
        d.resolv_target = "/etc/resolv.conf"
        d.dns_gen = 0
        d.dns_probe_cache = (None, 0.0)
        d.dns_probe_order_cache = (None, [])

        dns_base = self.tmp / "dns"

        def fake_dns_run(cmd, check=True, input_text=None, timeout=None):
            if cmd[:3] == ["ip", "route", "get"]:
                return mock.Mock(returncode=0, stdout="ok\n", stderr="")
            if cmd and cmd[0] == "systemd-run":
                return mock.Mock(returncode=0, stdout="1.1.1.1\n9.9.9.9\n", stderr="")
            raise AssertionError(f"Unexpected cmd: {cmd}")

        with (
            mock.patch.object(vpnd, "DNS_BASE", dns_base),
            mock.patch.object(vpnd, "run_cmd", side_effect=fake_dns_run),
            mock.patch.object(d, "inspect_resolv_target"),
            mock.patch.object(d, "_init_dns_gen_counter", return_value=0),
        ):
            _gen_name, gen_dir, _binds, _nss = d.prepare_direct_dns_generation()

        lines = (gen_dir / "resolv.conf").read_text().splitlines()
        self.assertEqual(
            lines,
            [
                "nameserver 1.1.1.1",
                "nameserver 9.9.9.9",
                "nameserver 2606:4700:4700::1111",
            ],
        )

    def test_dbus_proxy_blocks_systemd1_and_forwards_portal_with_fd(self):
        def _build_call(serial: int, dest: str, iface: str, member: str, path: str, unix_fds: int = 0) -> bytes:
            fields = bytearray()

            def _add(code: int, sig: bytes, writer):
                while len(fields) % 8 != 0:
                    fields.append(0)
                fields.extend([code, len(sig)])
                fields.extend(sig)
                fields.append(0)
                writer()

            def _wstr(s: str):
                raw = s.encode("utf-8")
                while len(fields) % 4 != 0:
                    fields.append(0)
                fields.extend(struct.pack("<I", len(raw)))
                fields.extend(raw)
                fields.append(0)

            def _wu32(v: int):
                while len(fields) % 4 != 0:
                    fields.append(0)
                fields.extend(struct.pack("<I", v))

            _add(1, b"o", lambda: _wstr(path))
            if iface:
                _add(2, b"s", lambda: _wstr(iface))
            _add(3, b"s", lambda: _wstr(member))
            _add(6, b"s", lambda: _wstr(dest))
            if unix_fds:
                _add(9, b"u", lambda: _wu32(unix_fds))

            hdr = bytearray(struct.pack("<BBBBIII", ord("l"), 1, 0, 1, 0, serial, len(fields)))
            hdr.extend(fields)
            while len(hdr) % 8 != 0:
                hdr.append(0)
            return bytes(hdr)

        sock_path = str(self.tmp / "dbus-filter.sock")
        upstream_path = str(self.tmp / "dbus-upstream.sock")
        up_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        up_srv.bind(upstream_path)
        up_srv.listen(4)
        up_srv.settimeout(2.0)

        proxy = vpnd_dbus_proxy.DBusFilterServer(sock_path, upstream_path)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(2.0)
        client.connect(sock_path)

        import threading
        stop_ev = threading.Event()

        def _pump():
            while not stop_ev.is_set():
                proxy.step(timeout=0.05)

        t = threading.Thread(target=_pump, daemon=True)
        t.start()

        up_conn = None
        try:
            up_conn, _ = up_srv.accept()
            up_conn.settimeout(2.0)

            # Complete SASL EXTERNAL + NEGOTIATE_UNIX_FD + BEGIN
            client.sendall(b"\x00AUTH EXTERNAL 31303030\r\n")
            self.assertEqual(up_conn.recv(64), b"\x00AUTH EXTERNAL 31303030\r\n")
            up_conn.sendall(b"OK deadbeef\r\n")
            self.assertEqual(client.recv(64), b"OK deadbeef\r\n")

            client.sendall(b"NEGOTIATE_UNIX_FD\r\n")
            self.assertEqual(up_conn.recv(64), b"NEGOTIATE_UNIX_FD\r\n")
            up_conn.sendall(b"AGREE_UNIX_FD\r\n")
            self.assertEqual(client.recv(64), b"AGREE_UNIX_FD\r\n")

            client.sendall(b"BEGIN\r\n")
            self.assertEqual(up_conn.recv(64), b"BEGIN\r\n")

            # Blocked StartTransientUnit MUST return AccessDenied ERROR reply & not hit upstream
            blocked_frame = _build_call(
                serial=42,
                dest="org.freedesktop.systemd1",
                iface="org.freedesktop.systemd1.Manager",
                member="StartTransientUnit",
                path="/org/freedesktop/systemd1",
            )
            client.sendall(blocked_frame)
            reply = bytearray(client.recv(4096))
            parsed = vpnd_dbus_proxy.parse_dbus_message(reply)
            self.assertIsNotNone(parsed)
            _, meta = parsed
            self.assertEqual(meta["msg_type"], 3)  # ERROR
            with self.assertRaises(socket.timeout):
                up_conn.settimeout(0.1)
                up_conn.recv(64)
            up_conn.settimeout(2.0)

            # Allowed portal call with SCM_RIGHTS FD MUST forward intact to upstream
            r_fd, w_fd = os.pipe()
            try:
                os.write(w_fd, b"fd-ok")
                portal_frame = _build_call(
                    serial=43,
                    dest="org.freedesktop.portal.Desktop",
                    iface="org.freedesktop.portal.FileChooser",
                    member="OpenFile",
                    path="/org/freedesktop/portal/desktop",
                    unix_fds=1,
                )
                import array
                client.sendmsg(
                    [portal_frame],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [r_fd]))],
                )
            finally:
                os.close(r_fd)
                os.close(w_fd)

            data, anc, _fl, _addr = up_conn.recvmsg(4096, socket.CMSG_SPACE(16))
            _plen, pmeta = vpnd_dbus_proxy.parse_dbus_message(bytearray(data))
            self.assertEqual(pmeta["member"], "OpenFile")
            self.assertEqual(pmeta["unix_fds"], 1)
            recv_fds = array.array("i")
            for c_lvl, c_type, c_data in anc:
                if c_lvl == socket.SOL_SOCKET and c_type == socket.SCM_RIGHTS:
                    recv_fds.frombytes(c_data[: recv_fds.itemsize])
            self.assertEqual(len(recv_fds), 1)
            try:
                self.assertEqual(os.read(recv_fds[0], 5), b"fd-ok")
            finally:
                os.close(recv_fds[0])
        finally:
            stop_ev.set()
            t.join(timeout=2.0)
            client.close()
            if up_conn is not None:
                up_conn.close()
            up_srv.close()
            proxy.close()

    def test_vpnd_import_without_dbus_proxy_module(self):
        isolated = self.tmp / "isolated_lib"
        isolated.mkdir()
        shutil.copy2(REPO_ROOT / "lib" / "vpnd.py", isolated / "vpnd.py")
        import subprocess
        res = subprocess.run(
            [sys.executable, "-c", f"import sys; sys.path.insert(0, {str(isolated)!r}); import vpnd; assert hasattr(vpnd, 'VPNDaemon')"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_vpn_selftest_reexecs_outside_vpnd_slice(self):
        st_mod = _load_bin_module("vpn-selftest")

        def _fake_readlink_same(p):
            return "net:[4026531840]"

        def _fake_readlink_diff(p):
            return "net:[4026539999]" if str(p) == "/proc/self/ns/net" else "net:[4026531840]"

        with (
            mock.patch.object(st_mod.Path, "read_text", return_value="0::/vpnddirect.slice/vpnd-direct-kitty-abcd.service\n"),
            mock.patch.object(st_mod.os, "readlink", side_effect=_fake_readlink_same),
        ):
            self.assertEqual(st_mod._detect_vpnd_runtime_isolation(), "vpnddirect.slice")

        with (
            mock.patch.object(st_mod.Path, "read_text", return_value="0::/vpndvpn.slice/vpnd-vpn-m0-kitty-abcd.service\n"),
            mock.patch.object(st_mod.os, "readlink", side_effect=_fake_readlink_same),
        ):
            self.assertEqual(st_mod._detect_vpnd_runtime_isolation(), "vpndvpn.slice")

        # Escaped cgroup (user.slice/kitty-scope) but still inside a VPN netns
        with (
            mock.patch.object(st_mod.Path, "read_text", return_value="0::/user.slice/user-1000.slice/user@1000.service/kitty.slice/kitty-1.scope\n"),
            mock.patch.object(st_mod.os, "readlink", side_effect=_fake_readlink_diff),
        ):
            iso = st_mod._detect_vpnd_runtime_isolation()
            self.assertIsNotNone(iso)
            self.assertIn("non-host-netns(", iso)

        # Clean host cgroup AND host netns
        with (
            mock.patch.object(st_mod.Path, "read_text", return_value="0::/user.slice/user-1000.slice/session-1.scope\n"),
            mock.patch.object(st_mod.os, "readlink", side_effect=_fake_readlink_same),
        ):
            self.assertIsNone(st_mod._detect_vpnd_runtime_isolation())

        fake_env = {
            "SUDO_USER": "alice",
            "SUDO_UID": "1000",
            "SUDO_GID": "1000",
            "WAYLAND_DISPLAY": "wayland-1",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "PATH": "/usr/local/bin:/usr/bin",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
        }
        with (
            mock.patch.dict("os.environ", fake_env, clear=True),
            mock.patch.object(st_mod.subprocess, "run", return_value=mock.Mock(returncode=0)) as m_run,
            self.assertRaises(SystemExit) as cm,
        ):
            st_mod._reexec_in_host_system_slice("non-host-netns")
        self.assertEqual(cm.exception.code, 0)
        cmd = m_run.call_args.args[0]
        self.assertEqual(cmd[:6], ["systemd-run", "--system", "--wait", "--pipe", "--collect", "--quiet"])
        self.assertIn("--slice=system.slice", cmd)
        self.assertIn("--setenv=VPND_SELFTEST_REEXEC=1", cmd)
        self.assertIn("--setenv=SUDO_USER=alice", cmd)
        self.assertIn("--setenv=SUDO_UID=1000", cmd)
        self.assertIn("--setenv=SUDO_GID=1000", cmd)
        self.assertIn("--setenv=WAYLAND_DISPLAY=wayland-1", cmd)
        self.assertIn("--setenv=XDG_RUNTIME_DIR=/run/user/1000", cmd)
        self.assertIn("--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", cmd)

    def test_cleanup_unused_vpn_netns_skips_unchanged_meta_write(self):
        d = object.__new__(vpnd.VPNDaemon)
        d.netns_meta = {"ns-m0-g1": {"profile": "m0"}}
        d.active_units = {}
        d.current_profile_ns = {"m0": "ns-m0-g1"}

        meta_file = self.tmp / "netns-meta.json"
        with (
            mock.patch.object(vpnd, "RUN_DIR", self.tmp),
            mock.patch.object(vpnd, "NETNS_META_FILE", meta_file),
            mock.patch.object(d, "_list_netns", return_value={"ns-offline", "ns-m0-g1"}),
            mock.patch.object(d, "_netns_has_pids", return_value=True),
        ):
            d._save_netns_meta()
            st_before = os.stat(meta_file)
            deleted = d._cleanup_unused_vpn_netns()
            d._save_netns_meta()
            st_after = os.stat(meta_file)

        self.assertFalse(deleted)
        self.assertEqual((st_before.st_ino, st_before.st_mtime_ns), (st_after.st_ino, st_after.st_mtime_ns))


if __name__ == "__main__":
    unittest.main()
