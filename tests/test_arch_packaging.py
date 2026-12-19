#!/usr/bin/env python3
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "lib"))
import vpnd  # noqa: E402


def _load_bin_module(name: str):
    path = str(REPO_ROOT / "bin" / name)
    loader = importlib.machinery.SourceFileLoader(f"{name.replace('-', '_')}_arch_mod", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class DualPrefixSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="vpnd-arch-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_prefix_mapping_and_ordering(self):
        self.assertEqual(vpnd.prefix_from_path("/usr/bin/vpn-admin"), "/usr")
        self.assertEqual(vpnd.prefix_from_path("/usr/lib/vpnd/vpnd.py"), "/usr")
        self.assertEqual(vpnd.prefix_from_path("/usr/local/bin/vpn-admin"), "/usr/local")
        self.assertEqual(vpnd.prefix_from_path("/usr/local/lib/vpnd/vpnd.py"), "/usr/local")
        self.assertIsNone(vpnd.prefix_from_path(str(REPO_ROOT / "bin" / "vpn-admin")))
        self.assertIsNone(vpnd.prefix_from_path("vpn-admin"))

        self.assertEqual(vpnd.ordered_prefixes("/usr"), ("/usr", "/usr/local"))
        self.assertEqual(vpnd.ordered_prefixes("/usr/local"), ("/usr/local", "/usr"))
        self.assertEqual(vpnd.ordered_prefixes(None), ("/usr/local", "/usr"))

    def test_rejects_untrusted_relative_and_user_owned_paths(self):
        fake = self.tmp / "vpn-admin"
        fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake.chmod(0o755)
        self.assertFalse(vpnd.is_trusted_root_path(fake, allowed_roots=vpnd.TRUSTED_BIN_DIRS, require_exec=True))
        self.assertFalse(vpnd.is_trusted_root_path("vpn-admin", allowed_roots=vpnd.TRUSTED_BIN_DIRS, require_exec=True))
        self.assertIsNone(vpnd.resolve_system_bin("../vpn-admin"))
        self.assertIsNone(vpnd.resolve_system_bin("a/b"))

    def test_resolve_system_bin_respects_own_prefix_and_root_ownership(self):
        d_st = mock.Mock(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        f_st = mock.Mock(st_mode=stat.S_IFREG | 0o755, st_uid=0)

        def fake_stat(p, *args, **kwargs):
            sp = str(p)
            if sp in ("/", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/usr/lib", "/usr/lib/vpnd"):
                return d_st
            if sp in ("/usr/bin/vpn-admin", "/usr/local/bin/vpn-admin", "/usr/lib/vpnd/vpnd.py"):
                return f_st
            raise FileNotFoundError(sp)

        with (
            mock.patch.object(vpnd.os.path, "realpath", side_effect=lambda p: p),
            mock.patch.object(vpnd.os, "lstat", side_effect=fake_stat),
            mock.patch.object(vpnd.os, "stat", side_effect=fake_stat),
            mock.patch.object(vpnd.os, "access", return_value=True),
        ):
            self.assertEqual(
                vpnd.resolve_system_bin("vpn-admin", own_file="/usr/bin/vpnd-manager", require_exists=True),
                "/usr/bin/vpn-admin",
            )
            self.assertEqual(
                vpnd.resolve_system_bin("vpn-admin", own_file="/usr/local/bin/vpnd-manager", require_exists=True),
                "/usr/local/bin/vpn-admin",
            )
            self.assertEqual(
                vpnd.resolve_system_lib_dir(own_file="/usr/bin/vpn-master", require_exists=True),
                "/usr/lib/vpnd",
            )

        # Group-writable target must be rejected even under /usr/bin
        bad_st = mock.Mock(st_mode=stat.S_IFREG | 0o775, st_uid=0)
        with (
            mock.patch.object(vpnd.os.path, "realpath", side_effect=lambda p: p),
            mock.patch.object(vpnd.os, "lstat", side_effect=lambda p: bad_st if str(p) == "/usr/bin/vpn-admin" else d_st),
            mock.patch.object(vpnd.os, "stat", side_effect=lambda p: bad_st if str(p) == "/usr/bin/vpn-admin" else d_st),
            mock.patch.object(vpnd.os, "access", return_value=True),
        ):
            self.assertFalse(
                vpnd.is_trusted_root_path("/usr/bin/vpn-admin", allowed_roots=vpnd.TRUSTED_BIN_DIRS, require_exec=True)
            )

    def test_sync_desktop_wraps_migrates_and_unwraps_both_prefixes(self):
        sync_mod = _load_bin_module("vpn-sync-desktop")
        sys_apps = self.tmp / "sys_apps"
        user_apps = self.tmp / "user_apps"
        sys_apps.mkdir()
        user_apps.mkdir()

        (sys_apps / "firefox.desktop").write_text(
            "[Desktop Entry]\nType=Application\nName=Firefox\nExec=firefox %u\n",
            encoding="utf-8",
        )
        # Simulate user-customized entry previously wrapped under /usr/local/bin/vpn-run
        (user_apps / "custom.desktop").write_text(
            "# Managed-by: vpnd-desktop-sync-user\n"
            "[Desktop Entry]\nType=Application\nName=Custom\n"
            'Exec=/usr/local/bin/vpn-run --app-id "custom" --app-name "Custom" -- custom-app %u\n',
            encoding="utf-8",
        )

        with (
            mock.patch.object(sync_mod, "VPN_RUN_BIN", "/usr/bin/vpn-run"),
            mock.patch.object(sync_mod, "APP_SRC_DIRS", [sys_apps]),
            mock.patch.object(sync_mod, "USER_APP_DIR", user_apps),
            mock.patch.object(sync_mod, "BACKUP_ROOT", self.tmp / "bak"),
        ):
            sync_mod.sync_apps()

        ff_txt = (user_apps / "firefox.desktop").read_text(encoding="utf-8")
        custom_txt = (user_apps / "custom.desktop").read_text(encoding="utf-8")
        self.assertIn("Exec=/usr/bin/vpn-run --app-id \"firefox\"", ff_txt)
        self.assertIn("Exec=/usr/bin/vpn-run --app-id \"custom\"", custom_txt)
        self.assertNotIn("/usr/local/bin/vpn-run", custom_txt)

        # Fallback unwrap must strip both /usr/bin/vpn-run and /usr/local/bin/vpn-run
        self.assertEqual(
            sync_mod._fallback_unwrap_text(custom_txt, False),
            "[Desktop Entry]\nType=Application\nName=Custom\nExec=custom-app %u\n",
        )
        old_wrapped = (
            "# Managed-by: vpnd-desktop-sync-user\n"
            "[Desktop Entry]\nType=Application\nName=Old\n"
            'Exec=/usr/local/bin/vpn-run --app-id "old" -- old-app\n'
        )
        self.assertEqual(
            sync_mod._fallback_unwrap_text(old_wrapped, False),
            "[Desktop Entry]\nType=Application\nName=Old\nExec=old-app\n",
        )


class VpnSetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="vpnd-setup-test-"))
        self.setup_mod = _load_bin_module("vpn-setup")
        self.state_file = self.tmp / "var/lib/vpnd/pre-install-state"
        self.backups_dir = self.tmp / "var/lib/vpnd/backups"
        self.run_dir = self.tmp / "run/vpnd"
        self.profiles_dir = self.tmp / "etc/vpnd/profiles"
        self.nft_conf = self.tmp / "etc/nftables.conf"
        self.nft_dropin = self.tmp / "etc/systemd/system/nftables.service.d/vpnd.conf"
        self.nm_conf = self.tmp / "etc/NetworkManager/conf.d/99-vpnd-connectivity.conf"
        self.tray_unit = self.tmp / "etc/systemd/user/vpn-tray.service"
        self.sd_user_dir = self.tmp / "etc/systemd/user"
        self.sd_sys_dir = self.tmp / "etc/systemd/system"
        self.hook_path = self.tmp / "etc/pacman.d/hooks/95-vpnd-desktop-sync.hook"
        self.tpl_dir = self.tmp / "usr/share/vpnd/templates"

        self.profiles_dir.mkdir(parents=True)
        self.tpl_dir.mkdir(parents=True)
        (self.tpl_dir / "nftables.conf.vpnd").write_text((REPO_ROOT / "etc/nftables.conf").read_text(), encoding="utf-8")
        (self.tpl_dir / "nftables-vpnd.conf").write_text(
            (REPO_ROOT / "etc/systemd/system/nftables.service.d/vpnd.conf").read_text(), encoding="utf-8"
        )
        (self.tpl_dir / "99-vpnd-connectivity.conf.vpnd").write_text(
            (REPO_ROOT / "etc/NetworkManager/conf.d/99-vpnd-connectivity.conf").read_text(), encoding="utf-8"
        )
        (self.tpl_dir / "vpn-tray.service.vpnd").write_text(
            "[Unit]\nDescription=Tray\n[Service]\nExecStart=/usr/bin/vpnd-tray\n[Install]\nWantedBy=default.target\n",
            encoding="utf-8",
        )
        (self.tpl_dir / "95-vpnd-desktop-sync.hook").write_text(
            (REPO_ROOT / "etc/pacman.d/hooks/95-vpnd-desktop-sync.hook").read_text().replace(
                "/usr/local/bin/vpn-sync-all-users", "/usr/bin/vpn-sync-all-users"
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _patch_paths(self):
        return mock.patch.multiple(
            self.setup_mod,
            STATE_FILE=self.state_file,
            BACKUPS_DIR=self.backups_dir,
            RUN_DIR=self.run_dir,
            NIC_STATE_FILE=self.run_dir / "disabled-nics.json",
            PROFILES_DIR=self.profiles_dir,
            NFT_CONF_PATH=self.nft_conf,
            NFT_DROPIN_PATH=self.nft_dropin,
            NM_CONF_PATH=self.nm_conf,
            TRAY_UNIT_PATH=self.tray_unit,
            SYSTEMD_USER_DIR=self.sd_user_dir,
            SYSTEMD_SYSTEM_DIR=self.sd_sys_dir,
            PACMAN_HOOK_PATH=self.hook_path,
        )

    def test_deactivate_install_only_exits_cleanly(self):
        with (
            self._patch_paths(),
            mock.patch.object(self.setup_mod.os, "geteuid", return_value=0),
            mock.patch.object(self.setup_mod, "_check_app_gate_table", return_value=1),
            mock.patch.object(self.setup_mod, "_list_active_routed_units", return_value=[]),
            mock.patch.object(
                self.setup_mod,
                "_run",
                side_effect=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 3, "inactive\n" if cmd[:2] == ["systemctl", "is-active"] else "disabled\n", ""),
            ),
        ):
            rc = self.setup_mod.main(["deactivate"])
        self.assertEqual(rc, 0)

    def test_activate_and_deactivate_round_trip(self):
        self.nft_conf.parent.mkdir(parents=True, exist_ok=True)
        self.nft_conf.write_bytes(b"# pre-existing user nftables\n")
        self.nm_conf.parent.mkdir(parents=True, exist_ok=True)
        self.nm_conf.write_bytes(b"[connectivity]\nenabled=true\n")

        tpl_map = {
            "nftables.conf.vpnd": self.tpl_dir / "nftables.conf.vpnd",
            "vpn-tray.service.vpnd": self.tpl_dir / "vpn-tray.service.vpnd",
            "99-vpnd-connectivity.conf.vpnd": self.tpl_dir / "99-vpnd-connectivity.conf.vpnd",
            "nftables-vpnd.conf": self.tpl_dir / "nftables-vpnd.conf",
            "95-vpnd-desktop-sync.hook": self.tpl_dir / "95-vpnd-desktop-sync.hook",
        }
        calls = []
        active_routed = ["vpnd-vpn-m0-kitty-1.service"]
        nft_state = {"enabled": "disabled", "active": "inactive", "table": 1}

        def fake_run(cmd, **kw):
            calls.append(cmd)
            if cmd[:2] == ["systemctl", "is-enabled"]:
                return subprocess.CompletedProcess(cmd, 0 if nft_state["enabled"] == "enabled" else 1, nft_state["enabled"] + "\n", "")
            if cmd[:2] == ["systemctl", "is-active"]:
                act = nft_state["active"]
                return subprocess.CompletedProcess(cmd, 0 if act == "active" else 3, act + "\n", "")
            if cmd[:2] == ["systemctl", "enable"]:
                if "nftables.service" in cmd:
                    nft_state["enabled"] = "enabled"
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["systemctl", "disable"]:
                if "nftables.service" in cmd:
                    nft_state["enabled"] = "disabled"
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["systemctl", "restart"]:
                if "nftables.service" in cmd:
                    nft_state["active"] = "active"
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["systemctl", "stop"]:
                if "nftables.service" in cmd:
                    nft_state["active"] = "inactive"
                for u in cmd[2:]:
                    if u in active_routed:
                        active_routed.remove(u)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd == ["systemctl", "--global", "enable", "vpn-tray.service"]:
                wants = self.sd_user_dir / "default.target.wants"
                wants.mkdir(parents=True, exist_ok=True)
                lnk = wants / "vpn-tray.service"
                lnk.unlink(missing_ok=True)
                os.symlink(str(self.tray_unit), lnk)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd == ["systemctl", "--global", "disable", "vpn-tray.service"]:
                (self.sd_user_dir / "default.target.wants/vpn-tray.service").unlink(missing_ok=True)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        def fake_sub_run(cmd, **kw):
            calls.append(cmd)
            if cmd[:2] == ["/usr/bin/vpn-master", "on"]:
                nft_state["table"] = 0
                nft_state["active"] = "active"
            elif cmd[:2] == ["/usr/bin/vpn-master", "off"]:
                nft_state["table"] = 1
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            self._patch_paths(),
            mock.patch.object(self.setup_mod.os, "geteuid", return_value=0),
            mock.patch.object(self.setup_mod.os, "chown"),
            mock.patch.object(self.setup_mod, "_atomic_write_bytes", side_effect=lambda p, b, m, dir_mode=None: (p.parent.mkdir(parents=True, exist_ok=True), p.write_bytes(b))),
            mock.patch.object(self.setup_mod, "_check_cgroup_and_conf_prereqs"),
            mock.patch.object(self.setup_mod, "_warn_user_environment"),
            mock.patch.object(self.setup_mod, "_nm_is_installed", return_value=True),
            mock.patch.object(self.setup_mod, "_reload_nm_conf", return_value=(True, "")),
            mock.patch.object(self.setup_mod, "_resolve_template", side_effect=lambda name, **kw: tpl_map[name]),
            mock.patch.object(self.setup_mod, "_sync_all_users") as m_sync,
            mock.patch.object(self.setup_mod, "_restart_sudo_user_tray"),
            mock.patch.object(self.setup_mod, "_run", side_effect=fake_run),
            mock.patch.object(self.setup_mod.subprocess, "run", side_effect=fake_sub_run),
            mock.patch.object(self.setup_mod.vpnd, "resolve_system_bin", side_effect=lambda name, **kw: f"/usr/bin/{name}"),
            mock.patch.object(self.setup_mod, "_check_app_gate_table", side_effect=lambda: nft_state["table"]),
            mock.patch.object(self.setup_mod, "_list_active_routed_units", side_effect=lambda: list(active_routed)),
        ):
            rc_act = self.setup_mod.main(["activate", "--allow-no-profiles"])
            self.assertEqual(rc_act, 0)
            self.assertTrue(self.state_file.is_file())
            self.assertIn("table inet app_gate", self.nft_conf.read_text(encoding="utf-8"))
            self.assertIn("Managed by vpnd-portable", self.nm_conf.read_text(encoding="utf-8"))
            self.assertIn("ExecStart=/usr/bin/vpnd-tray", self.tray_unit.read_text(encoding="utf-8"))
            self.assertIn("Exec = /usr/bin/vpn-sync-all-users", self.hook_path.read_text(encoding="utf-8"))
            m_sync.assert_called_once_with(restore=False)

            # Bypass uid == 0 check inside _parse_shell_state for non-root unit test tmpdir
            with mock.patch.object(
                self.setup_mod,
                "_parse_shell_state",
                side_effect=lambda p: {
                    k.strip(): v.strip().strip("'\"")
                    for ln in p.read_text().splitlines()
                    if "=" in ln
                    for k, v in [ln.split("=", 1)]
                },
            ):
                # Default deactivate refuses while routed unit is active
                rc_refuse = self.setup_mod.main(["deactivate"])
                self.assertEqual(rc_refuse, 1)
                self.assertTrue(self.state_file.is_file())

                # --stop-apps deactivates cleanly and restores original nftables.conf & NM config
                rc_deact = self.setup_mod.main(["deactivate", "--stop-apps"])
            self.assertEqual(rc_deact, 0)
            self.assertFalse(self.state_file.exists())
            self.assertFalse(self.hook_path.exists())
            self.assertEqual(self.nft_conf.read_bytes(), b"# pre-existing user nftables\n")
            self.assertEqual(self.nm_conf.read_bytes(), b"[connectivity]\nenabled=true\n")
            m_sync.assert_called_with(restore=True)

    def test_pacman_remove_cleans_up_even_when_state_missing_and_master_fails(self):
        self.nft_conf.parent.mkdir(parents=True, exist_ok=True)
        self.nft_conf.write_text("table inet app_gate {\n}\n", encoding="utf-8")
        self.hook_path.parent.mkdir(parents=True, exist_ok=True)
        self.hook_path.write_text("[Action]\nExec = /usr/bin/vpn-sync-all-users\n", encoding="utf-8")
        dropin = self.sd_sys_dir / "immich.service.d/90-vpnd-route.conf"
        dropin.parent.mkdir(parents=True, exist_ok=True)
        dropin.write_text("# Managed by vpnd-portable\n[Service]\n", encoding="utf-8")

        cmds = []

        def fake_run(cmd, **kw):
            cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            self._patch_paths(),
            mock.patch.object(self.setup_mod.os, "geteuid", return_value=0),
            mock.patch.object(self.setup_mod, "_check_app_gate_table", side_effect=[0, 0, 1]),
            mock.patch.object(self.setup_mod, "_list_active_routed_units", return_value=[]),
            mock.patch.object(self.setup_mod, "_sync_all_users") as m_sync,
            mock.patch.object(self.setup_mod, "_run", side_effect=fake_run),
            mock.patch.object(self.setup_mod.subprocess, "run", return_value=subprocess.CompletedProcess(["vpn-master"], 1, "", "err")),
            mock.patch.object(self.setup_mod.vpnd, "resolve_system_bin", return_value="/usr/bin/vpn-master"),
        ):
            rc = self.setup_mod.main(["deactivate", "--stop-apps", "--pacman-remove"])

        self.assertEqual(rc, 0)
        self.assertFalse(self.nft_conf.exists())
        self.assertFalse(self.hook_path.exists())
        self.assertFalse(dropin.exists())
        self.assertIn(["nft", "delete", "table", "inet", "app_gate"], cmds)
        m_sync.assert_called_once_with(restore=True)

    def test_activate_blocks_conflicting_other_prefix(self):
        with (
            self._patch_paths(),
            mock.patch.object(self.setup_mod.os, "geteuid", return_value=0),
            mock.patch.object(self.setup_mod, "_check_systemd_and_cgroup"),
            mock.patch.object(self.setup_mod, "_check_conflicting_firewalls"),
            mock.patch.object(self.setup_mod.vpnd, "detect_other_prefix_artifacts", return_value=["/usr/local/bin/vpn-admin"]),
        ):
            rc = self.setup_mod.main(["activate", "--allow-no-profiles"])
        self.assertEqual(rc, 1)

    def test_invoking_wheel_user_supports_pkexec_uid(self):
        fake_user = mock.Mock(pw_name="alice")
        with (
            mock.patch.dict(os.environ, {"SUDO_USER": "", "PKEXEC_UID": "1000"}, clear=False),
            mock.patch.object(self.setup_mod.pwd, "getpwuid", return_value=fake_user),
            mock.patch.object(self.setup_mod.grp, "getgrnam", return_value=mock.Mock(gr_gid=998, gr_mem=["alice"])),
        ):
            self.assertEqual(self.setup_mod._invoking_wheel_user(), "alice")
        with (
            mock.patch.dict(os.environ, {"SUDO_USER": "", "PKEXEC_UID": "0"}, clear=False),
        ):
            self.assertIsNone(self.setup_mod._invoking_wheel_user())


class ArchPackagingFilesTests(unittest.TestCase):
    def test_pkgbuild_and_install_script_invariants(self):
        pkgbuild = (REPO_ROOT / "packaging/arch/PKGBUILD").read_text(encoding="utf-8")
        pkgbuild_local = (REPO_ROOT / "packaging/arch/PKGBUILD-local").read_text(encoding="utf-8")
        install_script = (REPO_ROOT / "packaging/arch/vpnd-portable-bin.install").read_text(encoding="utf-8")

        for text in (pkgbuild, pkgbuild_local):
            self.assertIn("pkgname=vpnd-portable-bin", text)
            self.assertIn("pkgver=3.2.0", text)
            self.assertIn("provides=('vpnd-portable')", text)
            self.assertIn("conflicts=('vpnd-portable')", text)
            self.assertIn("'etc/vpnd/config.json'", text)
            self.assertIn("'etc/vpnd/autostart.json'", text)
            self.assertIn("'etc/vpnd/services.json'", text)
            self.assertIn("/usr/share/polkit-1/rules.d/50-vpnd-admin.rules", text)
            self.assertIn("/usr/share/polkit-1/rules.d/50-vpnd-master.rules", text)
            self.assertIn("/usr/share/polkit-1/rules.d/50-vpnd-setup.rules", text)
            self.assertIn('"/usr/bin/vpn-setup"', text)
            self.assertIn("/usr/lib/systemd/system/vpnd.service", text)
            self.assertIn("/usr/share/vpnd/templates/", text)
            for dep in (
                "nftables",
                "wireguard-tools",
                "iproute2",
                "iputils",
                "polkit",
                "libnotify",
                "curl",
                "freetype2",
                "fontconfig",
                "python",
                "python-pyroute2",
            ):
                self.assertIn(f"'{dep}'", text)

        self.assertIn("post_install()", install_script)
        self.assertIn("post_upgrade()", install_script)
        self.assertIn("pre_remove()", install_script)
        self.assertIn("sudo vpn-setup activate", install_script)
        self.assertIn("/usr/bin/vpn-setup deactivate --stop-apps --pacman-remove", install_script)
        self.assertNotIn("vpn-master on", install_script)

    def test_pkgbuild_sed_rewrites_keep_pacman_hook_targets_intact(self):
        hook_src = (REPO_ROOT / "etc/pacman.d/hooks/95-vpnd-desktop-sync.hook").read_text(encoding="utf-8")
        hook_pkg = re.sub(
            r"^Exec = /usr/local/bin/vpn-sync-all-users$",
            "Exec = /usr/bin/vpn-sync-all-users",
            hook_src,
            flags=re.M,
        )
        self.assertIn("Target = usr/share/applications/*.desktop", hook_pkg)
        self.assertIn("Target = usr/local/share/applications/*.desktop", hook_pkg)
        self.assertIn("Exec = /usr/bin/vpn-sync-all-users", hook_pkg)


if __name__ == "__main__":
    unittest.main()
