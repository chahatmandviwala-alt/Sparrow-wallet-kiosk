#!/usr/bin/env python3
"""Unit tests for sparrow-vaultd security invariants and geometry calculations."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
VAULTD_PATH = (
    REPO_ROOT
    / "config/live-build/includes.chroot/usr/lib/sparrow-kiosk/sparrow-vaultd.py"
)

spec = importlib.util.spec_from_file_location("sparrow_vaultd", VAULTD_PATH)
assert spec and spec.loader
vaultd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vaultd)


class TestVaultDaemonSecurity(unittest.TestCase):
    def test_is_usb_block_disk_accepts_usb_sysfs_and_rejects_sata_nvme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Fake USB target
            usb_target = root / "devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host0/target0:0:0/0:0:0:0"
            usb_target.mkdir(parents=True)
            (root / "block/sda").mkdir(parents=True)
            (root / "block/sda/device").symlink_to(usb_target)

            # Fake SATA target
            sata_target = root / "devices/pci0000:00/0000:00:17.0/ata1/host1/target1:0:0/1:0:0:0"
            sata_target.mkdir(parents=True)
            (root / "block/sdb").mkdir(parents=True)
            (root / "block/sdb/device").symlink_to(sata_target)

            self.assertTrue(vaultd.is_usb_block_disk("sda", sys_block_root=root / "block"))
            self.assertFalse(vaultd.is_usb_block_disk("sdb", sys_block_root=root / "block"))

    def test_resolve_boot_usb_disk_rejects_non_usb_and_optical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            usb_target = root / "devices/pci0000:00/usb1/1-2/1-2:1.0/host0/0:0:0:0"
            usb_target.mkdir(parents=True)
            disk_dir = root / "sys_block/sda"
            part_dir = disk_dir / "sda1"
            part_dir.mkdir(parents=True)
            (part_dir / "partition").write_text("1\n")
            (disk_dir / "device").symlink_to(usb_target)

            class_block = root / "class_block"
            class_block.mkdir()
            (class_block / "sda1").symlink_to(part_dir)

            with mock.patch.object(vaultd, "get_mount_source", return_value="/dev/sda1"):
                self.assertEqual(
                    vaultd.resolve_boot_usb_disk(
                        sys_class_block=class_block,
                        sys_block_root=root / "sys_block",
                    ),
                    "/dev/sda",
                )

            # Optical CD-ROM must never be accepted for persistence
            sr_dir = root / "sys_block/sr0"
            sr_dir.mkdir(parents=True)
            (class_block / "sr0").symlink_to(sr_dir)
            with mock.patch.object(vaultd, "get_mount_source", return_value="/dev/sr0"):
                self.assertIsNone(
                    vaultd.resolve_boot_usb_disk(
                        sys_class_block=class_block,
                        sys_block_root=root / "sys_block",
                        boot_usb_disk_file=root / "missing-file",
                    )
                )

            # toram mode (/run/live/medium is tmpfs): resolves from verified boot_usb_disk_file
            boot_file = root / "boot-usb-disk"
            boot_file.write_text("sda\n")
            with mock.patch.object(vaultd, "get_mount_source", return_value="tmpfs"):
                self.assertEqual(
                    vaultd.resolve_boot_usb_disk(
                        sys_class_block=class_block,
                        sys_block_root=root / "sys_block",
                        boot_usb_disk_file=boot_file,
                    ),
                    "/dev/sda",
                )

    def test_inspect_disk_geometry_mbr_hybrid_iso(self) -> None:
        sfdisk_json = {
            "partitiontable": {
                "label": "dos",
                "device": "/dev/sda",
                "partitions": [
                    {"node": "/dev/sda1", "start": 0, "size": 1500000, "type": "17"},
                    {"node": "/dev/sda2", "start": 4096, "size": 10240, "type": "ef"},
                ],
            }
        }
        fake_cp = subprocess.CompletedProcess(
            args=["sfdisk", "-J", "/dev/sda"],
            returncode=0,
            stdout=json.dumps(sfdisk_json).encode(),
            stderr=b"",
        )
        with tempfile.TemporaryDirectory() as tmp:
            sys_block = Path(tmp)
            (sys_block / "sda").mkdir()
            # 16 GiB USB = 33,554,432 sectors
            (sys_block / "sda/size").write_text("33554432\n")

            with mock.patch.object(vaultd, "run_cmd", return_value=fake_cp):
                geom = vaultd.inspect_disk_geometry("/dev/sda", sys_block_root=sys_block)

        self.assertEqual(geom["label"], "dos")
        self.assertEqual(geom["next_part_num"], 3)
        self.assertEqual(geom["start_sector"] % 2048, 0)
        self.assertGreater(geom["start_sector"], 1500000)
        self.assertTrue(geom["can_initialize"])
        self.assertGreater(geom["free_space_mb"], 15000)

    def test_init_rejects_short_passphrase(self) -> None:
        d = vaultd.VaultDaemon()
        with self.assertRaises(vaultd.VaultError):
            d.cmd_init("short")

    def test_handle_request_rejects_unknown_command(self) -> None:
        d = vaultd.VaultDaemon()
        with self.assertRaises(vaultd.VaultError):
            d.handle_request({"cmd": "exec_shell"})

    def test_mount_uses_strict_hardened_options_and_exclusive_target(self) -> None:
        d = vaultd.VaultDaemon()
        captured_cmds: list[list[str]] = []

        def fake_run(args: list[str], **_kwargs):
            captured_cmds.append(args)
            return subprocess.CompletedProcess(args=args, returncode=0, stdout=b"", stderr=b"")

        with mock.patch.object(vaultd, "run_cmd", side_effect=fake_run), \
             mock.patch.object(vaultd, "ensure_wallet_dir_perms"), \
             mock.patch.object(vaultd, "WALLET_DIR", Path(tempfile.mkdtemp())):
            d._mount_decrypted_vault()

        self.assertEqual(len(captured_cmds), 1)
        cmd = captured_cmds[0]
        self.assertEqual(cmd[0], "mount")
        self.assertIn("ext4", cmd)
        opts_idx = cmd.index("-o") + 1
        opts = set(cmd[opts_idx].split(","))
        for required_opt in ("nodev", "nosuid", "noexec", "noatime"):
            self.assertIn(required_opt, opts)

    def test_status_stays_fast_and_nonblocking_during_slow_lock(self) -> None:
        """Regression test: clicking Lock Vault must not trigger Errno 11 or stall status polls."""
        import socket
        import threading
        import time

        client_path = (
            REPO_ROOT
            / "config/live-build/includes.chroot/usr/lib/sparrow-kiosk/vault_client.py"
        )
        cspec = importlib.util.spec_from_file_location("vault_client_test", client_path)
        assert cspec and cspec.loader
        vc = importlib.util.module_from_spec(cspec)
        cspec.loader.exec_module(vc)

        with tempfile.TemporaryDirectory() as tmp:
            sock_path = Path(tmp) / "vaultd.sock"
            stop_ev = threading.Event()
            lock_entered = threading.Event()
            daemon = vaultd.VaultDaemon()

            def slow_teardown() -> None:
                lock_entered.set()
                time.sleep(0.5)

            with mock.patch.object(vaultd, "teardown_vault", side_effect=slow_teardown), \
                 mock.patch.object(vaultd, "resolve_boot_usb_disk", return_value="/dev/sda"), \
                 mock.patch.object(vaultd, "find_vault_partition", return_value="/dev/sda3"), \
                 mock.patch.object(vaultd, "get_mount_info", return_value=(False, None, None)), \
                 mock.patch.object(vaultd, "check_airgap_status", return_value=(True, [], [])), \
                 mock.patch.object(vc, "SOCKET_PATH", sock_path):
                srv_thread = threading.Thread(
                    target=vaultd.serve_forever,
                    kwargs={
                        "socket_path": sock_path,
                        "daemon": daemon,
                        "stop_event": stop_ev,
                        "check_peer_uid": False,
                    },
                    daemon=True,
                )
                srv_thread.start()
                for _ in range(50):
                    if sock_path.exists():
                        break
                    time.sleep(0.02)

                try:
                    lock_result: dict = {}

                    def run_lock() -> None:
                        lock_result.update(vc.request({"cmd": "lock"}, timeout=5.0))

                    t_lock = threading.Thread(target=run_lock, daemon=True)
                    t_lock.start()
                    self.assertTrue(lock_entered.wait(timeout=2.0))

                    # Blast 20 concurrent status requests while teardown_vault is sleeping
                    results: list[dict] = []
                    t0 = time.monotonic()
                    threads = [
                        threading.Thread(
                            target=lambda: results.append(vc.request({"cmd": "status"}, timeout=3.0)),
                            daemon=True,
                        )
                        for _ in range(20)
                    ]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join(timeout=3.0)
                    elapsed = time.monotonic() - t0

                    self.assertEqual(len(results), 20)
                    for r in results:
                        self.assertTrue(r.get("ok"), f"Status failed during lock: {r}")
                    self.assertTrue(
                        any(r.get("vault_state") == "locking" for r in results),
                        f"Expected locking state during teardown, got: {results[:3]}",
                    )
                    # Must answer immediately rather than blocking behind the 0.5s teardown
                    self.assertLess(elapsed, 0.45)

                    t_lock.join(timeout=3.0)
                    self.assertTrue(lock_result.get("ok"))
                    self.assertEqual(lock_result.get("vault_state"), "locked")

                    final_status = vc.request({"cmd": "status"}, timeout=3.0)
                    self.assertTrue(final_status.get("ok"))
                    self.assertEqual(final_status.get("vault_state"), "locked")
                finally:
                    stop_ev.set()
                    srv_thread.join(timeout=2.0)

    def test_vault_client_retries_transient_af_unix_eagain(self) -> None:
        """Regression test: AF_UNIX connect() returning EAGAIN (Errno 11) must retry until deadline."""
        import socket
        import threading
        import time

        client_path = (
            REPO_ROOT
            / "config/live-build/includes.chroot/usr/lib/sparrow-kiosk/vault_client.py"
        )
        cspec = importlib.util.spec_from_file_location("vault_client_eagain", client_path)
        assert cspec and cspec.loader
        vc = importlib.util.module_from_spec(cspec)
        cspec.loader.exec_module(vc)

        with tempfile.TemporaryDirectory() as tmp:
            sock_path = Path(tmp) / "busy.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(1)

            # Fill the 1-slot backlog so the next non-blocking connect hits EAGAIN (Errno 11)
            fillers = []
            for _ in range(4):
                c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                c.setblocking(False)
                try:
                    c.connect(str(sock_path))
                    fillers.append(c)
                except BlockingIOError:
                    c.close()
                    break

            def drain_later() -> None:
                time.sleep(0.15)
                while True:
                    srv.settimeout(0.5)
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        break
                    with conn:
                        conn.settimeout(0.2)
                        try:
                            data = conn.recv(4096)
                        except OSError:
                            data = b""
                        if data:
                            conn.sendall(b'{"ok": true, "vault_state": "locked"}\n')
                            break

            t = threading.Thread(target=drain_later, daemon=True)
            t.start()
            try:
                with mock.patch.object(vc, "SOCKET_PATH", sock_path):
                    resp = vc.request({"cmd": "status"}, timeout=3.0)
                self.assertTrue(resp.get("ok"), f"Expected EAGAIN retry to succeed, got: {resp}")
                self.assertEqual(resp.get("vault_state"), "locked")
            finally:
                for c in fillers:
                    c.close()
                t.join(timeout=2.0)
                srv.close()

    def test_disk_cache_avoids_repeated_usb_probing_until_invalidated(self) -> None:
        d = vaultd.VaultDaemon()
        with mock.patch.object(vaultd, "resolve_boot_usb_disk", return_value="/dev/sda") as m_boot, \
             mock.patch.object(vaultd, "find_vault_partition", return_value="/dev/sda3") as m_part, \
             mock.patch.object(vaultd, "get_mount_info", return_value=(False, None, None)), \
             mock.patch.object(vaultd, "check_airgap_status", return_value=(True, [], [])), \
             mock.patch.object(Path, "exists", return_value=True):
            for _ in range(5):
                res = d.get_status()
                self.assertEqual(res["vault_state"], "locked")
            self.assertEqual(m_boot.call_count, 1)
            self.assertEqual(m_part.call_count, 1)

            with mock.patch.object(vaultd, "teardown_vault"):
                d.cmd_lock()
            self.assertEqual(m_part.call_count, 2)


if __name__ == "__main__":
    unittest.main()
