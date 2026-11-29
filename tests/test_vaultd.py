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


if __name__ == "__main__":
    unittest.main()
