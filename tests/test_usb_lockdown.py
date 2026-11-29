#!/usr/bin/env python3
"""Unit tests for sparrow-usb-lockdown policy generation and sysfs enforcement."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
USB_LOCK_PATH = (
    REPO_ROOT
    / "config/live-build/includes.chroot/usr/lib/sparrow-kiosk/sparrow-usb-lockdown.py"
)

spec = importlib.util.spec_from_file_location("sparrow_usb_lockdown", USB_LOCK_PATH)
assert spec and spec.loader
usblock = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = usblock
spec.loader.exec_module(usblock)


class TestUsbLockdownPolicy(unittest.TestCase):
    def test_rules_whitelist_exact_boot_usb_and_block_others(self) -> None:
        boot = usblock.BootUsbInfo(
            disk_name="sda",
            usb_port="2-1",
            vendor_id="0781",
            product_id="5581",
            serial='AA"BB\\123\n',
        )
        rules = usblock.generate_usbguard_rules(boot)
        self.assertIn('allow id 0781:5581 serial "AA\\"BB\\\\123" via-port "2-1"', rules)
        self.assertIn(
            "reject with-interface one-of { 08:*:* e0:*:* 02:*:* 0a:*:* 0b:*:* 06:*:* 07:*:* dc:*:* }",
            rules,
        )
        self.assertIn("allow with-interface one-of { 0e:01:* 0e:02:* }", rules)
        self.assertIn("reject with-interface one-of { ff:*:* }", rules)
        self.assertTrue(rules.strip().endswith("block"))

        # Order check: boot USB allow MUST appear before mass-storage reject,
        # and mass-storage reject MUST appear before webcam/HID allow!
        idx_boot = rules.index("allow id 0781:5581")
        idx_reject_bad = rules.index("reject with-interface one-of { 08:*:*")
        idx_cam = rules.index("allow with-interface one-of { 0e:01:*")
        idx_reject_ff = rules.index("reject with-interface one-of { ff:*:* }")
        idx_hid = rules.index("allow with-interface one-of { 03:01:01")
        self.assertLess(idx_boot, idx_reject_bad)
        self.assertLess(idx_reject_bad, idx_cam)
        self.assertLess(idx_cam, idx_reject_ff)
        self.assertLess(idx_reject_ff, idx_hid)

    def test_should_allow_policy_matrix(self) -> None:
        # Boot USB stick allowed ONLY on exact boot port
        self.assertTrue(usblock.should_allow_usb_device("2-1", {"08"}, "2-1"))
        # Second USB mass storage stick BLOCKED
        self.assertFalse(usblock.should_allow_usb_device("2-2", {"08"}, "2-1"))
        # BadUSB composite keyboard + mass storage BLOCKED
        self.assertFalse(usblock.should_allow_usb_device("1-3", {"03", "08"}, "2-1"))
        # Bluetooth dongle BLOCKED
        self.assertFalse(usblock.should_allow_usb_device("1-4", {"e0"}, "2-1"))
        # USB Ethernet / RNDIS dongle BLOCKED
        self.assertFalse(usblock.should_allow_usb_device("1-5", {"02", "0a"}, "2-1"))
        # USB Smartcard / HW wallet CCID BLOCKED
        self.assertFalse(usblock.should_allow_usb_device("1-6", {"0b"}, "2-1"))
        # Vendor-specific HW wallet / Wi-Fi dongle BLOCKED
        self.assertFalse(usblock.should_allow_usb_device("1-7", {"ff"}, "2-1"))
        self.assertFalse(usblock.should_allow_usb_device("1-8", {"03", "ff"}, "2-1"))
        # MTP phone BLOCKED
        self.assertFalse(usblock.should_allow_usb_device("1-9", {"06"}, "2-1"))
        # Pure USB keyboard / mouse ALLOWED
        self.assertTrue(usblock.should_allow_usb_device("1-1", {"03"}, "2-1"))
        # USB Hub ALLOWED
        self.assertTrue(usblock.should_allow_usb_device("1-2", {"09"}, "2-1"))
        # UVC Webcam (including composite webcam + mic/vendor ext) ALLOWED
        self.assertTrue(usblock.should_allow_usb_device("1-10", {"0e", "01"}, "2-1"))
        self.assertTrue(usblock.should_allow_usb_device("1-11", {"0e", "ff"}, "2-1"))
        # Composite Webcam + Mass Storage BLOCKED
        self.assertFalse(usblock.should_allow_usb_device("1-12", {"0e", "08"}, "2-1"))
        # Root hub always allowed
        self.assertTrue(usblock.should_allow_usb_device("usb1", {"09"}, "2-1"))


if __name__ == "__main__":
    unittest.main()
