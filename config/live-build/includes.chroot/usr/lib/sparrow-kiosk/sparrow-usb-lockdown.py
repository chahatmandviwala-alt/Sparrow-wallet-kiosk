#!/usr/bin/env python3
"""Sparrow Wallet Kiosk — Early-Boot USB & Radio Lockdown Generator.

Runs before usbguard.service and the kiosk X session:
  1. Identifies the exact physical USB device backing /run/live/medium.
  2. Writes its sysfs USB ID (e.g. '2-1') to /run/sparrow-kiosk/boot-usb-port
     so udev rules can independently enforce USB storage lockdown.
  3. Generates a strict /etc/usbguard/rules.conf allowing ONLY:
       - The exact physical boot USB device (VID:PID + serial + port)
       - USB Hubs (09:00:*)
       - Pure HID keyboards/mice/touchpads (03:*)
       - UVC Webcams for QR code scanning (0e:01:* / 0e:02:*)
     and rejecting/blocking ALL other USB mass storage, wireless, Bluetooth,
     Ethernet/CDC, smartcards, phones (MTP/PTP), printers, and hardware wallets.
  4. Immediately deauthorizes any already-attached forbidden USB devices in sysfs.
  5. Hard-blocks all rfkill radio devices if present.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

RUN_DIR = Path("/run/sparrow-kiosk")
BOOT_USB_PORT_FILE = RUN_DIR / "boot-usb-port"
BOOT_USB_DISK_FILE = RUN_DIR / "boot-usb-disk"
USBGUARD_RULES_FILE = Path("/etc/usbguard/rules.conf")
LIVE_MEDIUM = Path("/run/live/medium")

# Forbidden USB bInterfaceClass hex codes (lowercase 2-char hex)
FORBIDDEN_CLASSES = {"08", "e0", "02", "0a", "0b", "06", "07", "dc"}
ALLOWED_CAMERA_CLASSES = {"0e"}
ALLOWED_HUB_CLASSES = {"09"}
ALLOWED_HID_CLASSES = {"03"}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [sparrow-usb-lockdown] %(levelname)s: %(message)s",
)
log = logging.getLogger("sparrow-usb-lockdown")


@dataclass(frozen=True)
class BootUsbInfo:
    disk_name: str
    usb_port: str
    vendor_id: str
    product_id: str
    serial: str


def sanitize_usbguard_string(value: str) -> str:
    """Escape characters that could break USBGuard quoted string tokens."""
    cleaned = re.sub(r"[\r\n\x00-\x1f\x7f]", "", value)
    cleaned = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    return cleaned


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return ""


ISO_VOLUME_LABEL = "SPARROW_KIOSK"


def _usb_info_from_disk_dir(disk_dir: Path) -> BootUsbInfo | None:
    """Walk sysfs parent dirs of a block disk (e.g. /sys/block/sda) to find its usb_device."""
    disk_name = disk_dir.name
    device_link = disk_dir / "device"
    if not device_link.exists():
        return None

    cur = device_link.resolve()
    while cur != cur.parent:
        uevent = _read_text(cur / "uevent")
        if "DEVTYPE=usb_device" in uevent and (cur / "idVendor").exists():
            vid = _read_text(cur / "idVendor").lower()
            pid = _read_text(cur / "idProduct").lower()
            serial = _read_text(cur / "serial")
            usb_port = cur.name  # e.g. "2-1" or "1-1.3"
            if re.fullmatch(r"[0-9a-f]{4}", vid) and re.fullmatch(r"[0-9a-f]{4}", pid):
                return BootUsbInfo(
                    disk_name=disk_name,
                    usb_port=usb_port,
                    vendor_id=vid,
                    product_id=pid,
                    serial=serial,
                )
        cur = cur.parent
    return None


def find_boot_usb_info(
    live_medium: Path = LIVE_MEDIUM,
    sys_class_block: Path = Path("/sys/class/block"),
    sys_block_root: Path = Path("/sys/block"),
) -> BootUsbInfo | None:
    """Locate the physical USB device hosting /run/live/medium (direct or toram boot)."""
    res = subprocess.run(
        ["findmnt", "-n", "-o", "SOURCE", str(live_medium)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if res.returncode == 0:
        src = res.stdout.decode("utf-8", errors="replace").strip()
        if src.startswith("/dev/"):
            dev_name = Path(src).name
            part_path = sys_class_block / dev_name
            if part_path.exists():
                resolved_block = part_path.resolve()
                disk_dir = resolved_block.parent if (resolved_block / "partition").exists() else resolved_block
                info = _usb_info_from_disk_dir(disk_dir)
                if info:
                    return info

    # toram=filesystem.squashfs mode: /run/live/medium is tmpfs and the boot USB
    # was cleanly unmounted after copying squashfs to RAM. Identify the USB disk
    # carrying the SPARROW_KIOSK ISO9660 volume.
    if sys_block_root.is_dir():
        for entry in sorted(sys_block_root.iterdir()):
            if not entry.name.startswith("sd"):
                continue
            info = _usb_info_from_disk_dir(entry)
            if not info:
                continue
            dev_path = f"/dev/{entry.name}"
            t_res = subprocess.run(
                ["blkid", "-o", "value", "-s", "TYPE", dev_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            l_res = subprocess.run(
                ["blkid", "-o", "value", "-s", "LABEL", dev_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            if (
                t_res.returncode == 0
                and t_res.stdout.decode().strip() == "iso9660"
                and l_res.returncode == 0
                and l_res.stdout.decode().strip() == ISO_VOLUME_LABEL
            ):
                return info

    return None


def generate_usbguard_rules(boot_usb: BootUsbInfo | None) -> str:
    """Build strict deterministic USBGuard ruleset matching Sparrow Kiosk policy."""
    lines = [
        "# Auto-generated at boot by sparrow-usb-lockdown.py — DO NOT EDIT",
        "# Policy: Boot USB + USB Hubs + Keyboards/Mice + UVC Webcams (QR) ONLY.",
        "# Blocks all other USB storage, wireless, Bluetooth, Ethernet, smartcards, phones, HW wallets.",
        "",
    ]

    if boot_usb is not None:
        port = sanitize_usbguard_string(boot_usb.usb_port)
        if boot_usb.serial:
            serial = sanitize_usbguard_string(boot_usb.serial)
            lines.append(
                f'allow id {boot_usb.vendor_id}:{boot_usb.product_id} '
                f'serial "{serial}" via-port "{port}"'
            )
        else:
            lines.append(
                f'allow id {boot_usb.vendor_id}:{boot_usb.product_id} via-port "{port}"'
            )
        lines.append("")

    lines.extend(
        [
            "# 1. Reject any device exposing forbidden interface classes (even composite devices)",
            "#    08=Mass Storage, e0=Wireless/BT, 02/0a=CDC/Ethernet, 0b=SmartCard,",
            "#    06=MTP/PTP Imaging, 07=Printer, dc=Diagnostic",
            "reject with-interface one-of { 08:*:* e0:*:* 02:*:* 0a:*:* 0b:*:* 06:*:* 07:*:* dc:*:* }",
            "",
            "# 2. Allow UVC Webcams for air-gapped QR scanning (Video Control + Video Streaming)",
            "allow with-interface one-of { 0e:01:* 0e:02:* }",
            "",
            "# 3. Reject vendor-specific interfaces (blocks USB hardware wallets and proprietary dongles)",
            "reject with-interface one-of { ff:*:* }",
            "",
            "# 4. Allow USB Hubs",
            "allow with-interface one-of { 09:00:00 09:00:01 09:00:02 }",
            "",
            "# 5. Allow pure HID Keyboard, Mouse, and Touchpad devices",
            "allow with-interface one-of { 03:01:01 03:01:02 03:00:00 03:00:01 03:00:02 }",
            "",
            "# 6. Default deny everything else",
            "block",
            "",
        ]
    )
    return "\n".join(lines)


def get_usb_device_interface_classes(usb_dev_dir: Path) -> set[str]:
    """Read all bInterfaceClass values exposed by a sysfs usb_device directory."""
    classes: set[str] = set()
    prefix = f"{usb_dev_dir.name}:"
    for child in usb_dev_dir.iterdir():
        if not child.name.startswith(prefix):
            continue
        cls_file = child / "bInterfaceClass"
        if cls_file.exists():
            val = _read_text(cls_file).lower()
            if val:
                classes.add(val)
    return classes


def should_allow_usb_device(usb_port: str, classes: set[str], boot_usb_port: str | None) -> bool:
    """Evaluate the exact same security policy against an already-enumerated sysfs USB device."""
    if usb_port.startswith("usb"):
        # Root hub controller
        return True
    if boot_usb_port and usb_port == boot_usb_port:
        return True
    if not classes:
        return False
    if classes & FORBIDDEN_CLASSES:
        return False
    if classes & ALLOWED_CAMERA_CLASSES:
        return True
    if "ff" in classes:
        return False
    if classes <= (ALLOWED_HUB_CLASSES | ALLOWED_HID_CLASSES):
        return True
    return False


def deauthorize_forbidden_present_usb(
    boot_usb_port: str | None,
    sys_usb_root: Path = Path("/sys/bus/usb/devices"),
) -> list[str]:
    """Immediately deauthorize any already-connected disallowed USB devices."""
    blocked: list[str] = []
    if not sys_usb_root.is_dir():
        return blocked

    for dev_dir in sorted(sys_usb_root.iterdir()):
        # Skip interface entries (contain ':') and root hubs ('usb*')
        if ":" in dev_dir.name or dev_dir.name.startswith("usb"):
            continue
        auth_file = dev_dir / "authorized"
        if not auth_file.exists():
            continue
        classes = get_usb_device_interface_classes(dev_dir)
        if not should_allow_usb_device(dev_dir.name, classes, boot_usb_port):
            log.warning("Deauthorizing disallowed USB device %s (classes=%s)", dev_dir.name, sorted(classes))
            try:
                auth_file.write_text("0\n")
                blocked.append(dev_dir.name)
            except OSError as exc:
                log.error("Failed to deauthorize %s: %s", dev_dir.name, exc)
    return blocked


def hard_block_rfkill() -> None:
    """Soft-block every rfkill radio device as defense-in-depth."""
    rfkill_bin = Path("/usr/sbin/rfkill")
    if rfkill_bin.exists():
        subprocess.run([str(rfkill_bin), "block", "all"], check=False)


def main() -> int:
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(RUN_DIR, 0o755)

    boot_usb = find_boot_usb_info()
    if boot_usb:
        log.info(
            "Identified boot USB device: disk=/dev/%s port=%s id=%s:%s",
            boot_usb.disk_name,
            boot_usb.usb_port,
            boot_usb.vendor_id,
            boot_usb.product_id,
        )
        BOOT_USB_PORT_FILE.write_text(boot_usb.usb_port + "\n", encoding="utf-8")
        BOOT_USB_DISK_FILE.write_text(boot_usb.disk_name + "\n", encoding="utf-8")
        os.chmod(BOOT_USB_PORT_FILE, 0o644)
        os.chmod(BOOT_USB_DISK_FILE, 0o644)
    else:
        log.warning("Boot medium is not a USB block device; ALL USB mass storage will be blocked.")
        BOOT_USB_PORT_FILE.write_text("NONE\n", encoding="utf-8")
        BOOT_USB_DISK_FILE.write_text("NONE\n", encoding="utf-8")

    rules_text = generate_usbguard_rules(boot_usb)
    USBGUARD_RULES_FILE.parent.mkdir(parents=True, exist_ok=True)
    USBGUARD_RULES_FILE.write_text(rules_text, encoding="utf-8")
    os.chmod(USBGUARD_RULES_FILE, 0o600)

    deauthorize_forbidden_present_usb(boot_usb.usb_port if boot_usb else None)
    hard_block_rfkill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
